//! CLI management tool for `config.toml` (`megarest config ...`) with deterministic sorting,
//! TTY-aware formatting / `--json` output, and permission- + owner-preserving atomic saves.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};
use clap::{Args, Subcommand, ValueEnum};

use crate::auth::{
    AuthConfigFile, BackendKind, CapabilityTokenConfig, CompiledAuth, DEFAULT_PORTAL_INVITE_TTL,
    GroupConfig, MAX_PORTAL_INVITE_TTL, PortalInviteConfig, PortalProviderConfig, PortalProviderKind,
    PortalUserConfig, ReplicationProfileConfig, UserConfig, generate_capability_token,
    generate_portal_invite_secret, normalize_portal_identity, normalize_portal_username,
    validate_portal_provider_id,
};
use crate::config::{
    Config, DEFAULT_PACK_TARGET_SIZE, parse_bytes, parse_duration, parse_snapshot_retention_spec,
    validate_pack_target_size,
};
use crate::config_store::{ConfigStore, ConfigStoreError, ConfigTarget, ConfigValidator};
use crate::storage::{unix_now_secs, validate_repo_or_group_name};

use super::hash::{
    DEFAULT_BCRYPT_COST, hash_password_stdio, hash_password_str, read_password_from_reader,
    validate_bcrypt_cost,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Args)]
pub struct ConfigArgs {
    #[arg(
        long = "config",
        global = true,
        env = "MEGAREST_AUTH_CONFIG_FILE",
        default_value = "/etc/megarest/config.toml",
        help = "Path to auth config file (config.toml)"
    )]
    pub config: PathBuf,

    #[arg(long = "json", global = true, help = "Output as JSON")]
    pub json: bool,

    #[command(subcommand)]
    pub command: ConfigSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ConfigSubcommand {
    /// Manage global users
    User(UserCmd),
    /// Manage named replication profiles (`[replication_profiles.*]`)
    Profile(ProfileCmd),
    /// Manage groups, settings, group users, and capability tokens
    Group(GroupCmd),
    /// Manage human User Portal accounts (`[[portal_users]]`)
    PortalUser(PortalUserCmd),
    /// Manage OAuth2/OIDC providers (`[[portal_providers]]`)
    PortalProvider(PortalProviderCmd),
    /// Manage single-use friend invite links (`[[portal_invites]]`)
    PortalInvite(PortalInviteCmd),
}

#[derive(Debug, Clone, Args)]
pub struct ProfileCmd {
    #[command(subcommand)]
    pub command: ProfileSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ProfileSubcommand {
    /// List configured replication profiles
    List,
    /// Add a replication profile
    Add {
        name: String,
        #[arg(long, help = "Comma-separated active node names")]
        active: Option<String>,
        #[arg(long, help = "Comma-separated passive node names")]
        passive: Option<String>,
        #[arg(long, help = "Comma-separated archive node names")]
        archive: Option<String>,
    },
    /// Update a replication profile
    Set {
        name: String,
        #[arg(long, help = "Comma-separated active node names (or 'none' to clear)")]
        active: Option<String>,
        #[arg(long, help = "Comma-separated passive node names (or 'none' to clear)")]
        passive: Option<String>,
        #[arg(long, help = "Comma-separated archive node names (or 'none' to clear)")]
        archive: Option<String>,
    },
    /// Remove a replication profile
    Remove { name: String },
}

#[derive(Debug, Clone, Args)]
pub struct UserCmd {
    #[command(subcommand)]
    pub command: UserSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum UserSubcommand {
    /// List users
    List,
    /// Add a user (reads password interactively or from stdin)
    Add {
        name: String,
        #[arg(long, help = "Allow blob deletion")]
        can_delete: bool,
        #[arg(long, help = "Allow repository deletion")]
        can_delete_repo: bool,
        #[arg(long, default_value_t = DEFAULT_BCRYPT_COST, help = "bcrypt cost (4..=31)")]
        cost: u32,
    },
    /// Remove a user
    Remove { name: String },
    /// Change a user's password (reads password interactively or from stdin)
    Passwd {
        name: String,
        #[arg(long, default_value_t = DEFAULT_BCRYPT_COST, help = "bcrypt cost (4..=31)")]
        cost: u32,
    },
    /// Update user permissions
    Set {
        name: String,
        #[arg(long, help = "Allow blob deletion (true or false)")]
        can_delete: Option<bool>,
        #[arg(long, help = "Allow repository deletion (true or false)")]
        can_delete_repo: Option<bool>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BackendArg {
    Local,
    S3,
}

impl From<BackendArg> for BackendKind {
    fn from(value: BackendArg) -> Self {
        match value {
            BackendArg::Local => BackendKind::Local,
            BackendArg::S3 => BackendKind::S3,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct GroupCmd {
    #[command(subcommand)]
    pub command: GroupSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum GroupSubcommand {
    /// List configured groups
    List,
    /// Create a group
    Create {
        name: String,
        #[arg(long, value_enum, help = "Explicit storage backend (defaults to [default] / local)")]
        backend: Option<BackendArg>,
        #[arg(long, help = "Per-group pack target size (e.g. 1GiB, 16GiB)")]
        pack_target_size: Option<String>,
        #[arg(long, help = "Replication profile name (or 'none' to clear)")]
        profile: Option<String>,
        #[arg(long, help = "Comma-separated active node names (or 'none' to clear)")]
        active: Option<String>,
        #[arg(long, help = "Comma-separated passive node names (or 'none' to clear)")]
        passive: Option<String>,
        #[arg(long, help = "Comma-separated archive node names (or 'none' to clear)")]
        archive: Option<String>,
        #[arg(long, help = "Per-group logical quota (e.g. 2TiB or 'none')")]
        quota: Option<String>,
        #[arg(long, help = "Managed bcachefs snapshot interval (e.g. 6h or 'off')")]
        snapshot_schedule: Option<String>,
        #[arg(long, help = "Managed snapshot retention spec (e.g. 7d:14,30d:6, 14d, or 'off')")]
        snapshot_retention: Option<String>,
    },
    /// Update group settings
    Set {
        name: String,
        #[arg(long, value_enum, help = "Explicit storage backend (local or s3)")]
        backend: Option<BackendArg>,
        #[arg(long, help = "Per-group pack target size (e.g. 1GiB, 16GiB)")]
        pack_target_size: Option<String>,
        #[arg(long, help = "Replication profile name (or 'none' to clear)")]
        profile: Option<String>,
        #[arg(long, help = "Comma-separated active node names (or 'none' to clear)")]
        active: Option<String>,
        #[arg(long, help = "Comma-separated passive node names (or 'none' to clear)")]
        passive: Option<String>,
        #[arg(long, help = "Comma-separated archive node names (or 'none' to clear)")]
        archive: Option<String>,
        #[arg(long, help = "Per-group logical quota (e.g. 2TiB or 'none')")]
        quota: Option<String>,
        #[arg(long, help = "Managed bcachefs snapshot interval (e.g. 6h or 'off')")]
        snapshot_schedule: Option<String>,
        #[arg(long, help = "Managed snapshot retention spec (e.g. 7d:14,30d:6, 14d, or 'off')")]
        snapshot_retention: Option<String>,
    },
    /// Remove a group
    Remove { name: String },
    /// Manage users within a group
    User(GroupUserCmd),
    /// Manage capability URL tokens (`[[groups.<name>.tokens]]`) within a group
    Token(GroupTokenCmd),
}

#[derive(Debug, Clone, Args)]
pub struct GroupUserCmd {
    #[arg(long, short = 'g', global = true, help = "Group name (required)")]
    pub group: Option<String>,

    #[command(subcommand)]
    pub command: UserSubcommand,
}

#[derive(Debug, Clone, Args)]
pub struct GroupTokenCmd {
    #[arg(long, short = 'g', global = true, help = "Group name (required)")]
    pub group: Option<String>,

    #[command(subcommand)]
    pub command: TokenSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum TokenSubcommand {
    /// List capability tokens configured for a group (never prints secrets)
    List,
    /// Generate and add a new capability URL token (prints secret once)
    Add {
        id: String,
        #[arg(long, help = "Allow blob deletion via this token")]
        can_delete: bool,
        #[arg(long, help = "Allow repository deletion via this token")]
        can_delete_repo: bool,
        #[arg(long = "repo", help = "Restrict token to specific repo name(s); repeatable")]
        repos: Vec<String>,
        #[arg(long, help = "Optional lifetime duration from now (e.g. 90d, 24h)")]
        expires_in: Option<String>,
        #[arg(
            long,
            env = "MEGAREST_PORTAL_PUBLIC_URL",
            help = "Optional public base URL for printing ready-to-paste restic/rustic URI template"
        )]
        public_url: Option<String>,
    },
    /// Revoke and remove a capability token by ID
    Revoke { id: String },
}

#[derive(Debug, Clone, Args)]
pub struct PortalUserCmd {
    #[command(subcommand)]
    pub command: PortalUserSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PortalUserSubcommand {
    /// List portal users
    List,
    /// Add a portal user (reads password interactively or from stdin unless --no-password)
    Add {
        username: String,
        #[arg(long = "group", required = true, help = "Group membership (repeatable)")]
        groups: Vec<String>,
        #[arg(long = "identity", help = "Allowlisted SSO identity (<provider_id>:<email_or_handle>)")]
        identities: Vec<String>,
        #[arg(long, help = "Create an SSO-only account without a local password")]
        no_password: bool,
        #[arg(long, default_value_t = DEFAULT_BCRYPT_COST, help = "bcrypt cost (4..=31)")]
        cost: u32,
    },
    /// Remove a portal user
    Remove { username: String },
    /// Set, change, or clear a portal user's local password
    Passwd {
        username: String,
        #[arg(long, default_value_t = DEFAULT_BCRYPT_COST, help = "bcrypt cost (4..=31)")]
        cost: u32,
        #[arg(long, help = "Remove local password (convert to SSO-only account)")]
        clear: bool,
    },
    /// Update portal user groups or SSO identities
    Set {
        username: String,
        #[arg(long = "group", help = "Replace full group membership list (repeatable)")]
        groups: Vec<String>,
        #[arg(long = "add-group", help = "Add group membership (repeatable)")]
        add_group: Vec<String>,
        #[arg(long = "remove-group", help = "Remove group membership (repeatable)")]
        remove_group: Vec<String>,
        #[arg(long = "add-identity", help = "Add allowlisted SSO identity (<provider_id>:<val>)")]
        add_identity: Vec<String>,
        #[arg(long = "remove-identity", help = "Remove allowlisted SSO identity (<provider_id>:<val>)")]
        remove_identity: Vec<String>,
        #[arg(long, help = "Clear pinned immutable SSO subjects/numeric IDs")]
        clear_pinned: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct PortalProviderCmd {
    #[command(subcommand)]
    pub command: PortalProviderSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum PortalProviderSubcommand {
    /// List configured OAuth2/OIDC portal providers
    List,
    /// Add an OAuth2/OIDC provider (`google`, `github`, or `oidc`)
    Add {
        id: String,
        #[arg(long, help = "Provider kind: google, github, or oidc")]
        kind: String,
        #[arg(long, help = "OAuth2 client ID")]
        client_id: String,
        #[arg(long, help = "Human-readable button label")]
        display_name: Option<String>,
        #[arg(long, help = "OIDC issuer URL (required for kind=oidc, disallowed for google/github)")]
        issuer: Option<String>,
        #[arg(long, help = "Inline OAuth2 client secret (mutually exclusive with file/env)")]
        client_secret: Option<String>,
        #[arg(long, help = "Path to OAuth2 client secret file")]
        client_secret_file: Option<PathBuf>,
        #[arg(long, help = "Environment variable holding OAuth2 client secret")]
        client_secret_env: Option<String>,
        #[arg(long, help = "OIDC groups claim (allowed only for kind=oidc)")]
        groups_claim: Option<String>,
        #[arg(long, help = "OIDC group name prefix filter (allowed only for kind=oidc)")]
        group_prefix: Option<String>,
    },
    /// Remove a portal provider by ID
    Remove { id: String },
}

#[derive(Debug, Clone, Args)]
pub struct PortalInviteCmd {
    #[command(subcommand)]
    pub command: PortalInviteSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PortalInviteSubcommand {
    /// List pending single-use portal invite links (never prints secret tokens)
    List,
    /// Create a single-use portal invite link (prints URL/secret once)
    Create {
        username: String,
        #[arg(long = "group", required = true, help = "Group membership granted by invite (repeatable)")]
        groups: Vec<String>,
        #[arg(long, help = "Explicit invite ID (auto-generated if omitted)")]
        id: Option<String>,
        #[arg(long, help = "Invite TTL duration (default 72h, max 30d)")]
        ttl: Option<String>,
        #[arg(
            long,
            env = "MEGAREST_PORTAL_PUBLIC_URL",
            help = "Optional public base URL for printing full /portal/invite/... link"
        )]
        public_url: Option<String>,
    },
    /// Revoke a pending portal invite by ID
    Revoke { id: String },
}

fn validate_username(name: &str) -> anyhow::Result<()> {
    if name.trim().is_empty() || name != name.trim() {
        bail!("username must be non-empty without leading/trailing whitespace");
    }
    if name.contains(':') {
        bail!("username must not contain ':'");
    }
    Ok(())
}

fn load_config(path: &Path, create_if_missing: bool) -> anyhow::Result<AuthConfigFile> {
    match AuthConfigFile::load(path) {
        Ok(cfg) => Ok(cfg),
        Err(err) => {
            if create_if_missing && !path.exists() {
                return Ok(AuthConfigFile::default());
            }
            bail!("{err}")
        }
    }
}

fn sort_config(cfg: &mut AuthConfigFile) {
    cfg.users.sort_by(|a, b| a.name.cmp(&b.name));
    cfg.portal_users
        .sort_by_key(|u| u.username.trim().to_ascii_lowercase());
    cfg.portal_providers.sort_by(|a, b| a.id.cmp(&b.id));
    cfg.portal_invites.sort_by(|a, b| a.id.cmp(&b.id));
    for grp in cfg.groups.values_mut() {
        grp.users.sort_by(|a, b| a.name.cmp(&b.name));
        grp.tokens.sort_by(|a, b| a.id.cmp(&b.id));
    }
}

/// Atomically serializes and saves `config.toml` while preserving the existing file's
/// Unix mode (`0640`/`0644`/etc., defaulting to `0640` for new files) and `uid:gid`
/// ownership when privileged.
pub fn save_config_atomic(path: &Path, cfg: &AuthConfigFile) -> anyhow::Result<()> {
    let mut normalized = cfg.clone();
    sort_config(&mut normalized);
    let encoded = toml::to_string_pretty(&normalized).context("serialize config.toml")?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create parent directory {}", parent.display()))?;

    #[cfg(unix)]
    let existing_meta: Option<(u32, u32, u32)> = {
        use std::os::unix::fs::MetadataExt;
        match std::fs::metadata(path) {
            Ok(m) => Some((m.mode() & 0o7777, m.uid(), m.gid())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
        }
    };
    #[cfg(not(unix))]
    let existing_meta: Option<(u32, u32, u32)> = None;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config.toml");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res: anyhow::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create temporary config {}", tmp_path.display()))?;

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::PermissionsExt;
            let mode = existing_meta.map(|(m, _, _)| m).unwrap_or(0o640);
            f.set_permissions(std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("chmod {mode:#o} on {}", tmp_path.display()))?;
            if let Some((_, uid, gid)) = existing_meta {
                let rc = unsafe { libc::fchown(f.as_raw_fd(), uid, gid) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::EPERM) {
                        return Err(err).with_context(|| {
                            format!("fchown {uid}:{gid} on {}", tmp_path.display())
                        });
                    }
                }
            }
        }

        f.write_all(encoded.as_bytes())?;
        if !encoded.ends_with('\n') {
            f.write_all(b"\n")?;
        }
        f.sync_all()?;
        drop(f);

        std::fs::rename(&tmp_path, path).with_context(|| {
            format!("rename {} -> {}", tmp_path.display(), path.display())
        })?;

        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn hash_type(hash: &str) -> &'static str {
    if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        "bcrypt"
    } else if !hash.is_empty() {
        "legacy/unknown"
    } else {
        "empty"
    }
}

fn backend_label(cfg: &AuthConfigFile, g: &GroupConfig) -> String {
    match g.backend {
        Some(BackendKind::Local) => "local".to_string(),
        Some(BackendKind::S3) => "s3".to_string(),
        None => match cfg.default.as_ref().and_then(|d| d.backend) {
            Some(BackendKind::Local) => "default(local)".to_string(),
            Some(BackendKind::S3) => "default(s3)".to_string(),
            None => "default(local)".to_string(),
        },
    }
}

pub(super) fn write_table(
    headers: &[&str],
    rows: &[Vec<String>],
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if cell.len() > widths[i] {
                widths[i] = cell.len();
            }
        }
    }

    let mut header_line = String::new();
    let mut sep_line = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            header_line.push_str("  ");
            sep_line.push_str("  ");
        }
        header_line.push_str(&format!("{h:<w$}", w = widths[i]));
        sep_line.push_str(&"-".repeat(widths[i]));
    }

    if ansi_color {
        writeln!(out, "\x1b[1m{header_line}\x1b[0m")?;
    } else {
        writeln!(out, "{header_line}")?;
    }
    writeln!(out, "{sep_line}")?;

    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                write!(out, "  ")?;
            }
            write!(out, "{cell:<w$}", w = widths[i])?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn find_user_idx(users: &[UserConfig], name: &str) -> Option<usize> {
    users.iter().position(|u| u.name == name)
}

fn run_user_ops(
    users: &mut Vec<UserConfig>,
    cmd: UserSubcommand,
    scope_label: &str,
    json_mode: bool,
    ansi_color: bool,
    hash_prompt: &mut dyn FnMut(u32) -> anyhow::Result<String>,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    match cmd {
        UserSubcommand::List => {
            users.sort_by(|a, b| a.name.cmp(&b.name));
            if json_mode {
                let items: Vec<serde_json::Value> = users
                    .iter()
                    .map(|u| {
                        serde_json::json!({
                            "name": u.name,
                            "hash_type": hash_type(&u.password_hash),
                            "can_delete": u.can_delete,
                            "can_delete_repo": u.can_delete_repo,
                        })
                    })
                    .collect();
                serde_json::to_writer_pretty(&mut *out, &items)?;
                writeln!(out)?;
            } else {
                let rows: Vec<Vec<String>> = users
                    .iter()
                    .map(|u| {
                        vec![
                            u.name.clone(),
                            hash_type(&u.password_hash).to_string(),
                            u.can_delete.to_string(),
                            u.can_delete_repo.to_string(),
                        ]
                    })
                    .collect();
                write_table(
                    &["Name", "Hash Type", "CanDelete", "CanDeleteRepo"],
                    &rows,
                    ansi_color,
                    out,
                )?;
            }
            Ok(false)
        }
        UserSubcommand::Add {
            name,
            can_delete,
            can_delete_repo,
            cost,
        } => {
            validate_username(&name)?;
            if find_user_idx(users, &name).is_some() {
                bail!("user {name:?} already exists in {scope_label}");
            }
            let password_hash = hash_prompt(cost)?;
            users.push(UserConfig {
                name: name.clone(),
                password_hash,
                can_delete,
                can_delete_repo,
            });
            writeln!(out, "Added user {name:?} ({scope_label})")?;
            Ok(true)
        }
        UserSubcommand::Remove { name } => {
            let Some(idx) = find_user_idx(users, &name) else {
                bail!("user {name:?} not found in {scope_label}");
            };
            users.remove(idx);
            writeln!(out, "Removed user {name:?} ({scope_label})")?;
            Ok(true)
        }
        UserSubcommand::Passwd { name, cost } => {
            let Some(idx) = find_user_idx(users, &name) else {
                bail!("user {name:?} not found in {scope_label}");
            };
            let password_hash = hash_prompt(cost)?;
            users[idx].password_hash = password_hash;
            writeln!(out, "Updated password for {name:?} ({scope_label})")?;
            Ok(true)
        }
        UserSubcommand::Set {
            name,
            can_delete,
            can_delete_repo,
        } => {
            let Some(idx) = find_user_idx(users, &name) else {
                bail!("user {name:?} not found in {scope_label}");
            };
            if can_delete.is_none() && can_delete_repo.is_none() {
                bail!("specify at least one of --can-delete or --can-delete-repo");
            }
            if let Some(v) = can_delete {
                users[idx].can_delete = v;
            }
            if let Some(v) = can_delete_repo {
                users[idx].can_delete_repo = v;
            }
            writeln!(out, "Updated permissions for {name:?} ({scope_label})")?;
            Ok(true)
        }
    }
}

struct PreparedInputs {
    password_hash: Option<String>,
    secret: Option<String>,
    token_hash: Option<String>,
}

fn prepare_command_inputs(
    cmd: &ConfigSubcommand,
    hash_prompt: &mut dyn FnMut(u32) -> anyhow::Result<String>,
) -> anyhow::Result<PreparedInputs> {
    match cmd {
        ConfigSubcommand::User(u) => match &u.command {
            UserSubcommand::Add { cost, .. } | UserSubcommand::Passwd { cost, .. } => {
                Ok(PreparedInputs {
                    password_hash: Some(hash_prompt(*cost)?),
                    secret: None,
                    token_hash: None,
                })
            }
            _ => Ok(PreparedInputs {
                password_hash: None,
                secret: None,
                token_hash: None,
            }),
        },
        ConfigSubcommand::Group(g) => match &g.command {
            GroupSubcommand::User(gu) => match &gu.command {
                UserSubcommand::Add { cost, .. } | UserSubcommand::Passwd { cost, .. } => {
                    Ok(PreparedInputs {
                        password_hash: Some(hash_prompt(*cost)?),
                        secret: None,
                        token_hash: None,
                    })
                }
                _ => Ok(PreparedInputs {
                    password_hash: None,
                    secret: None,
                    token_hash: None,
                }),
            },
            GroupSubcommand::Token(gt) => match &gt.command {
                TokenSubcommand::Add { .. } => {
                    let (sec, h) = generate_capability_token();
                    Ok(PreparedInputs {
                        password_hash: None,
                        secret: Some(sec),
                        token_hash: Some(h),
                    })
                }
                _ => Ok(PreparedInputs {
                    password_hash: None,
                    secret: None,
                    token_hash: None,
                }),
            },
            _ => Ok(PreparedInputs {
                password_hash: None,
                secret: None,
                token_hash: None,
            }),
        },
        ConfigSubcommand::PortalUser(pu) => match &pu.command {
            PortalUserSubcommand::Add {
                no_password, cost, ..
            } if !*no_password => Ok(PreparedInputs {
                password_hash: Some(hash_prompt(*cost)?),
                secret: None,
                token_hash: None,
            }),
            PortalUserSubcommand::Passwd { cost, clear, .. } if !*clear => Ok(PreparedInputs {
                password_hash: Some(hash_prompt(*cost)?),
                secret: None,
                token_hash: None,
            }),
            _ => Ok(PreparedInputs {
                password_hash: None,
                secret: None,
                token_hash: None,
            }),
        },
        ConfigSubcommand::PortalInvite(pi) => match &pi.command {
            PortalInviteSubcommand::Create { .. } => {
                let (sec, h) = generate_portal_invite_secret();
                Ok(PreparedInputs {
                    password_hash: None,
                    secret: Some(sec),
                    token_hash: Some(h),
                })
            }
            _ => Ok(PreparedInputs {
                password_hash: None,
                secret: None,
                token_hash: None,
            }),
        },
        ConfigSubcommand::Profile(_) | ConfigSubcommand::PortalProvider(_) => Ok(PreparedInputs {
            password_hash: None,
            secret: None,
            token_hash: None,
        }),
    }
}

fn parse_csv_nodes(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("inherit")
    {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn parse_opt_csv_nodes(raw: &str) -> Option<Vec<String>> {
    let items = parse_csv_nodes(raw);
    if items.is_empty() { None } else { Some(items) }
}

fn group_placement_summary(grp: &GroupConfig) -> String {
    if let Some(ref p) = grp.replication_profile {
        return format!("profile:{p}");
    }
    let mut parts = Vec::new();
    if let Some(ref a) = grp.active {
        parts.push(format!("active:{}", a.join(",")));
    }
    if let Some(ref p) = grp.passive {
        parts.push(format!("passive:{}", p.join(",")));
    }
    if let Some(ref ar) = grp.archive {
        parts.push(format!("archive:{}", ar.join(",")));
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(" ")
    }
}

fn run_profile_ops(
    cfg: &mut AuthConfigFile,
    cmd: &ProfileSubcommand,
    json_mode: bool,
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    match cmd {
        ProfileSubcommand::List => {
            if json_mode {
                let items: Vec<serde_json::Value> = cfg
                    .replication_profiles
                    .iter()
                    .map(|(name, prof)| {
                        serde_json::json!({
                            "name": name,
                            "active": prof.active,
                            "passive": prof.passive,
                            "archive": prof.archive,
                        })
                    })
                    .collect();
                serde_json::to_writer_pretty(&mut *out, &items)?;
                writeln!(out)?;
            } else {
                let rows: Vec<Vec<String>> = cfg
                    .replication_profiles
                    .iter()
                    .map(|(name, prof)| {
                        let fmt_list = |v: &[String]| {
                            if v.is_empty() {
                                "-".to_string()
                            } else {
                                v.join(",")
                            }
                        };
                        vec![
                            name.clone(),
                            fmt_list(&prof.active),
                            fmt_list(&prof.passive),
                            fmt_list(&prof.archive),
                        ]
                    })
                    .collect();
                write_table(&["Name", "Active", "Passive", "Archive"], &rows, ansi_color, out)?;
            }
            Ok(false)
        }
        ProfileSubcommand::Add {
            name,
            active,
            passive,
            archive,
        } => {
            if cfg.replication_profiles.contains_key(name) {
                bail!("replication profile {name:?} already exists");
            }
            let prof = ReplicationProfileConfig {
                active: active.as_deref().map(parse_csv_nodes).unwrap_or_default(),
                passive: passive.as_deref().map(parse_csv_nodes).unwrap_or_default(),
                archive: archive.as_deref().map(parse_csv_nodes).unwrap_or_default(),
            };
            cfg.replication_profiles.insert(name.clone(), prof);
            writeln!(out, "Created replication profile {name:?}")?;
            Ok(true)
        }
        ProfileSubcommand::Set {
            name,
            active,
            passive,
            archive,
        } => {
            let Some(prof) = cfg.replication_profiles.get_mut(name) else {
                bail!("replication profile {name:?} not found");
            };
            if active.is_none() && passive.is_none() && archive.is_none() {
                bail!("specify at least one setting to update");
            }
            if let Some(a) = active {
                prof.active = parse_csv_nodes(a);
            }
            if let Some(p) = passive {
                prof.passive = parse_csv_nodes(p);
            }
            if let Some(ar) = archive {
                prof.archive = parse_csv_nodes(ar);
            }
            writeln!(out, "Updated replication profile {name:?}")?;
            Ok(true)
        }
        ProfileSubcommand::Remove { name } => {
            if cfg
                .default
                .as_ref()
                .and_then(|d| d.replication_profile.as_deref())
                == Some(name.as_str())
            {
                bail!("cannot remove replication profile {name:?}: still referenced by [default]");
            }
            if let Some((gname, _)) = cfg
                .groups
                .iter()
                .find(|(_, g)| g.replication_profile.as_deref() == Some(name.as_str()))
            {
                bail!(
                    "cannot remove replication profile {name:?}: still referenced by [groups.{gname}]"
                );
            }
            if cfg.replication_profiles.remove(name).is_none() {
                bail!("replication profile {name:?} not found");
            }
            writeln!(out, "Removed replication profile {name:?}")?;
            Ok(true)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_and_apply_group_fields(
    grp: &mut GroupConfig,
    pack_target_size: Option<String>,
    profile: Option<String>,
    active: Option<String>,
    passive: Option<String>,
    archive: Option<String>,
    quota: Option<String>,
    snapshot_schedule: Option<String>,
    snapshot_retention: Option<String>,
) -> anyhow::Result<()> {
    if let Some(sz) = pack_target_size {
        let bytes = parse_bytes(&sz).map_err(anyhow::Error::msg)?;
        validate_pack_target_size(bytes).map_err(anyhow::Error::msg)?;
        grp.pack_target_size = Some(sz);
    }
    let parsed_profile = profile.map(|raw| {
        let t = raw.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("none") || t.eq_ignore_ascii_case("inherit") {
            None
        } else {
            Some(t.to_string())
        }
    });
    let parsed_active = active.map(|raw| parse_opt_csv_nodes(&raw));
    let parsed_passive = passive.map(|raw| parse_opt_csv_nodes(&raw));
    let parsed_archive = archive.map(|raw| parse_opt_csv_nodes(&raw));
    let setting_profile = matches!(&parsed_profile, Some(Some(_)));
    let setting_inline = matches!(&parsed_active, Some(Some(_)))
        || matches!(&parsed_passive, Some(Some(_)))
        || matches!(&parsed_archive, Some(Some(_)));
    if setting_profile && setting_inline {
        bail!("replication_profile and inline active/passive/archive are mutually exclusive");
    }
    if let Some(p) = parsed_profile {
        grp.replication_profile = p;
    }
    if let Some(a) = parsed_active {
        grp.active = a;
    }
    if let Some(p) = parsed_passive {
        grp.passive = p;
    }
    if let Some(ar) = parsed_archive {
        grp.archive = ar;
    }
    if grp.replication_profile.is_some()
        && (grp.active.is_some() || grp.passive.is_some() || grp.archive.is_some())
    {
        bail!("replication_profile and inline active/passive/archive are mutually exclusive");
    }
    if let Some(q) = quota {
        let qt = q.trim();
        if !(qt.eq_ignore_ascii_case("none") || qt.eq_ignore_ascii_case("off")) {
            let b = parse_bytes(qt).map_err(anyhow::Error::msg)?;
            if b == 0 {
                bail!("quota must be > 0 (or \"none\")");
            }
        }
        grp.quota = Some(qt.to_string());
    }
    if let Some(sched) = snapshot_schedule {
        let st = sched.trim();
        if !(st.eq_ignore_ascii_case("off") || st.eq_ignore_ascii_case("none")) {
            let d = parse_duration(st).map_err(anyhow::Error::msg)?;
            if d.is_zero() {
                bail!("snapshot_schedule must be > 0 (or \"off\")");
            }
        }
        grp.snapshot_schedule = Some(st.to_string());
    }
    if let Some(ret) = snapshot_retention {
        let rt = ret.trim();
        if !(rt.eq_ignore_ascii_case("off") || rt.eq_ignore_ascii_case("none")) {
            parse_snapshot_retention_spec(rt).map_err(anyhow::Error::msg)?;
        }
        grp.snapshot_retention = Some(rt.to_string());
    }
    Ok(())
}

fn command_creates_if_missing(cmd: &ConfigSubcommand) -> bool {
    matches!(
        cmd,
        ConfigSubcommand::User(UserCmd {
            command: UserSubcommand::Add { .. }
        }) | ConfigSubcommand::Profile(ProfileCmd {
            command: ProfileSubcommand::Add { .. }
        }) | ConfigSubcommand::Group(GroupCmd {
            command: GroupSubcommand::Create { .. }
        }) | ConfigSubcommand::PortalProvider(PortalProviderCmd {
            command: PortalProviderSubcommand::Add { .. }
        })
    )
}

fn command_mutates(cmd: &ConfigSubcommand) -> bool {
    !matches!(
        cmd,
        ConfigSubcommand::User(UserCmd {
            command: UserSubcommand::List
        }) | ConfigSubcommand::Profile(ProfileCmd {
            command: ProfileSubcommand::List
        }) | ConfigSubcommand::Group(GroupCmd {
            command: GroupSubcommand::List
                | GroupSubcommand::User(GroupUserCmd {
                    command: UserSubcommand::List,
                    ..
                })
                | GroupSubcommand::Token(GroupTokenCmd {
                    command: TokenSubcommand::List,
                    ..
                })
        }) | ConfigSubcommand::PortalUser(PortalUserCmd {
            command: PortalUserSubcommand::List
        }) | ConfigSubcommand::PortalProvider(PortalProviderCmd {
            command: PortalProviderSubcommand::List
        }) | ConfigSubcommand::PortalInvite(PortalInviteCmd {
            command: PortalInviteSubcommand::List
        })
    )
}

fn apply_config_command(
    cfg: &mut AuthConfigFile,
    cmd: &ConfigSubcommand,
    prepared: &PreparedInputs,
    json_mode: bool,
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    let mut hash_fn = |_cost: u32| -> anyhow::Result<String> {
        prepared
            .password_hash
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing prepared password hash"))
    };

    let dirty = match cmd {
        ConfigSubcommand::User(u) => run_user_ops(
            &mut cfg.users,
            u.command.clone(),
            "global",
            json_mode,
            ansi_color,
            &mut hash_fn,
            out,
        )?,
        ConfigSubcommand::Profile(p) => {
            run_profile_ops(cfg, &p.command, json_mode, ansi_color, out)?
        }
        ConfigSubcommand::Group(g) => match &g.command {
            GroupSubcommand::List => {
                if json_mode {
                    let compiled = CompiledAuth::from_file_doc(
                        cfg,
                        Path::new("/nonexistent-cli-check"),
                        DEFAULT_PACK_TARGET_SIZE,
                    )
                    .ok();
                    let items: Vec<serde_json::Value> = cfg
                        .groups
                        .iter()
                        .map(|(name, grp)| {
                            serde_json::json!({
                                "name": name,
                                "backend": backend_label(cfg, grp),
                                "local_role": compiled
                                    .as_ref()
                                    .and_then(|c| c.groups.get(name))
                                    .map(|g| g.local_role.as_str()),
                                "replication_profile": grp.replication_profile,
                                "active": grp.active,
                                "passive": grp.passive,
                                "archive": grp.archive,
                                "quota": grp.quota,
                                "snapshot_schedule": grp.snapshot_schedule,
                                "snapshot_retention": grp.snapshot_retention,
                                "user_count": grp.users.len(),
                                "token_count": grp.tokens.len(),
                            })
                        })
                        .collect();
                    serde_json::to_writer_pretty(&mut *out, &items)?;
                    writeln!(out)?;
                } else {
                    let rows: Vec<Vec<String>> = cfg
                        .groups
                        .iter()
                        .map(|(name, grp)| {
                            vec![
                                name.clone(),
                                backend_label(cfg, grp),
                                group_placement_summary(grp),
                                grp.quota.clone().unwrap_or_else(|| "-".to_string()),
                                grp.snapshot_schedule
                                    .clone()
                                    .unwrap_or_else(|| "-".to_string()),
                                grp.users.len().to_string(),
                                grp.tokens.len().to_string(),
                            ]
                        })
                        .collect();
                    write_table(
                        &["Name", "Backend", "Placement", "Quota", "Snapshots", "Users", "Tokens"],
                        &rows,
                        ansi_color,
                        out,
                    )?;
                }
                false
            }
            GroupSubcommand::Create {
                name,
                backend,
                pack_target_size,
                profile,
                active,
                passive,
                archive,
                quota,
                snapshot_schedule,
                snapshot_retention,
            } => {
                validate_repo_or_group_name(name).map_err(anyhow::Error::msg)?;
                if cfg.groups.contains_key(name) {
                    bail!("group {name:?} already exists");
                }
                let mut grp = GroupConfig {
                    backend: backend.map(Into::into),
                    ..GroupConfig::default()
                };
                validate_and_apply_group_fields(
                    &mut grp,
                    pack_target_size.clone(),
                    profile.clone(),
                    active.clone(),
                    passive.clone(),
                    archive.clone(),
                    quota.clone(),
                    snapshot_schedule.clone(),
                    snapshot_retention.clone(),
                )?;
                cfg.groups.insert(name.clone(), grp);
                writeln!(out, "Created group {name:?}")?;
                true
            }
            GroupSubcommand::Set {
                name,
                backend,
                pack_target_size,
                profile,
                active,
                passive,
                archive,
                quota,
                snapshot_schedule,
                snapshot_retention,
            } => {
                let Some(grp) = cfg.groups.get_mut(name) else {
                    bail!("group {name:?} not found");
                };
                if backend.is_none()
                    && pack_target_size.is_none()
                    && profile.is_none()
                    && active.is_none()
                    && passive.is_none()
                    && archive.is_none()
                    && quota.is_none()
                    && snapshot_schedule.is_none()
                    && snapshot_retention.is_none()
                {
                    bail!("specify at least one setting to update");
                }
                if let Some(b) = backend {
                    grp.backend = Some((*b).into());
                }
                validate_and_apply_group_fields(
                    grp,
                    pack_target_size.clone(),
                    profile.clone(),
                    active.clone(),
                    passive.clone(),
                    archive.clone(),
                    quota.clone(),
                    snapshot_schedule.clone(),
                    snapshot_retention.clone(),
                )?;
                writeln!(out, "Updated group {name:?}")?;
                true
            }
            GroupSubcommand::Remove { name } => {
                if cfg
                    .portal_users
                    .iter()
                    .any(|pu| pu.groups.iter().any(|pg| pg == name))
                {
                    bail!("cannot remove group {name:?}: still referenced by [[portal_users]]");
                }
                if cfg
                    .portal_invites
                    .iter()
                    .any(|inv| inv.groups.iter().any(|ig| ig == name))
                {
                    bail!("cannot remove group {name:?}: still referenced by [[portal_invites]]");
                }
                if cfg.groups.remove(name).is_none() {
                    bail!("group {name:?} not found");
                }
                writeln!(out, "Removed group {name:?}")?;
                true
            }
            GroupSubcommand::User(gu) => {
                let group_name = gu
                    .group
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing required option --group <NAME>"))?;
                let Some(grp) = cfg.groups.get_mut(group_name) else {
                    bail!("group {group_name:?} not found");
                };
                let scope = format!("group {group_name:?}");
                run_user_ops(
                    &mut grp.users,
                    gu.command.clone(),
                    &scope,
                    json_mode,
                    ansi_color,
                    &mut hash_fn,
                    out,
                )?
            }
            GroupSubcommand::Token(gt) => {
                let group_name = gt
                    .group
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing required option --group <NAME>"))?;
                let Some(grp) = cfg.groups.get_mut(group_name) else {
                    bail!("group {group_name:?} not found");
                };
                run_group_token_ops(group_name, grp, &gt.command, prepared, json_mode, ansi_color, out)?
            }
        },
        ConfigSubcommand::PortalUser(pu) => {
            run_portal_user_ops(cfg, &pu.command, prepared, json_mode, ansi_color, out)?
        }
        ConfigSubcommand::PortalProvider(pp) => {
            run_portal_provider_ops(cfg, &pp.command, json_mode, ansi_color, out)?
        }
        ConfigSubcommand::PortalInvite(pi) => {
            run_portal_invite_ops(cfg, &pi.command, prepared, json_mode, ansi_color, out)?
        }
    };

    if dirty {
        sort_config(cfg);
        CompiledAuth::from_file_doc(cfg, Path::new("/nonexistent-cli-check"), DEFAULT_PACK_TARGET_SIZE)
            .map_err(|e| anyhow::anyhow!("config validation failed: {e}"))?;
    }
    Ok(dirty)
}

fn run_group_token_ops(
    group_name: &str,
    grp: &mut GroupConfig,
    cmd: &TokenSubcommand,
    prepared: &PreparedInputs,
    json_mode: bool,
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    match cmd {
        TokenSubcommand::List => {
            let mut toks = grp.tokens.clone();
            toks.sort_by(|a, b| a.id.cmp(&b.id));
            if json_mode {
                let items: Vec<serde_json::Value> = toks
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "id": t.id,
                            "can_delete": t.can_delete,
                            "can_delete_repo": t.can_delete_repo,
                            "repos": t.repos,
                            "expires_unix": t.expires_unix,
                        })
                    })
                    .collect();
                serde_json::to_writer_pretty(&mut *out, &items)?;
                writeln!(out)?;
            } else {
                let rows: Vec<Vec<String>> = toks
                    .iter()
                    .map(|t| {
                        vec![
                            t.id.clone(),
                            t.can_delete.to_string(),
                            t.can_delete_repo.to_string(),
                            if t.repos.is_empty() {
                                "*".to_string()
                            } else {
                                t.repos.join(",")
                            },
                            t.expires_unix
                                .map(|u| u.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                        ]
                    })
                    .collect();
                write_table(
                    &["ID", "CanDelete", "CanDeleteRepo", "Repos", "ExpiresUnix"],
                    &rows,
                    ansi_color,
                    out,
                )?;
            }
            Ok(false)
        }
        TokenSubcommand::Add {
            id,
            can_delete,
            can_delete_repo,
            repos,
            expires_in,
            public_url,
        } => {
            let tid = id.trim();
            if tid.is_empty() {
                bail!("token id must not be empty");
            }
            if grp.tokens.iter().any(|t| t.id == tid) {
                bail!("capability token {tid:?} already exists in group {group_name:?}");
            }
            for r in repos {
                validate_repo_or_group_name(r).map_err(anyhow::Error::msg)?;
            }
            let expires_unix = if let Some(dur_raw) = expires_in {
                let dur = parse_duration(dur_raw).map_err(anyhow::Error::msg)?;
                if dur.is_zero() {
                    bail!("--expires-in must be greater than zero");
                }
                Some(unix_now_secs().saturating_add(dur.as_secs()))
            } else {
                None
            };
            let secret = prepared
                .secret
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing generated token secret"))?;
            let token_hash = prepared
                .token_hash
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing generated token hash"))?;
            grp.tokens.push(CapabilityTokenConfig {
                id: tid.to_string(),
                token_hash,
                can_delete: *can_delete,
                can_delete_repo: *can_delete_repo,
                repos: repos.clone(),
                expires_unix,
            });

            let base = public_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://backup.example.com")
                .trim_end_matches('/');
            let sample_repo = repos.first().map(String::as_str).unwrap_or("my-repo");
            let url_template = format!("rest:{base}/t/{secret}/{sample_repo}/");

            if json_mode {
                let payload = serde_json::json!({
                    "group": group_name,
                    "id": tid,
                    "token": secret,
                    "can_delete": can_delete,
                    "can_delete_repo": can_delete_repo,
                    "repos": repos,
                    "expires_unix": expires_unix,
                    "url_template": url_template,
                });
                serde_json::to_writer_pretty(&mut *out, &payload)?;
                writeln!(out)?;
            } else {
                writeln!(out, "Added capability token {tid:?} for group {group_name:?}")?;
                writeln!(out, "  token (shown once): {secret}")?;
                writeln!(out, "  repository template: {url_template}")?;
            }
            Ok(true)
        }
        TokenSubcommand::Revoke { id } => {
            let tid = id.trim();
            let before = grp.tokens.len();
            grp.tokens.retain(|t| t.id != tid);
            if grp.tokens.len() == before {
                bail!("capability token {tid:?} not found in group {group_name:?}");
            }
            writeln!(out, "Revoked capability token {tid:?} from group {group_name:?}")?;
            Ok(true)
        }
    }
}

fn run_portal_user_ops(
    cfg: &mut AuthConfigFile,
    cmd: &PortalUserSubcommand,
    prepared: &PreparedInputs,
    json_mode: bool,
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    match cmd {
        PortalUserSubcommand::List => {
            let mut list = cfg.portal_users.clone();
            list.sort_by_key(|u| u.username.to_ascii_lowercase());
            if json_mode {
                let items: Vec<serde_json::Value> = list
                    .iter()
                    .map(|u| {
                        serde_json::json!({
                            "username": u.username,
                            "has_password": u.password_hash.is_some(),
                            "groups": u.groups,
                            "identities": u.identities,
                            "pinned_identities": u.pinned_identities,
                        })
                    })
                    .collect();
                serde_json::to_writer_pretty(&mut *out, &items)?;
                writeln!(out)?;
            } else {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|u| {
                        vec![
                            u.username.clone(),
                            if u.password_hash.is_some() {
                                "bcrypt".to_string()
                            } else {
                                "sso-only".to_string()
                            },
                            u.groups.join(","),
                            u.identities.join(","),
                            u.pinned_identities.len().to_string(),
                        ]
                    })
                    .collect();
                write_table(
                    &["Username", "Auth", "Groups", "Identities", "Pinned"],
                    &rows,
                    ansi_color,
                    out,
                )?;
            }
            Ok(false)
        }
        PortalUserSubcommand::Add {
            username,
            groups,
            identities,
            no_password,
            cost: _,
        } => {
            let canonical = normalize_portal_username(username).map_err(anyhow::Error::msg)?;
            if cfg
                .portal_users
                .iter()
                .any(|u| u.username.eq_ignore_ascii_case(&canonical))
            {
                bail!("portal user {canonical:?} already exists");
            }
            let password_hash = if *no_password {
                None
            } else {
                Some(
                    prepared
                        .password_hash
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("missing prepared password hash"))?,
                )
            };
            let mut norm_identities = Vec::with_capacity(identities.len());
            for ident in identities {
                norm_identities.push(normalize_portal_identity(ident).map_err(anyhow::Error::msg)?);
            }
            cfg.portal_users.push(PortalUserConfig {
                username: canonical.clone(),
                password_hash,
                groups: groups.clone(),
                identities: norm_identities,
                pinned_identities: Vec::new(),
            });
            writeln!(out, "Added portal user {canonical:?}")?;
            Ok(true)
        }
        PortalUserSubcommand::Remove { username } => {
            let canonical = normalize_portal_username(username).map_err(anyhow::Error::msg)?;
            let before = cfg.portal_users.len();
            cfg.portal_users
                .retain(|u| !u.username.eq_ignore_ascii_case(&canonical));
            if cfg.portal_users.len() == before {
                bail!("portal user {canonical:?} not found");
            }
            writeln!(out, "Removed portal user {canonical:?}")?;
            Ok(true)
        }
        PortalUserSubcommand::Passwd {
            username,
            cost: _,
            clear,
        } => {
            let canonical = normalize_portal_username(username).map_err(anyhow::Error::msg)?;
            let Some(u) = cfg
                .portal_users
                .iter_mut()
                .find(|u| u.username.eq_ignore_ascii_case(&canonical))
            else {
                bail!("portal user {canonical:?} not found");
            };
            u.password_hash = if *clear {
                None
            } else {
                Some(
                    prepared
                        .password_hash
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("missing prepared password hash"))?,
                )
            };
            writeln!(
                out,
                "{} password for portal user {canonical:?}",
                if *clear { "Cleared" } else { "Updated" }
            )?;
            Ok(true)
        }
        PortalUserSubcommand::Set {
            username,
            groups,
            add_group,
            remove_group,
            add_identity,
            remove_identity,
            clear_pinned,
        } => {
            let canonical = normalize_portal_username(username).map_err(anyhow::Error::msg)?;
            let Some(u) = cfg
                .portal_users
                .iter_mut()
                .find(|u| u.username.eq_ignore_ascii_case(&canonical))
            else {
                bail!("portal user {canonical:?} not found");
            };
            if groups.is_empty()
                && add_group.is_empty()
                && remove_group.is_empty()
                && add_identity.is_empty()
                && remove_identity.is_empty()
                && !*clear_pinned
            {
                bail!("specify at least one field to update on portal user {canonical:?}");
            }
            if !groups.is_empty() {
                u.groups = groups.clone();
            }
            for g in add_group {
                if !u.groups.iter().any(|existing| existing == g) {
                    u.groups.push(g.clone());
                }
            }
            for g in remove_group {
                u.groups.retain(|existing| existing != g);
            }
            for ident in add_identity {
                let norm = normalize_portal_identity(ident).map_err(anyhow::Error::msg)?;
                if !u.identities.contains(&norm) {
                    u.identities.push(norm);
                }
            }
            for ident in remove_identity {
                let norm = normalize_portal_identity(ident).map_err(anyhow::Error::msg)?;
                u.identities.retain(|existing| existing != &norm);
            }
            if *clear_pinned {
                u.pinned_identities.clear();
            }
            writeln!(out, "Updated portal user {canonical:?}")?;
            Ok(true)
        }
    }
}

fn run_portal_provider_ops(
    cfg: &mut AuthConfigFile,
    cmd: &PortalProviderSubcommand,
    json_mode: bool,
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    match cmd {
        PortalProviderSubcommand::List => {
            let mut list = cfg.portal_providers.clone();
            list.sort_by(|a, b| a.id.cmp(&b.id));
            if json_mode {
                let items: Vec<serde_json::Value> = list
                    .iter()
                    .map(|p| {
                        let secret_kind = if p.client_secret.is_some() {
                            "inline"
                        } else if p.client_secret_file.is_some() {
                            "file"
                        } else if p.client_secret_env.is_some() {
                            "env"
                        } else {
                            "none"
                        };
                        serde_json::json!({
                            "id": p.id,
                            "kind": p.kind.as_str(),
                            "display_name": p.display_name,
                            "issuer": p.issuer,
                            "client_id": p.client_id,
                            "secret_source": secret_kind,
                            "groups_claim": p.groups_claim,
                            "group_prefix": p.group_prefix,
                        })
                    })
                    .collect();
                serde_json::to_writer_pretty(&mut *out, &items)?;
                writeln!(out)?;
            } else {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|p| {
                        vec![
                            p.id.clone(),
                            p.kind.as_str().to_string(),
                            p.display_name.clone().unwrap_or_else(|| "-".to_string()),
                            p.client_id.clone(),
                            p.issuer.clone().unwrap_or_else(|| "-".to_string()),
                        ]
                    })
                    .collect();
                write_table(
                    &["ID", "Kind", "Display Name", "Client ID", "Issuer"],
                    &rows,
                    ansi_color,
                    out,
                )?;
            }
            Ok(false)
        }
        PortalProviderSubcommand::Add {
            id,
            kind,
            client_id,
            display_name,
            issuer,
            client_secret,
            client_secret_file,
            client_secret_env,
            groups_claim,
            group_prefix,
        } => {
            let pid = id.trim();
            validate_portal_provider_id(pid).map_err(anyhow::Error::msg)?;
            if cfg.portal_providers.iter().any(|p| p.id == pid) {
                bail!("portal provider {pid:?} already exists");
            }
            let parsed_kind: PortalProviderKind = kind.parse().map_err(anyhow::Error::msg)?;
            cfg.portal_providers.push(PortalProviderConfig {
                id: pid.to_string(),
                kind: parsed_kind,
                display_name: display_name.clone(),
                issuer: issuer.clone(),
                client_id: client_id.trim().to_string(),
                client_secret: client_secret.clone(),
                client_secret_file: client_secret_file.clone(),
                client_secret_env: client_secret_env.clone(),
                groups_claim: groups_claim.clone(),
                group_prefix: group_prefix.clone(),
            });
            writeln!(out, "Added portal provider {pid:?} ({})", parsed_kind.as_str())?;
            Ok(true)
        }
        PortalProviderSubcommand::Remove { id } => {
            let pid = id.trim();
            let before = cfg.portal_providers.len();
            cfg.portal_providers.retain(|p| p.id != pid);
            if cfg.portal_providers.len() == before {
                bail!("portal provider {pid:?} not found");
            }
            writeln!(out, "Removed portal provider {pid:?}")?;
            Ok(true)
        }
    }
}

fn run_portal_invite_ops(
    cfg: &mut AuthConfigFile,
    cmd: &PortalInviteSubcommand,
    prepared: &PreparedInputs,
    json_mode: bool,
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    match cmd {
        PortalInviteSubcommand::List => {
            let mut list = cfg.portal_invites.clone();
            list.sort_by(|a, b| a.id.cmp(&b.id));
            if json_mode {
                let items: Vec<serde_json::Value> = list
                    .iter()
                    .map(|inv| {
                        serde_json::json!({
                            "id": inv.id,
                            "username": inv.username,
                            "groups": inv.groups,
                            "expires_unix": inv.expires_unix,
                        })
                    })
                    .collect();
                serde_json::to_writer_pretty(&mut *out, &items)?;
                writeln!(out)?;
            } else {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|inv| {
                        vec![
                            inv.id.clone(),
                            inv.username.clone(),
                            inv.groups.join(","),
                            inv.expires_unix.to_string(),
                        ]
                    })
                    .collect();
                write_table(
                    &["ID", "Username", "Groups", "ExpiresUnix"],
                    &rows,
                    ansi_color,
                    out,
                )?;
            }
            Ok(false)
        }
        PortalInviteSubcommand::Create {
            username,
            groups,
            id,
            ttl,
            public_url,
        } => {
            let canonical = normalize_portal_username(username).map_err(anyhow::Error::msg)?;
            let dur = match ttl {
                Some(raw) => {
                    let d = parse_duration(raw).map_err(anyhow::Error::msg)?;
                    if d.is_zero() || d > MAX_PORTAL_INVITE_TTL {
                        bail!("invite TTL must be between 1s and 30d");
                    }
                    d
                }
                None => DEFAULT_PORTAL_INVITE_TTL,
            };
            let now = unix_now_secs();
            let expires_unix = now.saturating_add(dur.as_secs());
            let invite_id = match id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(explicit) => explicit.to_string(),
                None => format!("inv-{canonical}-{now}"),
            };
            if cfg.portal_invites.iter().any(|i| i.id == invite_id) {
                bail!("portal invite {invite_id:?} already exists");
            }
            let secret = prepared
                .secret
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing generated invite secret"))?;
            let token_hash = prepared
                .token_hash
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing generated invite hash"))?;

            cfg.portal_invites.push(PortalInviteConfig {
                id: invite_id.clone(),
                token_hash,
                username: canonical.clone(),
                groups: groups.clone(),
                expires_unix,
            });

            let base = public_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://backup.example.com")
                .trim_end_matches('/');
            let invite_url = format!("{base}/portal/invite/{secret}");

            if json_mode {
                let payload = serde_json::json!({
                    "id": invite_id,
                    "username": canonical,
                    "groups": groups,
                    "expires_unix": expires_unix,
                    "invite_secret": secret,
                    "invite_url": invite_url,
                });
                serde_json::to_writer_pretty(&mut *out, &payload)?;
                writeln!(out)?;
            } else {
                writeln!(out, "Created portal invite {invite_id:?} for {canonical:?}")?;
                writeln!(out, "  invite link (shown once): {invite_url}")?;
                writeln!(out, "  expires_unix:               {expires_unix}")?;
            }
            Ok(true)
        }
        PortalInviteSubcommand::Revoke { id } => {
            let iid = id.trim();
            let before = cfg.portal_invites.len();
            cfg.portal_invites.retain(|i| i.id != iid);
            if cfg.portal_invites.len() == before {
                bail!("portal invite {iid:?} not found");
            }
            writeln!(out, "Revoked portal invite {iid:?}")?;
            Ok(true)
        }
    }
}

/// Testable core for `megarest config` accepting explicit streams and password reader.
pub fn run_config_with_io<R: BufRead>(
    args: ConfigArgs,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut prompt_hash = |cost: u32| -> anyhow::Result<String> {
        let c = validate_bcrypt_cost(cost).map_err(anyhow::Error::msg)?;
        let pw =
            read_password_from_reader(stdin_is_tty, reader, err_out).map_err(anyhow::Error::msg)?;
        hash_password_str(&pw, c).map_err(anyhow::Error::msg)
    };
    run_config_inner(args, stdout_is_tty, &mut prompt_hash, out)
}

/// Async ConfigStore-backed `megarest config ...` runner (supports Local, QUIC & S3 ConfigStore).
pub async fn run_config_with_store<R: BufRead>(
    args: ConfigArgs,
    store: &ConfigStore,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut prompt_hash = |cost: u32| -> anyhow::Result<String> {
        let c = validate_bcrypt_cost(cost).map_err(anyhow::Error::msg)?;
        let pw =
            read_password_from_reader(stdin_is_tty, reader, err_out).map_err(anyhow::Error::msg)?;
        hash_password_str(&pw, c).map_err(anyhow::Error::msg)
    };
    let prepared = prepare_command_inputs(&args.command, &mut prompt_hash)?;
    let ansi_color = stdout_is_tty && !args.json;
    let create_if_missing = command_creates_if_missing(&args.command);

    if !command_mutates(&args.command) {
        let mut cfg = match store.load(ConfigTarget::Config).await {
            Ok(s) => AuthConfigFile::parse(&s.raw_toml).map_err(anyhow::Error::msg)?,
            Err(ConfigStoreError::NotFound(_)) if create_if_missing => AuthConfigFile::default(),
            Err(e) => bail!("{e}"),
        };
        let _ = apply_config_command(
            &mut cfg,
            &args.command,
            &prepared,
            args.json,
            ansi_color,
            out,
        )?;
        return Ok(());
    }

    let mut rendered_buf = Vec::new();
    let cmd = args.command.clone();
    let json = args.json;

    // Seed empty config on first creation when absent in S3/local store.
    if create_if_missing && matches!(store.load(ConfigTarget::Config).await, Err(ConfigStoreError::NotFound(_))) {
        store
            .save_raw_cas(ConfigTarget::Config, String::new(), None)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    store
        .update_auth_config(3, |doc| {
            rendered_buf.clear();
            apply_config_command(doc, &cmd, &prepared, json, ansi_color, &mut rendered_buf)
                .map_err(|e| ConfigStoreError::Validation(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    out.write_all(&rendered_buf)?;
    Ok(())
}

/// CLI entrypoint for `megarest config ...` (auto-routes to S3 ConfigStore when configured).
pub fn run_config(args: ConfigArgs) -> anyhow::Result<()> {
    let stdout_is_tty = std::io::stdout().is_terminal();
    let app_cfg = Config::from_env().ok();
    if let Some(ref cfg) = app_cfg
        && let Some(ref s3_cfg) = cfg.config_s3
    {
        let validator = ConfigValidator::new(
            cfg.storage.base_path.clone(),
            cfg.storage.pack_target_size,
            Some(s3_cfg.clone()),
        )
        .with_bcachefs_defaults(
            cfg.storage.bcachefs_default_schedule,
            cfg.storage.bcachefs_default_retention.clone(),
        );
        let store = ConfigStore::s3_from_config(s3_cfg, validator)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let stdin_tty = std::io::stdin().is_terminal();
        let mut stdin = std::io::stdin().lock();
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        return runtime.block_on(run_config_with_store(
            args,
            &store,
            stdin_tty,
            stdout_is_tty,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        ));
    }

    let mut prompt_hash = |cost: u32| -> anyhow::Result<String> {
        hash_password_stdio(cost).map_err(anyhow::Error::msg)
    };
    let mut stdout = std::io::stdout().lock();
    run_config_inner(args, stdout_is_tty, &mut prompt_hash, &mut stdout)
}

fn run_config_inner(
    args: ConfigArgs,
    stdout_is_tty: bool,
    hash_prompt: &mut dyn FnMut(u32) -> anyhow::Result<String>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let create_if_missing = command_creates_if_missing(&args.command);
    let mut cfg = load_config(&args.config, create_if_missing)?;
    let ansi_color = stdout_is_tty && !args.json;
    let prepared = prepare_command_inputs(&args.command, hash_prompt)?;
    let mut buf = Vec::new();
    let dirty = apply_config_command(
        &mut cfg,
        &args.command,
        &prepared,
        args.json,
        ansi_color,
        &mut buf,
    )?;

    if dirty {
        if let Some(ref mut meta) = cfg.meta {
            meta.version = meta.version.saturating_add(1);
            meta.updated_unix = unix_now_secs();
        }
        save_config_atomic(&args.config, &cfg)?;
    }
    out.write_all(&buf)?;
    Ok(())
}
