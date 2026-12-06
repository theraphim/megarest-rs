//! CLI management tool for `config.toml` (`megarest config ...`) with deterministic sorting,
//! TTY-aware formatting / `--json` output, and permission- + owner-preserving atomic saves.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};
use clap::{Args, Subcommand, ValueEnum};

use crate::auth::{AuthConfigFile, BackendKind, GroupConfig, UserConfig};
use crate::config::{parse_bytes, validate_pack_target_size};
use crate::storage::validate_repo_or_group_name;

use super::hash::{DEFAULT_BCRYPT_COST, hash_password_stdio, hash_password_str, read_password_from_reader, validate_bcrypt_cost};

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
    /// Manage groups and group-scoped users
    Group(GroupCmd),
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
    },
    /// Remove a group
    Remove { name: String },
    /// Manage users within a group
    User(GroupUserCmd),
}

#[derive(Debug, Clone, Args)]
pub struct GroupUserCmd {
    #[arg(long, short = 'g', global = true, help = "Group name (required)")]
    pub group: Option<String>,

    #[command(subcommand)]
    pub command: UserSubcommand,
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
    for grp in cfg.groups.values_mut() {
        grp.users.sort_by(|a, b| a.name.cmp(&b.name));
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

fn write_table(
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

/// CLI entrypoint for `megarest config ...`.
pub fn run_config(args: ConfigArgs) -> anyhow::Result<()> {
    let stdout_is_tty = std::io::stdout().is_terminal();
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
    let create_if_missing = matches!(
        &args.command,
        ConfigSubcommand::User(UserCmd {
            command: UserSubcommand::Add { .. }
        }) | ConfigSubcommand::Group(GroupCmd {
            command: GroupSubcommand::Create { .. }
        })
    );
    let mut cfg = load_config(&args.config, create_if_missing)?;
    let ansi_color = stdout_is_tty && !args.json;

    let dirty = match args.command {
        ConfigSubcommand::User(u) => run_user_ops(
            &mut cfg.users,
            u.command,
            "global",
            args.json,
            ansi_color,
            hash_prompt,
            out,
        )?,
        ConfigSubcommand::Group(g) => match g.command {
            GroupSubcommand::List => {
                if args.json {
                    let items: Vec<serde_json::Value> = cfg
                        .groups
                        .iter()
                        .map(|(name, grp)| {
                            serde_json::json!({
                                "name": name,
                                "backend": backend_label(&cfg, grp),
                                "user_count": grp.users.len(),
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
                                backend_label(&cfg, grp),
                                grp.users.len().to_string(),
                            ]
                        })
                        .collect();
                    write_table(&["Name", "Backend", "User Count"], &rows, ansi_color, out)?;
                }
                false
            }
            GroupSubcommand::Create {
                name,
                backend,
                pack_target_size,
            } => {
                validate_repo_or_group_name(&name).map_err(anyhow::Error::msg)?;
                if cfg.groups.contains_key(&name) {
                    bail!("group {name:?} already exists");
                }
                if let Some(ref sz) = pack_target_size {
                    let bytes = parse_bytes(sz).map_err(anyhow::Error::msg)?;
                    validate_pack_target_size(bytes).map_err(anyhow::Error::msg)?;
                }
                cfg.groups.insert(
                    name.clone(),
                    GroupConfig {
                        backend: backend.map(Into::into),
                        pack_target_size,
                        ..GroupConfig::default()
                    },
                );
                writeln!(out, "Created group {name:?}")?;
                true
            }
            GroupSubcommand::Remove { name } => {
                if cfg.groups.remove(&name).is_none() {
                    bail!("group {name:?} not found");
                }
                writeln!(out, "Removed group {name:?}")?;
                true
            }
            GroupSubcommand::User(gu) => {
                let group_name = gu
                    .group
                    .ok_or_else(|| anyhow::anyhow!("missing required option --group <NAME>"))?;
                let Some(grp) = cfg.groups.get_mut(&group_name) else {
                    bail!("group {group_name:?} not found");
                };
                let scope = format!("group {group_name:?}");
                run_user_ops(
                    &mut grp.users,
                    gu.command,
                    &scope,
                    args.json,
                    ansi_color,
                    hash_prompt,
                    out,
                )?
            }
        },
    };

    if dirty {
        save_config_atomic(&args.config, &cfg)?;
    }
    Ok(())
}
