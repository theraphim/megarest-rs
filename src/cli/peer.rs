//! CLI subcommands for peer setup, validation, v1 -> v2 migration, status,
//! resync, per-group break-glass fencing, and targeted peer rebootstrap
//! (`megarest peer ...`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use sha2::{Digest, Sha256};

use crate::auth::{AuthCompileDefaults, AuthConfigFile, CompiledAuth};
use crate::config::{DEFAULT_PACK_TARGET_SIZE, parse_bytes, validate_pack_target_size};
use crate::http::install_crypto_provider;
use crate::http::ranges::format_rfc3339_ns;
use crate::peer::config::{PeerGroupRole, PeersConfig, validate_node_or_peer_name};
use crate::peer::{PeerKeyAlg, generate_self_signed_peer_cert, write_peer_cert_files};
use crate::storage::peer_state::{PEER_STATE_FILENAME, PeerStateStore, push_recent_sha256};
use crate::storage::{parse_hex_sha256, unix_now_secs, validate_repo_or_group_name};

use super::cfgtool::write_table;
use super::hash::read_password_from_reader;

pub const CONFIRM_BREAK_GLASS: &str = "ENABLE STANDALONE MODE";
pub const CONFIRM_REBOOTSTRAP: &str = "REBOOTSTRAP FROM PEER";

const ZERO_ORIGIN_NODE_HEX: &str = "00000000000000000000000000000000";
const DEFAULT_SYSCONFIG_PATH: &str = "/etc/sysconfig/megarest";
const DEFAULT_CONFIG_FILE_PATH: &str = "/etc/megarest/config.toml";
const DEFAULT_PEERS_FILE_PATH: &str = "/etc/megarest/peers.toml";
const DEFAULT_BASE_PATH: &str = "/var/lib/megarest";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Args)]
pub struct PeerArgs {
    #[command(subcommand)]
    pub command: PeerCommand,
}

#[derive(Debug, Clone, Args, Default)]
pub struct PeerConnArgs {
    /// Mounted storage base path containing `.peer-state.redb`
    #[arg(long, env = "MEGAREST_BASE_PATH", default_value = "/var/lib/megarest")]
    pub base_path: PathBuf,
    /// Running Admin UI base URL (e.g., `http://127.0.0.1:9000` or `http://127.0.0.1:8080/admin`)
    #[arg(long, env = "MEGAREST_ADMIN_URL")]
    pub admin_url: Option<String>,
    /// Admin UI operator username when connecting to `--admin-url`
    #[arg(long, env = "MEGAREST_ADMIN_USER", default_value = "admin")]
    pub admin_user: String,
    /// Admin UI operator password when connecting to `--admin-url` (prompts/stdin if omitted)
    #[arg(long, env = "MEGAREST_ADMIN_PASSWORD")]
    pub admin_password: Option<String>,
    /// Output JSON instead of human-readable text
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PeerCommand {
    /// Generate a pinned self-signed ML-DSA-65/87 mTLS identity certificate and private key
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "ml-dsa-65")]
        alg: String,
        #[arg(long, default_value = "megarest-peer")]
        cn: String,
        #[arg(long, default_value_t = 7300)]
        days: u32,
        #[arg(long)]
        force: bool,
    },
    /// Initialize `$MEGAREST_BASE_PATH/.peer-state.redb` on a mounted storage pool
    Init {
        /// Mounted storage base path
        #[arg(
            long,
            env = "MEGAREST_BASE_PATH",
            default_value = "/var/lib/megarest"
        )]
        base_path: PathBuf,
    },
    /// Validate `peers.toml` syntax, pin uniqueness, role mappings, and `config.toml` placement
    Validate {
        /// Path to node-local `peers.toml`
        #[arg(
            long,
            env = "MEGAREST_PEERS_FILE",
            default_value = DEFAULT_PEERS_FILE_PATH
        )]
        peers_file: PathBuf,
        /// Optional path to `config.toml` for placement cross-checks
        #[arg(long, env = "MEGAREST_AUTH_CONFIG_FILE")]
        config_file: Option<PathBuf>,
        /// Storage base path used when cross-checking `config.toml`
        #[arg(long, env = "MEGAREST_BASE_PATH", default_value = DEFAULT_BASE_PATH)]
        base_path: PathBuf,
        /// Output JSON instead of human-readable text
        #[arg(long)]
        json: bool,
    },
    /// Convert an existing 2-node `megarest-peer-v1` setup to `megarest-peer-v2` offline
    Migrate {
        /// Canonical local node name (`^[a-z0-9][a-z0-9._-]{0,63}$`)
        #[arg(long)]
        node_name: String,
        /// Remote peer name (`^[a-z0-9][a-z0-9._-]{0,63}$`)
        #[arg(long)]
        peer_name: String,
        /// Path to sysconfig environment file
        #[arg(long, default_value = DEFAULT_SYSCONFIG_PATH)]
        sysconfig: PathBuf,
        /// Path to `config.toml` (defaults to sysconfig `MEGAREST_AUTH_CONFIG_FILE` or `/etc/megarest/config.toml`)
        #[arg(long)]
        config_file: Option<PathBuf>,
        /// Destination path for generated `peers.toml`
        #[arg(long, default_value = DEFAULT_PEERS_FILE_PATH)]
        peers_out: PathBuf,
        /// Storage base path (defaults to sysconfig `MEGAREST_BASE_PATH` or `/var/lib/megarest`)
        #[arg(long)]
        base_path: Option<PathBuf>,
        /// Override remote peer ML-DSA leaf cert SHA-256 hex digest (else env or sysconfig `MEGAREST_PEER_CERT_SHA256`)
        #[arg(long)]
        peer_cert_sha256: Option<String>,
        /// Override remote peer QUIC `host:port` endpoint (else env or sysconfig `MEGAREST_PEER_ENDPOINT`)
        #[arg(long)]
        peer_endpoint: Option<String>,
        /// Replication profile name for the migrated node pair
        #[arg(long, default_value = "pair")]
        profile_name: String,
        /// Assign ownership of a v1 `replicate = false` local group as `<group>=<node>` (repeatable)
        #[arg(long = "local-group-owner")]
        local_group_owners: Vec<String>,
        /// Allow overwriting an existing `--peers-out` file when applying
        #[arg(long)]
        force: bool,
        /// Preview diffs without modifying any file (default when `--apply` is omitted)
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Write backups, `peers.toml`, rewritten `config.toml`, sysconfig, and migrate `.peer-state.redb`
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
    },
    /// Show peer replication status (live via `--admin-url`, or offline `.peer-state.redb`)
    Status {
        /// Optional peer name filter
        #[arg(long)]
        peer: Option<String>,
        #[command(flatten)]
        conn: PeerConnArgs,
    },
    /// Trigger an immediate peer reconciliation/resync (optionally scoped by `--peer`, `--group`, or `GROUP/REPO`)
    Resync {
        /// Optional `GROUP/REPO` target; omit to resync all replicated repositories
        target: Option<String>,
        /// Optional peer name filter
        #[arg(long)]
        peer: Option<String>,
        /// Optional group name filter (mutually exclusive with `GROUP/REPO`)
        #[arg(long, conflicts_with = "target")]
        group: Option<String>,
        #[command(flatten)]
        conn: PeerConnArgs,
    },
    /// Fence one peer or enable standalone mode for a single group (`group_epoch += 1`)
    BreakGlass {
        /// Target replicated group name
        #[arg(long)]
        group: String,
        /// Evict and fence a single peer for `--group` (keeps remaining active peers syncing)
        #[arg(long, required_unless_present = "all", conflicts_with = "all")]
        fence_peer: Option<String>,
        /// Fence all peers and enable standalone mode for `--group` only
        #[arg(long, required_unless_present = "fence_peer", conflicts_with = "fence_peer")]
        all: bool,
        /// Must match `"ENABLE STANDALONE MODE"`
        #[arg(long, default_value = "")]
        confirm: String,
        #[command(flatten)]
        conn: PeerConnArgs,
    },
    /// Reset cursors and rebootstrap a single group cleanly from the specified peer
    Rebootstrap {
        /// Target group name
        #[arg(long)]
        group: String,
        /// Surviving peer name to rebootstrap from
        #[arg(long = "from")]
        from: String,
        /// Must match `"REBOOTSTRAP FROM PEER"`
        #[arg(long, default_value = "")]
        confirm: String,
        /// Optional target `group_epoch` to adopt from the surviving peer
        #[arg(long)]
        epoch: Option<u64>,
        /// Perform offline reset directly against `$MEGAREST_BASE_PATH/.peer-state.redb`
        #[arg(long)]
        offline: bool,
        #[command(flatten)]
        conn: PeerConnArgs,
    },
}

fn fmt_unix(ts: u64) -> String {
    if ts == 0 {
        "-".to_string()
    } else {
        format_rfc3339_ns((ts as i64).saturating_mul(1_000_000_000))
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                utf8_percent_encode(k, NON_ALPHANUMERIC),
                utf8_percent_encode(v, NON_ALPHANUMERIC)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_origin(base_url: &str) -> anyhow::Result<String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let Some(scheme_end) = trimmed.find("://") else {
        bail!("invalid --admin-url {base_url:?}: expected http:// or https:// URL");
    };
    let rest_start = scheme_end + 3;
    let host_end = trimmed[rest_start..]
        .find('/')
        .map(|i| rest_start + i)
        .unwrap_or(trimmed.len());
    if host_end <= rest_start {
        bail!("invalid --admin-url {base_url:?}: missing host");
    }
    Ok(trimmed[..host_end].to_string())
}

fn escape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn unquote_sysconfig_value(raw: &str) -> String {
    let val = raw.trim();
    if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
        return val[1..val.len() - 1].to_string();
    }
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        let inner = &val[1..val.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    val.to_string()
}

/// Split a sysconfig assignment line into `(indent, export_prefix, key, raw_value)` if active.
fn split_sysconfig_assignment(line: &str) -> Option<(&str, &str, &str, &str)> {
    let trimmed_start = line.trim_start();
    if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
        return None;
    }
    let indent = &line[..line.len() - trimmed_start.len()];
    let (export_prefix, rest) = if let Some(after) = trimmed_start.strip_prefix("export ") {
        let ws_len = trimmed_start.len() - after.len();
        (&trimmed_start[..ws_len], after.trim_start())
    } else if let Some(after) = trimmed_start.strip_prefix("export\t") {
        let ws_len = trimmed_start.len() - after.len();
        (&trimmed_start[..ws_len], after.trim_start())
    } else {
        ("", trimmed_start)
    };
    let (k, v) = rest.split_once('=')?;
    let key = k.trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some((indent, export_prefix, key, v))
}

fn parse_sysconfig_map(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let clean = line.trim_end_matches('\r');
        if let Some((_indent, _export, key, raw_val)) = split_sysconfig_assignment(clean) {
            map.insert(key.to_string(), unquote_sysconfig_value(raw_val));
        }
    }
    map
}

fn rewrite_sysconfig(raw: &str, peers_out: &Path) -> String {
    let peers_out_str = peers_out.display().to_string();
    let peers_out_escaped = escape_double_quoted(&peers_out_str);
    let mut out_lines = Vec::new();
    let mut saw_peers_file = false;

    for line in raw.lines() {
        let clean = line.trim_end_matches('\r');
        if let Some((indent, export_prefix, key, _raw_val)) = split_sysconfig_assignment(clean) {
            match key {
                "MEGAREST_PEER_ENDPOINT" | "MEGAREST_PEER_CERT_SHA256" => {
                    let trimmed = clean.trim_start();
                    out_lines.push(format!("{indent}# {trimmed}  # migrated to {peers_out_str}"));
                }
                "MEGAREST_PEERS_FILE" => {
                    saw_peers_file = true;
                    out_lines.push(format!(
                        "{indent}{export_prefix}MEGAREST_PEERS_FILE=\"{peers_out_escaped}\""
                    ));
                }
                _ => out_lines.push(clean.to_string()),
            }
        } else {
            out_lines.push(clean.to_string());
        }
    }

    if !saw_peers_file {
        out_lines.push(format!("MEGAREST_PEERS_FILE=\"{peers_out_escaped}\""));
    }

    let mut out = out_lines.join("\n");
    out.push('\n');
    out
}

fn build_peers_toml(
    node_name: &str,
    peer_name: &str,
    cert_sha256_hex: &str,
    endpoint: Option<&str>,
) -> anyhow::Result<String> {
    let mut out = String::new();
    out.push_str(&format!(
        "node_name = {}\n\n[[peers]]\nname = {}\ncert_sha256 = {}\n",
        toml::Value::String(node_name.to_string()),
        toml::Value::String(peer_name.to_string()),
        toml::Value::String(cert_sha256_hex.to_string()),
    ));
    if let Some(ep) = endpoint {
        out.push_str(&format!(
            "endpoint = {}\n",
            toml::Value::String(ep.to_string())
        ));
    }
    out.push_str("sync_config = \"bidirectional\"\n");

    // Verify generated peers.toml parses and satisfies all runtime invariants.
    PeersConfig::from_toml_str(&out).context("validate generated peers.toml")?;
    Ok(out)
}

fn parse_local_group_owners(
    specs: &[String],
    node_name: &str,
    peer_name: &str,
) -> anyhow::Result<BTreeMap<String, String>> {
    let mut owners = BTreeMap::new();
    for spec in specs {
        let Some((raw_group, raw_owner)) = spec.split_once('=') else {
            bail!(
                "invalid --local-group-owner {spec:?}: expected <group>=<node>"
            );
        };
        let group = raw_group.trim();
        let owner = raw_owner.trim();
        validate_repo_or_group_name(group)
            .map_err(|e| anyhow::anyhow!("invalid group in --local-group-owner {spec:?}: {e}"))?;
        if owner != node_name && owner != peer_name {
            bail!(
                "invalid owner {owner:?} in --local-group-owner {spec:?}: must be {node_name:?} or {peer_name:?}"
            );
        }
        if let Some(prev) = owners.insert(group.to_string(), owner.to_string())
            && prev != owner
        {
            bail!(
                "conflicting --local-group-owner entries for group {group:?}: {prev:?} vs {owner:?}"
            );
        }
    }
    Ok(owners)
}

fn read_optional_bool_key(table: &mut toml::Table, key: &str, scope: &str) -> anyhow::Result<Option<bool>> {
    let Some(val) = table.remove(key) else {
        return Ok(None);
    };
    let Some(b) = val.as_bool() else {
        bail!("{scope}.{key} must be a boolean");
    };
    Ok(Some(b))
}

fn table_has_placement(table: &toml::Table) -> bool {
    table.contains_key("replication_profile")
        || table.contains_key("active")
        || table.contains_key("passive")
        || table.contains_key("archive")
}

struct RewrittenConfig {
    toml_text: String,
    version: u64,
    updated_unix: u64,
    sha256: [u8; 32],
    sha256_hex: String,
}

fn rewrite_config_v1_to_v2(
    raw_config: &str,
    node_name: &str,
    peer_name: &str,
    profile_name: &str,
    local_group_owners: &BTreeMap<String, String>,
) -> anyhow::Result<RewrittenConfig> {
    let mut root: toml::Table =
        toml::from_str(raw_config).context("parse existing config.toml")?;

    let mut pair = [node_name.to_string(), peer_name.to_string()];
    pair.sort();
    let expected_active = toml::Value::Array(vec![
        toml::Value::String(pair[0].clone()),
        toml::Value::String(pair[1].clone()),
    ]);

    // Validate/update [default] and extract v1 default replicate + backend.
    let (default_replicate, default_backend) = match root.get_mut("default") {
        Some(v) => {
            let def_tbl = v
                .as_table_mut()
                .ok_or_else(|| anyhow::anyhow!("[default] must be a TOML table"))?;
            let repl_opt = read_optional_bool_key(def_tbl, "replicate", "[default]")?;
            let backend = match def_tbl.get("backend") {
                None => "local".to_string(),
                Some(bv) => match bv.as_str() {
                    Some("local") => "local".to_string(),
                    Some("s3") => "s3".to_string(),
                    Some(other) => bail!("[default].backend has invalid value {other:?}"),
                    None => bail!("[default].backend must be a string"),
                },
            };
            let eff_repl = repl_opt.unwrap_or(true);
            if repl_opt.is_some() && table_has_placement(def_tbl) {
                bail!(
                    "[default] cannot combine legacy `replicate` with replication_profile/active/passive/archive"
                );
            }
            if eff_repl {
                if def_tbl.contains_key("active")
                    || def_tbl.contains_key("passive")
                    || def_tbl.contains_key("archive")
                {
                    bail!(
                        "[default] already specifies inline active/passive/archive; cannot set replication_profile = {profile_name:?}"
                    );
                }
                if let Some(existing_prof) = def_tbl.get("replication_profile").and_then(|v| v.as_str())
                    && existing_prof != profile_name
                {
                    bail!(
                        "[default].replication_profile is already {existing_prof:?} (conflicts with --profile-name {profile_name:?})"
                    );
                }
                def_tbl.insert(
                    "replication_profile".to_string(),
                    toml::Value::String(profile_name.to_string()),
                );
            }
            (eff_repl, backend)
        }
        None => {
            let mut def_tbl = toml::Table::new();
            def_tbl.insert(
                "replication_profile".to_string(),
                toml::Value::String(profile_name.to_string()),
            );
            root.insert("default".to_string(), toml::Value::Table(def_tbl));
            (true, "local".to_string())
        }
    };

    // Create/validate [replication_profiles.<profile_name>] with sorted node pair.
    let profiles_tbl = match root.get_mut("replication_profiles") {
        Some(v) => v
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("[replication_profiles] must be a TOML table"))?,
        None => {
            root.insert(
                "replication_profiles".to_string(),
                toml::Value::Table(toml::Table::new()),
            );
            root.get_mut("replication_profiles")
                .and_then(|v| v.as_table_mut())
                .expect("just inserted table")
        }
    };
    if let Some(existing) = profiles_tbl.get(profile_name) {
        let existing_tbl = existing.as_table().ok_or_else(|| {
            anyhow::anyhow!("[replication_profiles.{profile_name}] must be a TOML table")
        })?;
        let active_matches = existing_tbl.get("active") == Some(&expected_active);
        let passive_empty = existing_tbl
            .get("passive")
            .and_then(|v| v.as_array())
            .is_none_or(|a| a.is_empty());
        let archive_empty = existing_tbl
            .get("archive")
            .and_then(|v| v.as_array())
            .is_none_or(|a| a.is_empty());
        if !active_matches || !passive_empty || !archive_empty {
            bail!(
                "[replication_profiles.{profile_name}] already exists with different placement; choose another --profile-name"
            );
        }
    } else {
        let mut prof_tbl = toml::Table::new();
        prof_tbl.insert("active".to_string(), expected_active);
        profiles_tbl.insert(profile_name.to_string(), toml::Value::Table(prof_tbl));
    }

    // Rewrite every [groups.<g>] entry deterministically.
    let mut missing_owners: Vec<String> = Vec::new();
    let mut seen_groups: BTreeSet<String> = BTreeSet::new();
    if let Some(groups_val) = root.get_mut("groups") {
        let groups_tbl = groups_val
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("[groups] must be a TOML table"))?;
        for (group_name, gval) in groups_tbl.iter_mut() {
            validate_repo_or_group_name(group_name)
                .map_err(|e| anyhow::anyhow!("invalid group name {group_name:?}: {e}"))?;
            seen_groups.insert(group_name.clone());
            let scope = format!("[groups.{group_name}]");
            let g_tbl = gval
                .as_table_mut()
                .ok_or_else(|| anyhow::anyhow!("{scope} must be a TOML table"))?;
            let group_replicate = read_optional_bool_key(g_tbl, "replicate", &scope)?;
            let eff_backend = match g_tbl.get("backend") {
                None => default_backend.as_str(),
                Some(bv) => match bv.as_str() {
                    Some("local") => "local",
                    Some("s3") => "s3",
                    Some(other) => bail!("{scope}.backend has invalid value {other:?}"),
                    None => bail!("{scope}.backend must be a string"),
                },
            };

            if eff_backend == "s3" {
                if local_group_owners.contains_key(group_name) {
                    bail!(
                        "--local-group-owner was supplied for S3 group {group_name:?}; backend = \"s3\" groups must remain without placement fields"
                    );
                }
                continue;
            }

            if table_has_placement(g_tbl) {
                if group_replicate.is_some() {
                    bail!(
                        "{scope} cannot combine legacy `replicate` with replication_profile/active/passive/archive"
                    );
                }
                if local_group_owners.contains_key(group_name) {
                    bail!(
                        "--local-group-owner was supplied for group {group_name:?}, which already defines explicit placement"
                    );
                }
                continue;
            }

            let eff_replicate = group_replicate.unwrap_or(default_replicate);
            if eff_replicate {
                if local_group_owners.contains_key(group_name) {
                    bail!(
                        "--local-group-owner was supplied for replicated group {group_name:?} (expected only for local-only `replicate = false` groups)"
                    );
                }
                if !default_replicate {
                    g_tbl.insert(
                        "replication_profile".to_string(),
                        toml::Value::String(profile_name.to_string()),
                    );
                }
            } else if let Some(owner) = local_group_owners.get(group_name) {
                g_tbl.insert(
                    "active".to_string(),
                    toml::Value::Array(vec![toml::Value::String(owner.clone())]),
                );
            } else {
                missing_owners.push(group_name.clone());
            }
        }
    }

    let unknown_owners: Vec<&String> = local_group_owners
        .keys()
        .filter(|g| !seen_groups.contains(*g))
        .collect();
    if !unknown_owners.is_empty() {
        let names = unknown_owners
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        bail!("--local-group-owner references unknown group(s): {names}");
    }

    if !missing_owners.is_empty() {
        let hints = missing_owners
            .iter()
            .map(|g| format!("--local-group-owner {g}=<{node_name}|{peer_name}>"))
            .collect::<Vec<_>>()
            .join(" ");
        bail!(
            "local-only group(s) require explicit ownership so both nodes stay byte-identical: {} (pass {hints})",
            missing_owners.join(", ")
        );
    }

    // Set deterministic [meta] identical across both nodes.
    let (old_version, old_updated_unix) = match root.get("meta") {
        Some(v) => {
            let meta_tbl = v
                .as_table()
                .ok_or_else(|| anyhow::anyhow!("[meta] must be a TOML table"))?;
            let ver = match meta_tbl.get("version") {
                None => 0u64,
                Some(vv) => {
                    let i = vv
                        .as_integer()
                        .ok_or_else(|| anyhow::anyhow!("[meta].version must be an integer"))?;
                    u64::try_from(i)
                        .map_err(|_| anyhow::anyhow!("[meta].version must be non-negative"))?
                }
            };
            let ts = match meta_tbl.get("updated_unix") {
                None => 0u64,
                Some(tv) => {
                    let i = tv
                        .as_integer()
                        .ok_or_else(|| anyhow::anyhow!("[meta].updated_unix must be an integer"))?;
                    u64::try_from(i)
                        .map_err(|_| anyhow::anyhow!("[meta].updated_unix must be non-negative"))?
                }
            };
            (ver, ts)
        }
        None => (0u64, 0u64),
    };
    let new_version = old_version
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("[meta].version overflow"))?;
    let new_version_i64 = i64::try_from(new_version)
        .map_err(|_| anyhow::anyhow!("[meta].version exceeds TOML integer range"))?;
    let new_updated_i64 = i64::try_from(old_updated_unix)
        .map_err(|_| anyhow::anyhow!("[meta].updated_unix exceeds TOML integer range"))?;
    let mut new_meta = toml::Table::new();
    new_meta.insert("version".to_string(), toml::Value::Integer(new_version_i64));
    new_meta.insert(
        "updated_unix".to_string(),
        toml::Value::Integer(new_updated_i64),
    );
    new_meta.insert(
        "origin_node".to_string(),
        toml::Value::String(ZERO_ORIGIN_NODE_HEX.to_string()),
    );
    root.insert("meta".to_string(), toml::Value::Table(new_meta));

    let mut toml_text =
        toml::to_string_pretty(&root).context("serialize rewritten config.toml")?;
    if !toml_text.ends_with('\n') {
        toml_text.push('\n');
    }
    let sha256: [u8; 32] = Sha256::digest(toml_text.as_bytes()).into();
    let sha256_hex = hex::encode(sha256);

    Ok(RewrittenConfig {
        toml_text,
        version: new_version,
        updated_unix: old_updated_unix,
        sha256,
        sha256_hex,
    })
}

/// Probe whether `path` is unlocked without modifying bytes or timestamps.
/// Returns `Ok(true)` if unlocked, `Ok(false)` if locked by another process.
fn probe_file_not_locked(path: &Path) -> anyhow::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("open {} for lock probe", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        #[allow(unreachable_patterns)]
        if matches!(
            err.raw_os_error(),
            Some(libc::EWOULDBLOCK) | Some(libc::EAGAIN)
        ) {
            return Ok(false);
        }
        Err(err).with_context(|| format!("flock probe on {}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(true)
    }
}

fn save_bytes_atomic(path: &Path, bytes: &[u8], default_mode: u32) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("create parent directory {}", parent.display()))?;

    #[cfg(unix)]
    let existing_meta: Option<(u32, u32, u32)> = {
        use std::os::unix::fs::MetadataExt;
        match fs::metadata(path) {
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
        .unwrap_or("file");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res: anyhow::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create temporary file {}", tmp_path.display()))?;

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::PermissionsExt;
            let mode = existing_meta.map(|(m, _, _)| m).unwrap_or(default_mode);
            f.set_permissions(fs::Permissions::from_mode(mode))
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
        #[cfg(not(unix))]
        let _ = (default_mode, existing_meta);

        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);

        fs::rename(&tmp_path, path)
            .with_context(|| format!("rename {} -> {}", tmp_path.display(), path.display()))?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn backup_file_preserving_perms(src: &Path, ts: u64) -> anyhow::Result<PathBuf> {
    let parent = src
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = src
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid backup source path {}", src.display()))?;

    let mut dst = parent.join(format!("{name}.v1-backup-{ts}"));
    let mut n = 1u32;
    while dst.exists() {
        dst = parent.join(format!("{name}.v1-backup-{ts}-{n}"));
        n += 1;
    }

    let mut reader =
        File::open(src).with_context(|| format!("open {} for backup", src.display()))?;
    #[cfg(unix)]
    let (mode, uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        let m = reader
            .metadata()
            .with_context(|| format!("stat {}", src.display()))?;
        (m.mode() & 0o7777, m.uid(), m.gid())
    };

    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dst)
        .with_context(|| format!("create backup {}", dst.display()))?;

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        writer
            .set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {mode:#o} on {}", dst.display()))?;
        let rc = unsafe { libc::fchown(writer.as_raw_fd(), uid, gid) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EPERM) {
                return Err(err)
                    .with_context(|| format!("fchown {uid}:{gid} on {}", dst.display()));
            }
        }
    }

    std::io::copy(&mut reader, &mut writer)
        .with_context(|| format!("copy {} -> {}", src.display(), dst.display()))?;
    writer.sync_all()?;
    drop(writer);

    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(dst)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn render_unified_diff(label: &str, old_text: &str, new_text: &str) -> String {
    if old_text == new_text {
        return format!("--- a/{label}\n+++ b/{label}\n(no changes)\n");
    }
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    let mut ops: Vec<DiffOp<'_>> = Vec::new();
    if old_lines.len().saturating_mul(new_lines.len()) <= 400_000 {
        let n = old_lines.len();
        let m = new_lines.len();
        let mut dp = vec![vec![0u32; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i][j] = if old_lines[i] == new_lines[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < n && j < m {
            if old_lines[i] == new_lines[j] {
                ops.push(DiffOp::Equal(old_lines[i]));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                ops.push(DiffOp::Delete(old_lines[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(new_lines[j]));
                j += 1;
            }
        }
        while i < n {
            ops.push(DiffOp::Delete(old_lines[i]));
            i += 1;
        }
        while j < m {
            ops.push(DiffOp::Insert(new_lines[j]));
            j += 1;
        }
    } else {
        let mut prefix = 0;
        while prefix < old_lines.len()
            && prefix < new_lines.len()
            && old_lines[prefix] == new_lines[prefix]
        {
            prefix += 1;
        }
        let mut suffix = 0;
        while suffix < (old_lines.len() - prefix)
            && suffix < (new_lines.len() - prefix)
            && old_lines[old_lines.len() - 1 - suffix]
                == new_lines[new_lines.len() - 1 - suffix]
        {
            suffix += 1;
        }
        for &l in &old_lines[..prefix] {
            ops.push(DiffOp::Equal(l));
        }
        for &l in &old_lines[prefix..old_lines.len() - suffix] {
            ops.push(DiffOp::Delete(l));
        }
        for &l in &new_lines[prefix..new_lines.len() - suffix] {
            ops.push(DiffOp::Insert(l));
        }
        for &l in &old_lines[old_lines.len() - suffix..] {
            ops.push(DiffOp::Equal(l));
        }
    }

    const CTX: usize = 3;
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return format!("--- a/{label}\n+++ b/{label}\n(no line changes)\n");
    }

    // Precompute 1-based line numbers before each op.
    let mut old_pos = vec![1usize; ops.len() + 1];
    let mut new_pos = vec![1usize; ops.len() + 1];
    for (idx, op) in ops.iter().enumerate() {
        old_pos[idx + 1] = old_pos[idx] + usize::from(!matches!(op, DiffOp::Insert(_)));
        new_pos[idx + 1] = new_pos[idx] + usize::from(!matches!(op, DiffOp::Delete(_)));
    }

    let mut out = format!("--- a/{label}\n+++ b/{label}\n");
    let mut h_idx = 0;
    while h_idx < change_indices.len() {
        let start = change_indices[h_idx].saturating_sub(CTX);
        let mut end = (change_indices[h_idx] + CTX + 1).min(ops.len());
        h_idx += 1;
        while h_idx < change_indices.len() && change_indices[h_idx] <= end + CTX {
            end = (change_indices[h_idx] + CTX + 1).min(ops.len());
            h_idx += 1;
        }
        let o_start = old_pos[start];
        let o_count = old_pos[end] - o_start;
        let n_start = new_pos[start];
        let n_count = new_pos[end] - n_start;
        out.push_str(&format!("@@ -{o_start},{o_count} +{n_start},{n_count} @@\n"));
        for op in &ops[start..end] {
            match op {
                DiffOp::Equal(l) => {
                    out.push(' ');
                    out.push_str(l);
                    out.push('\n');
                }
                DiffOp::Delete(l) => {
                    out.push('-');
                    out.push_str(l);
                    out.push('\n');
                }
                DiffOp::Insert(l) => {
                    out.push('+');
                    out.push_str(l);
                    out.push('\n');
                }
            }
        }
    }
    out
}

struct AdminSession {
    client: reqwest::Client,
    base_url: String,
    origin: String,
    cookie: String,
}

impl AdminSession {
    async fn login<R: BufRead>(
        conn: &PeerConnArgs,
        admin_url: &str,
        stdin_is_tty: bool,
        reader: &mut R,
        err_out: &mut dyn Write,
    ) -> anyhow::Result<Self> {
        install_crypto_provider();
        let base_url = admin_url.trim().trim_end_matches('/').to_string();
        let origin = parse_origin(&base_url)?;
        let password = match &conn.admin_password {
            Some(pw) => pw.clone(),
            None => read_password_from_reader(stdin_is_tty, reader, err_out)
                .map_err(anyhow::Error::msg)?,
        };

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .use_rustls_tls()
            .build()
            .context("build HTTP client for admin UI")?;

        let body = form_encode(&[("username", &conn.admin_user), ("password", &password)]);
        let resp = client
            .post(format!("{base_url}/login"))
            .header(reqwest::header::ORIGIN, &origin)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .with_context(|| format!("logging into admin UI at {base_url}"))?;

        let status = resp.status();
        let mut session_cookie = None;
        let cookie_prefix = format!("{}=", crate::ui::auth::SESSION_COOKIE_NAME);
        for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
            if let Ok(s) = val.to_str()
                && let Some(kv) = s.split(';').next()
                && kv.trim_start().starts_with(&cookie_prefix)
            {
                session_cookie = Some(kv.trim().to_string());
            }
        }
        if !status.is_redirection() && !status.is_success() {
            let msg = resp.text().await.unwrap_or_default();
            bail!("admin UI login failed ({status}): {}", msg.trim());
        }
        let Some(cookie) = session_cookie else {
            bail!(
                "admin UI login succeeded ({status}) but returned no {} cookie",
                crate::ui::auth::SESSION_COOKIE_NAME
            );
        };

        Ok(Self {
            client,
            base_url,
            origin,
            cookie,
        })
    }

    async fn get_json(&self, path_and_query: &str) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!("{}{}", self.base_url, path_and_query))
            .header(reqwest::header::COOKIE, &self.cookie)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("GET {path_and_query}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            bail!(
                "admin UI request GET {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes).trim()
            );
        }
        serde_json::from_slice(&bytes).context("decode JSON response from admin UI")
    }

    async fn post_form_json(
        &self,
        path_and_query: &str,
        pairs: &[(&str, &str)],
    ) -> anyhow::Result<serde_json::Value> {
        let body = form_encode(pairs);
        let resp = self
            .client
            .post(format!("{}{}", self.base_url, path_and_query))
            .header(reqwest::header::COOKIE, &self.cookie)
            .header(reqwest::header::ORIGIN, &self.origin)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .with_context(|| format!("POST {path_and_query}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            bail!(
                "admin UI request POST {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes).trim()
            );
        }
        if bytes.is_empty() {
            return Ok(serde_json::json!({ "ok": true }));
        }
        serde_json::from_slice(&bytes).context("decode JSON response from admin UI")
    }
}

fn render_offline_status<W: Write>(
    store: &PeerStateStore,
    peer_filter: Option<&str>,
    json_mode: bool,
    ansi_color: bool,
    out: &mut W,
) -> anyhow::Result<()> {
    let node_meta = store.node_meta();
    let legacy_meta = store.meta();
    let identities = store
        .list_peer_identities()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut id_to_name: HashMap<[u8; 16], String> = HashMap::new();
    for (name, id) in &identities {
        id_to_name.insert(*id, name.clone());
    }

    let filter_peer_id = match peer_filter {
        Some(name) => {
            validate_node_or_peer_name(name).map_err(anyhow::Error::msg)?;
            let id = store
                .peer_node_id_by_name(name)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .ok_or_else(|| {
                    anyhow::anyhow!("peer {name:?} not found in offline peer_identities")
                })?;
            Some(id)
        }
        None => None,
    };

    let mut groups = store
        .list_group_epochs()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    groups.sort_by(|a, b| a.0.cmp(&b.0));

    let cluster_epoch = if groups.is_empty() {
        legacy_meta.cluster_epoch
    } else {
        groups.iter().map(|(_, s)| s.group_epoch).max().unwrap_or(1)
    };
    let standalone_mode = if groups.is_empty() {
        legacy_meta.standalone_mode
    } else {
        groups.iter().any(|(_, s)| s.standalone_mode)
    };

    let mut v2_cursors = store
        .list_all_peer_cursors()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(pid) = filter_peer_id {
        v2_cursors.retain(|(id, _, _, _)| *id == pid);
    }
    v2_cursors.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)).then_with(|| a.0.cmp(&b.0)));

    let mut legacy_cursors = if filter_peer_id.is_none() {
        store.list_cursors().map_err(|e| anyhow::anyhow!("{e}"))?
    } else {
        Vec::new()
    };
    legacy_cursors.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let peers_json: Vec<serde_json::Value> = identities
        .iter()
        .filter(|(name, _)| peer_filter.is_none_or(|f| f == name))
        .map(|(name, id)| {
            serde_json::json!({
                "name": name,
                "peer_node_id_hex": hex::encode(id),
            })
        })
        .collect();

    let groups_json: Vec<serde_json::Value> = groups
        .iter()
        .map(|(g, s)| {
            let fenced: Vec<&String> = s.fenced_peers.iter().collect();
            serde_json::json!({
                "group": g,
                "group_epoch": s.group_epoch,
                "standalone_mode": s.standalone_mode,
                "needs_rebootstrap": s.needs_rebootstrap,
                "fenced_peers": fenced,
                "oldest_retained_soft_delete_unix": s.oldest_retained_soft_delete_unix,
            })
        })
        .collect();

    let mut cursor_json: Vec<serde_json::Value> = Vec::with_capacity(v2_cursors.len() + legacy_cursors.len());
    for (id, g, r, c) in &v2_cursors {
        let peer_name = id_to_name
            .get(id)
            .cloned()
            .unwrap_or_else(|| hex::encode(id));
        cursor_json.push(serde_json::json!({
            "peer": peer_name,
            "peer_node_id_hex": hex::encode(id),
            "group": g,
            "repo": r,
            "peer_pulled_seq": c.peer_pulled_seq,
            "peer_acked_seq": c.peer_acked_seq,
            "last_full_reconcile_unix": c.last_full_reconcile_unix,
            "last_sync_unix": c.last_sync_unix,
            "state": format!("{:?}", c.state),
        }));
    }
    for (g, r, c) in &legacy_cursors {
        cursor_json.push(serde_json::json!({
            "peer": "legacy",
            "group": g,
            "repo": r,
            "peer_pulled_seq": c.peer_pulled_seq,
            "peer_acked_seq": c.peer_acked_seq,
            "last_full_reconcile_unix": c.last_full_reconcile_unix,
            "last_sync_unix": c.last_sync_unix,
            "state": format!("{:?}", c.state),
        }));
    }

    if json_mode {
        let val = serde_json::json!({
            "mode": "offline",
            "path": store.path(),
            "node_id_hex": hex::encode(node_meta.node_id),
            "schema_version": node_meta.schema_version,
            "cluster_epoch": cluster_epoch,
            "standalone_mode": standalone_mode,
            "init_dev": node_meta.init_dev,
            "config_version": node_meta.config_version,
            "config_sha256": hex::encode(node_meta.config_sha256),
            "config_conflict": node_meta.config_conflict,
            "ui_users_version": node_meta.ui_users_version,
            "ui_users_conflict": node_meta.ui_users_conflict,
            "peers": peers_json,
            "groups": groups_json,
            "cursors": cursor_json,
        });
        serde_json::to_writer_pretty(&mut *out, &val)?;
        writeln!(out)?;
        return Ok(());
    }

    writeln!(out, "Peer State (offline: {})", store.path().display())?;
    writeln!(out, "  node_id:           {}", hex::encode(node_meta.node_id))?;
    writeln!(out, "  schema_version:    {}", node_meta.schema_version)?;
    writeln!(out, "  max_group_epoch:   {}", cluster_epoch)?;
    writeln!(out, "  standalone_mode:   {}", standalone_mode)?;
    writeln!(
        out,
        "  config_version:    {} (conflict={}, sha256={})",
        node_meta.config_version,
        node_meta.config_conflict,
        hex::encode(node_meta.config_sha256)
    )?;
    writeln!(
        out,
        "  ui_users_version:  {} (conflict={})",
        node_meta.ui_users_version, node_meta.ui_users_conflict
    )?;

    if !groups.is_empty() {
        let group_rows: Vec<Vec<String>> = groups
            .iter()
            .map(|(g, s)| {
                let fenced = if s.fenced_peers.is_empty() {
                    "-".to_string()
                } else {
                    s.fenced_peers.iter().cloned().collect::<Vec<_>>().join(",")
                };
                vec![
                    g.clone(),
                    s.group_epoch.to_string(),
                    s.standalone_mode.to_string(),
                    s.needs_rebootstrap.to_string(),
                    fenced,
                ]
            })
            .collect();
        write_table(
            &["Group", "Epoch", "Standalone", "NeedsRebootstrap", "FencedPeers"],
            &group_rows,
            ansi_color,
            out,
        )?;
    }

    let mut rows: Vec<Vec<String>> = Vec::with_capacity(v2_cursors.len() + legacy_cursors.len());
    for (id, g, r, c) in &v2_cursors {
        let peer_name = id_to_name
            .get(id)
            .cloned()
            .unwrap_or_else(|| hex::encode(id));
        rows.push(vec![
            peer_name,
            format!("{g}/{r}"),
            format!("{:?}", c.state),
            c.peer_pulled_seq.to_string(),
            c.peer_acked_seq.to_string(),
            fmt_unix(c.last_sync_unix),
        ]);
    }
    for (g, r, c) in &legacy_cursors {
        rows.push(vec![
            "legacy".to_string(),
            format!("{g}/{r}"),
            format!("{:?}", c.state),
            c.peer_pulled_seq.to_string(),
            c.peer_acked_seq.to_string(),
            fmt_unix(c.last_sync_unix),
        ]);
    }
    write_table(
        &["Peer", "Repo", "State", "PulledSeq", "AckedSeq", "LastSync"],
        &rows,
        ansi_color,
        out,
    )?;
    Ok(())
}

fn value_peer_name(v: &serde_json::Value) -> Option<&str> {
    v.get("name")
        .or_else(|| v.get("peer_name"))
        .or_else(|| v.get("peer"))
        .and_then(|x| x.as_str())
}

fn filter_live_status_json(
    val: &serde_json::Value,
    peer_filter: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let Some(filter) = peer_filter else {
        return Ok(val.clone());
    };
    if let Some(peers) = val.get("peers").and_then(|v| v.as_array()) {
        let filtered_peers: Vec<serde_json::Value> = peers
            .iter()
            .filter(|p| value_peer_name(p) == Some(filter))
            .cloned()
            .collect();
        if filtered_peers.is_empty() {
            bail!("peer {filter:?} not found in live peer status");
        }
        let mut obj = val.clone();
        if let Some(map) = obj.as_object_mut() {
            map.insert("peers".to_string(), serde_json::Value::Array(filtered_peers));
            if let Some(repos) = map.get("repos").and_then(|v| v.as_array()).cloned() {
                let filtered_repos: Vec<serde_json::Value> = repos
                    .into_iter()
                    .filter(|r| {
                        value_peer_name(r).is_none_or(|p| p == filter)
                    })
                    .collect();
                map.insert("repos".to_string(), serde_json::Value::Array(filtered_repos));
            }
        }
        return Ok(obj);
    }

    // Legacy flat schema fallback.
    if let Some(pname) = val
        .get("peer_name")
        .or_else(|| val.get("peer_node_name"))
        .and_then(|v| v.as_str())
        && pname != filter
    {
        bail!("peer {filter:?} not found in live peer status (active peer is {pname:?})");
    }
    Ok(val.clone())
}

fn render_live_status<W: Write>(
    val: &serde_json::Value,
    peer_filter: Option<&str>,
    json_mode: bool,
    ansi_color: bool,
    out: &mut W,
) -> anyhow::Result<()> {
    let filtered = filter_live_status_json(val, peer_filter)?;
    if json_mode {
        serde_json::to_writer_pretty(&mut *out, &filtered)?;
        writeln!(out)?;
        return Ok(());
    }

    // Structured v2 multi-peer schema (`{ node_name, node_id, peers, groups, ... }`).
    if let Some(peers) = filtered.get("peers").and_then(|v| v.as_array()) {
        let node_name = filtered
            .get("node_name")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let node_id = filtered
            .get("node_id")
            .or_else(|| filtered.get("node_id_hex"))
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        writeln!(out, "Peer Status (node={node_name}, node_id={node_id})")?;
        if let Some(cfg_ro) = filtered.get("config_read_only").and_then(|v| v.as_bool()) {
            writeln!(out, "  config_read_only:  {cfg_ro}")?;
        }
        let peer_rows: Vec<Vec<String>> = peers
            .iter()
            .map(|p| {
                let rtt = p
                    .get("rtt_human")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .or_else(|| {
                        p.get("rtt_ms")
                            .and_then(|v| v.as_f64())
                            .map(|ms| format!("{ms:.1} ms"))
                    })
                    .unwrap_or_else(|| "-".to_string());
                vec![
                    value_peer_name(p).unwrap_or("-").to_string(),
                    p.get("connection_state")
                        .or_else(|| p.get("state"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string(),
                    p.get("sync_config")
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string(),
                    p.get("endpoint")
                        .or_else(|| p.get("configured_endpoint"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string(),
                    rtt,
                    p.get("peer_node_id_hex")
                        .or_else(|| p.get("node_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string(),
                ]
            })
            .collect();
        write_table(
            &["Peer", "State", "SyncConfig", "Endpoint", "RTT", "NodeID"],
            &peer_rows,
            ansi_color,
            out,
        )?;

        if let Some(groups) = filtered.get("groups").and_then(|v| v.as_array())
            && !groups.is_empty()
        {
            let group_rows: Vec<Vec<String>> = groups
                .iter()
                .map(|g| {
                    let fenced = g
                        .get("fenced_peers")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            let s: Vec<&str> = arr.iter().filter_map(|x| x.as_str()).collect();
                            if s.is_empty() {
                                "-".to_string()
                            } else {
                                s.join(",")
                            }
                        })
                        .unwrap_or_else(|| "-".to_string());
                    vec![
                        g.get("group")
                            .or_else(|| g.get("name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("-")
                            .to_string(),
                        g.get("local_role")
                            .or_else(|| g.get("role"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("-")
                            .to_string(),
                        g.get("group_epoch")
                            .or_else(|| g.get("epoch"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .to_string(),
                        g.get("standalone_mode")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                            .to_string(),
                        g.get("needs_rebootstrap")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                            .to_string(),
                        fenced,
                    ]
                })
                .collect();
            write_table(
                &["Group", "Role", "Epoch", "Standalone", "NeedsRebootstrap", "FencedPeers"],
                &group_rows,
                ansi_color,
                out,
            )?;
        }

        // Collect repo lag rows from top-level `repos` or nested `groups[*].repos`.
        let mut repo_rows = Vec::new();
        if let Some(repos) = filtered.get("repos").and_then(|v| v.as_array()) {
            for r in repos {
                repo_rows.push(format_live_repo_row(r));
            }
        } else if let Some(groups) = filtered.get("groups").and_then(|v| v.as_array()) {
            for g in groups {
                let gname = g
                    .get("group")
                    .or_else(|| g.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                if let Some(repos) = g.get("repos").and_then(|v| v.as_array()) {
                    for r in repos {
                        if let Some(pf) = peer_filter
                            && value_peer_name(r).is_some_and(|p| p != pf)
                        {
                            continue;
                        }
                        repo_rows.push(format_live_repo_row_with_group(r, gname));
                    }
                }
            }
        }
        if !repo_rows.is_empty() {
            write_table(
                &["Peer", "Repo", "State", "PulledSeq", "AckedSeq", "LagOps", "LagBytes"],
                &repo_rows,
                ansi_color,
                out,
            )?;
        }
        return Ok(());
    }

    // Legacy temporary flat schema fallback (until UI /peer?format=json switches to v2).
    let get_str = |k: &str| filtered.get(k).and_then(|v| v.as_str()).unwrap_or("-");
    let get_u64 = |k: &str| filtered.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
    let get_bool = |k: &str| filtered.get(k).and_then(|v| v.as_bool()).unwrap_or(false);

    writeln!(
        out,
        "Peer Status (enabled={}, role={}, state={})",
        get_bool("replication_enabled"),
        get_str("role"),
        get_str("connection_state"),
    )?;
    writeln!(
        out,
        "  node_id:           {} (epoch={}, standalone={})",
        get_str("node_id_hex"),
        get_u64("cluster_epoch"),
        get_bool("standalone_mode"),
    )?;
    if let Some(peer_id) = filtered.get("peer_node_id_hex").and_then(|v| v.as_str()) {
        writeln!(
            out,
            "  peer_node_id:      {} (epoch={:?}, url={:?})",
            peer_id,
            filtered.get("peer_epoch").and_then(|v| v.as_u64()),
            filtered.get("peer_url").and_then(|v| v.as_str()),
        )?;
    }
    writeln!(
        out,
        "  total_lag:         {} ops / {}",
        get_u64("total_lag_ops"),
        get_str("total_lag_human"),
    )?;
    writeln!(
        out,
        "  config_version:    {} (conflict={})  ui_users_version: {} (conflict={})",
        get_u64("config_epoch"),
        get_bool("config_conflict"),
        get_u64("ui_users_epoch"),
        get_bool("ui_users_conflict"),
    )?;
    if let Some(err) = filtered.get("last_error").and_then(|v| v.as_str())
        && !err.is_empty()
    {
        writeln!(out, "  last_error:        {err}")?;
    }

    let rows: Vec<Vec<String>> = filtered
        .get("repos")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    vec![
                        format!(
                            "{}/{}",
                            r.get("group").and_then(|v| v.as_str()).unwrap_or("-"),
                            r.get("repo").and_then(|v| v.as_str()).unwrap_or("-"),
                        ),
                        r.get("state")
                            .and_then(|v| v.as_str())
                            .unwrap_or("-")
                            .to_string(),
                        r.get("peer_pulled_seq")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .to_string(),
                        r.get("peer_acked_seq")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .to_string(),
                        r.get("replication_lag_ops")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .to_string(),
                        r.get("replication_lag_human")
                            .and_then(|v| v.as_str())
                            .unwrap_or("0 B")
                            .to_string(),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    write_table(
        &["Repo", "State", "PulledSeq", "AckedSeq", "LagOps", "LagBytes"],
        &rows,
        ansi_color,
        out,
    )?;
    Ok(())
}

fn format_live_repo_row(r: &serde_json::Value) -> Vec<String> {
    let gname = r.get("group").and_then(|v| v.as_str()).unwrap_or("-");
    format_live_repo_row_with_group(r, gname)
}

fn format_live_repo_row_with_group(r: &serde_json::Value, group: &str) -> Vec<String> {
    vec![
        value_peer_name(r).unwrap_or("-").to_string(),
        format!(
            "{group}/{}",
            r.get("repo").and_then(|v| v.as_str()).unwrap_or("-")
        ),
        r.get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string(),
        r.get("peer_pulled_seq")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .to_string(),
        r.get("peer_acked_seq")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .to_string(),
        r.get("replication_lag_ops")
            .or_else(|| r.get("lag_seqs"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .to_string(),
        r.get("replication_lag_human")
            .and_then(|v| v.as_str())
            .unwrap_or("0 B")
            .to_string(),
    ]
}

fn run_validate<W: Write>(
    peers_file: &Path,
    config_file: Option<&Path>,
    base_path: &Path,
    json_mode: bool,
    out: &mut W,
) -> anyhow::Result<()> {
    let peers_cfg = PeersConfig::load_from_file(peers_file).map_err(|e| anyhow::anyhow!("{e}"))?;

    let mut groups_json = Vec::new();
    if let Some(cfg_path) = config_file {
        let doc = AuthConfigFile::load(cfg_path).map_err(anyhow::Error::msg)?;
        let compiled = CompiledAuth::from_file_doc_with_local_node(
            &doc,
            base_path,
            DEFAULT_PACK_TARGET_SIZE,
            AuthCompileDefaults::default(),
            Some(&peers_cfg.node_name),
            Some(&peers_cfg),
        )
        .map_err(anyhow::Error::msg)?;

        // Cross-check explicit [[peers.groups]] entries against config.toml declarations.
        for peer in &peers_cfg.peers {
            for mapping in &peer.groups {
                match compiled.groups.get(&mapping.local) {
                    None => {
                        bail!(
                            "peer {:?}: [[peers.groups]] local={:?} (role={}) is not declared in {}",
                            peer.name,
                            mapping.local,
                            mapping.role.as_str(),
                            cfg_path.display()
                        );
                    }
                    Some(cg) if mapping.role != PeerGroupRole::PassiveSource && !cg.is_hosted() => {
                        bail!(
                            "peer {:?}: [[peers.groups]] local={:?} (role={}) refers to a group not hosted on node {:?}",
                            peer.name,
                            mapping.local,
                            mapping.role.as_str(),
                            peers_cfg.node_name
                        );
                    }
                    Some(_) => {}
                }
            }
        }

        for (name, cg) in &compiled.groups {
            groups_json.push(serde_json::json!({
                "group": name,
                "local_role": cg.local_role.as_str(),
                "peer_assignments": cg.peer_assignments,
            }));
        }
    }

    let summary = peers_cfg.redacted_summary();
    if json_mode {
        let payload = serde_json::json!({
            "ok": true,
            "peers_file": peers_file,
            "config_file": config_file,
            "peers": summary,
            "groups": groups_json,
        });
        serde_json::to_writer_pretty(&mut *out, &payload)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "peers.toml OK: node_name={}, peers={}, config_read_only={} ({})",
            peers_cfg.node_name,
            peers_cfg.peers.len(),
            peers_cfg.is_config_read_only(),
            peers_file.display()
        )?;
        if let Some(cfg_path) = config_file {
            writeln!(
                out,
                "config.toml cross-check OK: {} group(s) validated ({})",
                groups_json.len(),
                cfg_path.display()
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_migrate<W: Write>(
    node_name: String,
    peer_name: String,
    sysconfig_path: PathBuf,
    config_file_opt: Option<PathBuf>,
    peers_out: PathBuf,
    base_path_opt: Option<PathBuf>,
    peer_cert_sha256_opt: Option<String>,
    peer_endpoint_opt: Option<String>,
    profile_name: String,
    local_group_owner_specs: Vec<String>,
    force: bool,
    apply: bool,
    out: &mut W,
) -> anyhow::Result<()> {
    validate_node_or_peer_name(&node_name)
        .map_err(|e| anyhow::anyhow!("invalid --node-name: {e}"))?;
    validate_node_or_peer_name(&peer_name)
        .map_err(|e| anyhow::anyhow!("invalid --peer-name: {e}"))?;
    if node_name == peer_name {
        bail!("--node-name and --peer-name must differ (both are {node_name:?})");
    }
    validate_node_or_peer_name(&profile_name)
        .map_err(|e| anyhow::anyhow!("invalid --profile-name: {e}"))?;

    let local_group_owners =
        parse_local_group_owners(&local_group_owner_specs, &node_name, &peer_name)?;

    let sysconfig_exists = sysconfig_path.exists();
    let old_sysconfig = if sysconfig_exists {
        fs::read_to_string(&sysconfig_path)
            .with_context(|| format!("read sysconfig {}", sysconfig_path.display()))?
    } else {
        String::new()
    };
    let sys_map = parse_sysconfig_map(&old_sysconfig);

    let config_file = config_file_opt
        .or_else(|| {
            sys_map
                .get("MEGAREST_AUTH_CONFIG_FILE")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_FILE_PATH));
    let base_path = base_path_opt
        .or_else(|| {
            sys_map
                .get("MEGAREST_BASE_PATH")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BASE_PATH));

    let raw_pin = peer_cert_sha256_opt
        .or_else(|| {
            std::env::var("MEGAREST_PEER_CERT_SHA256")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            sys_map
                .get("MEGAREST_PEER_CERT_SHA256")
                .filter(|s| !s.trim().is_empty())
                .cloned()
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "missing peer certificate pin: pass --peer-cert-sha256 or set MEGAREST_PEER_CERT_SHA256 in env or {}",
                sysconfig_path.display()
            )
        })?;
    let normalized_pin = raw_pin.trim().to_ascii_lowercase();
    let _ = parse_hex_sha256(&normalized_pin)
        .map_err(|e| anyhow::anyhow!("invalid peer cert_sha256: {e}"))?;

    let peer_endpoint = match peer_endpoint_opt {
        Some(ep) => {
            let trimmed = ep.trim();
            if trimmed.is_empty() {
                bail!("--peer-endpoint must not be empty");
            }
            Some(trimmed.to_string())
        }
        None => std::env::var("MEGAREST_PEER_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                sys_map
                    .get("MEGAREST_PEER_ENDPOINT")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            }),
    };

    let pack_target_size = match sys_map
        .get("MEGAREST_PACK_TARGET_SIZE")
        .filter(|s| !s.trim().is_empty())
    {
        Some(raw) => {
            let sz = parse_bytes(raw)
                .map_err(|e| anyhow::anyhow!("invalid sysconfig MEGAREST_PACK_TARGET_SIZE: {e}"))?;
            validate_pack_target_size(sz)
                .map_err(|e| anyhow::anyhow!("invalid sysconfig MEGAREST_PACK_TARGET_SIZE: {e}"))?;
            sz
        }
        None => DEFAULT_PACK_TARGET_SIZE,
    };

    // Offline guard checks before reading/mutating anything.
    let peers_out_exists = peers_out.exists();
    if apply && peers_out_exists && !force {
        bail!(
            "refusing to overwrite existing {} without --force",
            peers_out.display()
        );
    }

    let peer_state_path = base_path.join(PEER_STATE_FILENAME);
    let peer_state_exists = peer_state_path.is_file();
    let peer_state_unlocked = if peer_state_exists {
        probe_file_not_locked(&peer_state_path)?
    } else {
        true
    };
    if apply && !peer_state_unlocked {
        bail!(
            "{} is locked by a live process; stop megarest on this node before running `megarest peer migrate --apply`",
            peer_state_path.display()
        );
    }

    let peers_toml = build_peers_toml(
        &node_name,
        &peer_name,
        &normalized_pin,
        peer_endpoint.as_deref(),
    )?;
    let peers_cfg = PeersConfig::from_toml_str(&peers_toml)
        .map_err(|e| anyhow::anyhow!("validate generated peers.toml: {e}"))?;

    let old_config = fs::read_to_string(&config_file)
        .with_context(|| format!("read config.toml {}", config_file.display()))?;
    let rewritten = rewrite_config_v1_to_v2(
        &old_config,
        &node_name,
        &peer_name,
        &profile_name,
        &local_group_owners,
    )?;

    let parsed_doc = AuthConfigFile::parse(&rewritten.toml_text)
        .map_err(|e| anyhow::anyhow!("parse rewritten config.toml: {e}"))?;
    let compiled = CompiledAuth::from_file_doc_with_local_node(
        &parsed_doc,
        &base_path,
        pack_target_size,
        AuthCompileDefaults::default(),
        Some(&node_name),
        Some(&peers_cfg),
    )
    .map_err(|e| anyhow::anyhow!("validate rewritten config.toml against peers.toml: {e}"))?;

    let replicated_groups: Vec<String> = compiled
        .groups
        .iter()
        .filter(|(_, g)| g.is_hosted() && g.has_any_replication())
        .map(|(name, _)| name.clone())
        .collect();

    let new_sysconfig = rewrite_sysconfig(&old_sysconfig, &peers_out);

    if !apply {
        writeln!(out, "DRY RUN (no files modified; pass --apply to write changes)")?;
        if peers_out_exists && !force {
            writeln!(
                out,
                "WARNING: {} already exists; --apply will require --force",
                peers_out.display()
            )?;
        }
        if peer_state_exists && !peer_state_unlocked {
            writeln!(
                out,
                "WARNING: {} appears locked by a live process; stop megarest before running --apply",
                peer_state_path.display()
            )?;
        }

        writeln!(out, "\n=== {} (new) ===", peers_out.display())?;
        write!(out, "{peers_toml}")?;

        writeln!(
            out,
            "\n=== {} (config_version={}, config_sha256={}) ===",
            config_file.display(),
            rewritten.version,
            rewritten.sha256_hex
        )?;
        write!(
            out,
            "{}",
            render_unified_diff(&config_file.display().to_string(), &old_config, &rewritten.toml_text)
        )?;

        writeln!(out, "\n=== {} ===", sysconfig_path.display())?;
        write!(
            out,
            "{}",
            render_unified_diff(
                &sysconfig_path.display().to_string(),
                &old_sysconfig,
                &new_sysconfig
            )
        )?;

        writeln!(out, "\n=== {} ===", peer_state_path.display())?;
        if peer_state_exists {
            writeln!(
                out,
                "Will back up and migrate v1 -> v2 (unlocked={peer_state_unlocked}): preserve node_id/init_dev, seed group_epochs for [{}], set node_meta config_version={} config_sha256={}, and drop unnamed v1 repo_cursors.",
                replicated_groups.join(", "),
                rewritten.version,
                rewritten.sha256_hex
            )?;
        } else {
            writeln!(out, "Not present (no peer state migration required).")?;
        }
        return Ok(());
    }

    let ts = unix_now_secs();
    let cfg_backup = backup_file_preserving_perms(&config_file, ts)?;
    let sys_backup = if sysconfig_exists {
        Some(backup_file_preserving_perms(&sysconfig_path, ts)?)
    } else {
        None
    };
    let state_backup = if peer_state_exists {
        Some(backup_file_preserving_perms(&peer_state_path, ts)?)
    } else {
        None
    };

    save_bytes_atomic(&peers_out, peers_toml.as_bytes(), 0o640)?;
    save_bytes_atomic(&config_file, rewritten.toml_text.as_bytes(), 0o640)?;
    save_bytes_atomic(&sysconfig_path, new_sysconfig.as_bytes(), 0o640)?;

    let migrated_node_id_hex = if peer_state_exists {
        let store = PeerStateStore::open_existing_and_seed_groups(&base_path, &replicated_groups)
            .map_err(|e| anyhow::anyhow!("migrate {}: {e}", peer_state_path.display()))?;
        let nm = store
            .update_node_meta(|nm| {
                nm.config_version = rewritten.version;
                nm.config_updated_unix = rewritten.updated_unix;
                nm.config_origin_node = [0u8; 16];
                nm.config_sha256 = rewritten.sha256;
                nm.config_conflict = false;
                push_recent_sha256(&mut nm.recent_config_sha256s, rewritten.sha256);
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("update migrated node_meta: {e}"))?;
        Some(hex::encode(nm.node_id))
    } else {
        None
    };

    writeln!(out, "Migration applied for node {node_name:?} (peer {peer_name:?}):")?;
    writeln!(out, "  peers.toml:    {}", peers_out.display())?;
    writeln!(
        out,
        "  config.toml:   {} (version={}, sha256={})",
        config_file.display(),
        rewritten.version,
        rewritten.sha256_hex
    )?;
    writeln!(out, "  config backup: {}", cfg_backup.display())?;
    writeln!(out, "  sysconfig:     {}", sysconfig_path.display())?;
    if let Some(p) = sys_backup {
        writeln!(out, "  sys backup:    {}", p.display())?;
    }
    if let Some(p) = state_backup {
        writeln!(out, "  state backup:  {}", p.display())?;
    }
    if let Some(nid) = migrated_node_id_hex {
        writeln!(
            out,
            "  peer state:    migrated v1 -> v2 (node_id={nid}, seeded_groups=[{}])",
            replicated_groups.join(", ")
        )?;
    }
    Ok(())
}

/// Synchronous testable helper for `megarest peer` commands that do not require
/// an interactive TTY or live admin URL.
pub fn run_peer_with_io<W: Write>(args: PeerArgs, out: &mut W) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut empty = std::io::Cursor::new(Vec::<u8>::new());
    let mut sink = std::io::sink();
    runtime.block_on(run_peer_async_with_io(
        args,
        false,
        false,
        &mut empty,
        out,
        &mut sink,
    ))
}

/// Full testable async implementation covering local `.peer-state.redb` operations,
/// `validate`/`migrate`, and live Admin UI `--admin-url` RPC calls.
pub async fn run_peer_async_with_io<R: BufRead, W: Write>(
    args: PeerArgs,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    out: &mut W,
    err_out: &mut dyn Write,
) -> anyhow::Result<()> {
    match args.command {
        PeerCommand::Keygen {
            out_dir,
            alg,
            cn,
            days,
            force,
        } => {
            let parsed_alg: PeerKeyAlg = alg.parse().map_err(anyhow::Error::msg)?;
            let cert = generate_self_signed_peer_cert(parsed_alg, &cn, days)
                .map_err(anyhow::Error::msg)?;
            let (cert_p, key_p) =
                write_peer_cert_files(&out_dir, &cert, force).map_err(anyhow::Error::msg)?;
            writeln!(out, "Generated {} peer identity:", cert.alg.display_name())?;
            writeln!(out, "  certificate: {}", cert_p.display())?;
            writeln!(out, "  private_key: {}", key_p.display())?;
            writeln!(out, "  expires:     {}", cert.info.not_after_rfc3339)?;
            writeln!(out, "  cert_sha256: {}", cert.sha256_hex)?;
            writeln!(out, "\nAdd to peers.toml on remote peers:")?;
            writeln!(out, "  [[peers]]")?;
            writeln!(out, "  name = \"{cn}\"")?;
            writeln!(out, "  cert_sha256 = \"{}\"", cert.sha256_hex)?;
        }
        PeerCommand::Init { base_path } => {
            let store = PeerStateStore::init_on_base_path(&base_path).map_err(|e| {
                anyhow::anyhow!(
                    "initialize cluster peer state in {}: {e}",
                    base_path.display()
                )
            })?;
            let meta = store.meta();
            writeln!(out, "Initialized cluster peer state:")?;
            writeln!(out, "  path:          {}", store.path().display())?;
            writeln!(out, "  node_id:       {}", hex::encode(meta.node_id))?;
            writeln!(out, "  cluster_epoch: {}", meta.cluster_epoch)?;
            writeln!(out, "  init_dev:      {}", meta.init_dev)?;
        }
        PeerCommand::Validate {
            peers_file,
            config_file,
            base_path,
            json,
        } => {
            run_validate(&peers_file, config_file.as_deref(), &base_path, json, out)?;
        }
        PeerCommand::Migrate {
            node_name,
            peer_name,
            sysconfig,
            config_file,
            peers_out,
            base_path,
            peer_cert_sha256,
            peer_endpoint,
            profile_name,
            local_group_owners,
            force,
            dry_run: _,
            apply,
        } => {
            run_migrate(
                node_name,
                peer_name,
                sysconfig,
                config_file,
                peers_out,
                base_path,
                peer_cert_sha256,
                peer_endpoint,
                profile_name,
                local_group_owners,
                force,
                apply,
                out,
            )?;
        }
        PeerCommand::Status { peer, conn } => {
            let ansi_color = stdout_is_tty && !conn.json;
            if let Some(ref url) = conn.admin_url {
                let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
                let val = sess.get_json("/peer?format=json").await?;
                render_live_status(&val, peer.as_deref(), conn.json, ansi_color, out)?;
            } else {
                let store = PeerStateStore::open_existing(&conn.base_path)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                render_offline_status(&store, peer.as_deref(), conn.json, ansi_color, out)?;
            }
        }
        PeerCommand::Resync {
            target,
            peer,
            group,
            conn,
        } => {
            if let Some(ref t) = target {
                let Some((g, r)) = t.split_once('/') else {
                    bail!("invalid target {t:?}: expected GROUP/REPO");
                };
                if g.is_empty() || r.is_empty() || r.contains('/') {
                    bail!("invalid target {t:?}: expected GROUP/REPO");
                }
            }
            if let Some(ref g) = group {
                validate_repo_or_group_name(g).map_err(anyhow::Error::msg)?;
            }
            if let Some(ref p) = peer {
                validate_node_or_peer_name(p).map_err(anyhow::Error::msg)?;
            }
            let Some(ref url) = conn.admin_url else {
                bail!("`megarest peer resync` requires --admin-url (live daemon endpoint)");
            };
            let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
            let repo_val = target.as_deref().unwrap_or("");
            let mut form_pairs = vec![("repo", repo_val)];
            if let Some(ref p) = peer {
                form_pairs.push(("peer", p.as_str()));
            }
            if let Some(ref g) = group {
                form_pairs.push(("group", g.as_str()));
            }
            let val = sess
                .post_form_json("/peer/resync?format=json", &form_pairs)
                .await?;
            if conn.json {
                serde_json::to_writer_pretty(&mut *out, &val)?;
                writeln!(out)?;
            } else {
                writeln!(
                    out,
                    "Resync complete: repos_checked={}, repos_bootstrapped={}, blobs_fetched={}, bytes_fetched={}",
                    val.get("repos_checked")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    val.get("repos_bootstrapped")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    val.get("blobs_fetched")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    val.get("bytes_fetched")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                )?;
            }
        }
        PeerCommand::BreakGlass {
            group,
            fence_peer,
            all,
            confirm,
            conn,
        } => {
            if confirm != CONFIRM_BREAK_GLASS {
                bail!("confirmation mismatch: pass --confirm \"{CONFIRM_BREAK_GLASS}\"");
            }
            validate_repo_or_group_name(&group).map_err(anyhow::Error::msg)?;
            if fence_peer.is_some() == all {
                bail!("specify exactly one of --fence-peer <peer> or --all");
            }
            if let Some(ref p) = fence_peer {
                validate_node_or_peer_name(p).map_err(anyhow::Error::msg)?;
            }
            if let Some(ref url) = conn.admin_url {
                let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
                let mut form_pairs = vec![("confirm", confirm.as_str()), ("group", group.as_str())];
                if let Some(ref p) = fence_peer {
                    form_pairs.push(("peer", p.as_str()));
                }
                let val = sess
                    .post_form_json("/peer/break-glass?format=json", &form_pairs)
                    .await?;
                if conn.json {
                    serde_json::to_writer_pretty(&mut *out, &val)?;
                    writeln!(out)?;
                } else if let Some(ref p) = fence_peer {
                    writeln!(
                        out,
                        "Fenced peer {p} for group {group}: group_epoch={}",
                        val.get("group_epoch")
                            .or_else(|| val.get("cluster_epoch"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                    )?;
                } else {
                    writeln!(
                        out,
                        "Break-glass standalone mode enabled for group {group}: group_epoch={}, standalone_mode={}",
                        val.get("group_epoch")
                            .or_else(|| val.get("cluster_epoch"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("standalone_mode")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true),
                    )?;
                }
            } else {
                let store = PeerStateStore::open_existing(&conn.base_path)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let st = if let Some(ref p) = fence_peer {
                    store
                        .bump_group_epoch_fence_peer(&group, p)
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                } else {
                    store
                        .bump_group_epoch_standalone(&group)
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                };
                if conn.json {
                    let fenced: Vec<&String> = st.fenced_peers.iter().collect();
                    serde_json::to_writer_pretty(
                        &mut *out,
                        &serde_json::json!({
                            "mode": "offline",
                            "group": group,
                            "group_epoch": st.group_epoch,
                            "standalone_mode": st.standalone_mode,
                            "fenced_peers": fenced,
                        }),
                    )?;
                    writeln!(out)?;
                } else if let Some(ref p) = fence_peer {
                    writeln!(
                        out,
                        "Offline break-glass fenced peer {p} for group {group} on {}: group_epoch={}, standalone_mode={}",
                        store.path().display(),
                        st.group_epoch,
                        st.standalone_mode
                    )?;
                } else {
                    writeln!(
                        out,
                        "Offline break-glass standalone enabled for group {group} on {}: group_epoch={}, standalone_mode={}",
                        store.path().display(),
                        st.group_epoch,
                        st.standalone_mode
                    )?;
                }
            }
        }
        PeerCommand::Rebootstrap {
            group,
            from,
            confirm,
            epoch,
            offline,
            conn,
        } => {
            if confirm != CONFIRM_REBOOTSTRAP {
                bail!("confirmation mismatch: pass --confirm \"{CONFIRM_REBOOTSTRAP}\"");
            }
            validate_repo_or_group_name(&group).map_err(anyhow::Error::msg)?;
            validate_node_or_peer_name(&from).map_err(anyhow::Error::msg)?;
            if epoch == Some(0) {
                bail!("--epoch must be >= 1");
            }
            if offline && conn.admin_url.is_some() {
                bail!("cannot combine --offline with --admin-url");
            }
            if offline {
                let store = PeerStateStore::open_existing(&conn.base_path)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let cursors_reset = store
                    .reset_group_cursors_for_rebootstrap(&group)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let st = store
                    .update_group_epoch(&group, |st| {
                        if let Some(ep) = epoch {
                            st.group_epoch = ep;
                        }
                        st.standalone_mode = false;
                        st.needs_rebootstrap = false;
                        st.fenced_peers.remove(&from);
                        Ok(())
                    })
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if conn.json {
                    let fenced: Vec<&String> = st.fenced_peers.iter().collect();
                    serde_json::to_writer_pretty(
                        &mut *out,
                        &serde_json::json!({
                            "mode": "offline",
                            "group": group,
                            "from": from,
                            "group_epoch": st.group_epoch,
                            "standalone_mode": st.standalone_mode,
                            "needs_rebootstrap": st.needs_rebootstrap,
                            "fenced_peers": fenced,
                            "cursors_reset": cursors_reset,
                        }),
                    )?;
                    writeln!(out)?;
                } else {
                    writeln!(
                        out,
                        "Offline rebootstrap prepared for group {group} from {from} on {}: group_epoch={}, standalone_mode={}, cursors_reset={cursors_reset}",
                        store.path().display(),
                        st.group_epoch,
                        st.standalone_mode
                    )?;
                }
            } else {
                let Some(ref url) = conn.admin_url else {
                    bail!(
                        "`megarest peer rebootstrap` requires --admin-url for online rebootstrap, or --offline to reset local state on disk"
                    );
                };
                let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
                let epoch_str = epoch.map(|e| e.to_string()).unwrap_or_default();
                let mut form_pairs = vec![
                    ("confirm", confirm.as_str()),
                    ("group", group.as_str()),
                    ("peer", from.as_str()),
                ];
                if epoch.is_some() {
                    form_pairs.push(("epoch", epoch_str.as_str()));
                }
                let val = sess
                    .post_form_json("/peer/rebootstrap?format=json", &form_pairs)
                    .await?;
                if conn.json {
                    serde_json::to_writer_pretty(&mut *out, &val)?;
                    writeln!(out)?;
                } else if let Some(groups) = val.get("groups").and_then(|v| v.as_array()) {
                    writeln!(
                        out,
                        "Rebootstrap complete: group={group}, from={from}, groups={}, group_epoch={}",
                        groups.len(),
                        val.get("cluster_epoch")
                            .or_else(|| val.get("group_epoch"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                    )?;
                } else {
                    writeln!(
                        out,
                        "Rebootstrap complete: group={group}, from={from}, repos_checked={}, repos_bootstrapped={}, blobs_fetched={}, bytes_fetched={}",
                        val.get("repos_checked")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("repos_bootstrapped")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("blobs_fetched")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("bytes_fetched")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub fn run_peer(args: PeerArgs) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let stdin_tty = std::io::stdin().is_terminal();
    let stdout_tty = std::io::stdout().is_terminal();
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    runtime.block_on(run_peer_async_with_io(
        args,
        stdin_tty,
        stdout_tty,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    ))
}
