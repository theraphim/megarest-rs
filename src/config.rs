//! Typed `MEGAREST_*` configuration, size/duration parsers, CIDR matcher, and redacted summary.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;

pub const MIN_PACK_TARGET_SIZE: u64 = 1024 * 1024; // 1 MiB
pub const MAX_PACK_TARGET_SIZE: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB
pub const DEFAULT_PACK_TARGET_SIZE: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const DEFAULT_MIN_FREE_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
pub const DEFAULT_S3_STATS_REFRESH_INTERVAL: Duration = Duration::from_secs(300); // 5m
pub const DEFAULT_CONFIG_S3_PREFIX: &str = "_megarest";
pub const DEFAULT_CONFIG_S3_REGION: &str = "us-east-1";
pub const DEFAULT_CONFIG_S3_POLL_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_BCACHEFS_SNAPSHOT_RETENTION: &str = "7d:14,30d:6";
pub const DEFAULT_PORTAL_INVITE_TTL: Duration = Duration::from_secs(72 * 3600);
pub const MAX_PORTAL_INVITE_TTL: Duration = Duration::from_secs(30 * 86_400);
pub const DEFAULT_WRITE_LANES: usize = 4;
pub const MAX_WRITE_LANES: usize = 16;
pub const DEFAULT_TOMBSTONE_MAX_AGE: Duration = Duration::from_secs(30 * 86_400); // 30d
pub const DEFAULT_TOMBSTONE_MAX_ENTRIES: usize = 250_000;
pub const DEFAULT_PEER_2PC_LEASE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BcachefsSnapshotMode {
    Auto,
    Enabled,
    Disabled,
}

impl BcachefsSnapshotMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Enabled => "true",
            Self::Disabled => "false",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionTier {
    pub window: Duration,
    /// `None` keeps all snapshots within `window` (simple max-age e.g. `"14d"`).
    /// `Some(n)` keeps up to `n` snapshots distributed across `window` (`<dur>:<count>`).
    pub keep: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRetentionPolicy {
    pub raw: String,
    pub tiers: Vec<RetentionTier>,
}

/// Parses either a simple max-age spec (`"14d"`) or tiered comma-separated rules
/// (`"7d:14,30d:6"`), sorting tiers ascending by `window`.
pub fn parse_snapshot_retention_spec(raw: &str) -> Result<SnapshotRetentionPolicy, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("snapshot retention policy must not be empty".to_string());
    }
    let mut tiers = Vec::new();
    for segment in trimmed.split(',') {
        let rule = segment.trim();
        if rule.is_empty() {
            return Err(format!("snapshot retention {raw:?} contains empty rule"));
        }
        if let Some((window_str, keep_str)) = rule.split_once(':') {
            let window = parse_duration(window_str.trim())
                .map_err(|e| format!("snapshot retention window in {rule:?}: {e}"))?;
            if window.is_zero() {
                return Err(format!(
                    "snapshot retention window in {rule:?} must be greater than zero"
                ));
            }
            let count: usize = keep_str
                .trim()
                .parse()
                .map_err(|e| format!("snapshot retention keep count {keep_str:?}: {e}"))?;
            if count == 0 {
                return Err(format!(
                    "snapshot retention keep count in {rule:?} must be greater than zero"
                ));
            }
            tiers.push(RetentionTier {
                window,
                keep: Some(count),
            });
        } else {
            let window = parse_duration(rule)
                .map_err(|e| format!("snapshot retention max-age {rule:?}: {e}"))?;
            if window.is_zero() {
                return Err(format!(
                    "snapshot retention max-age {rule:?} must be greater than zero"
                ));
            }
            tiers.push(RetentionTier { window, keep: None });
        }
    }
    tiers.sort_by_key(|t| t.window);
    Ok(SnapshotRetentionPolicy {
        raw: trimmed.to_string(),
        tiers,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityMode {
    GroupCommit,
    Relaxed,
}

impl DurabilityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GroupCommit => "group_commit",
            Self::Relaxed => "relaxed",
        }
    }
}

/// Zero-dependency CIDR / single-IP network matcher with IPv4-mapped IPv6 canonicalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { addr: u32, mask: u32 },
    V6 { addr: u128, mask: u128 },
}

impl IpNet {
    pub fn parse(s: &str) -> Result<Self, String> {
        let t = s.trim();
        if t.is_empty() {
            return Err("empty IP/CIDR entry".to_string());
        }
        if let Some((ip_part, prefix_part)) = t.split_once('/') {
            let ip: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|e| format!("invalid IP in CIDR {t:?}: {e}"))?;
            let prefix_len: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|e| format!("invalid prefix length in CIDR {t:?}: {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix_len > 32 {
                        return Err(format!("IPv4 prefix length {prefix_len} > 32 in {t:?}"));
                    }
                    let mask = if prefix_len == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix_len)
                    };
                    Ok(Self::V4 {
                        addr: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix_len > 128 {
                        return Err(format!("IPv6 prefix length {prefix_len} > 128 in {t:?}"));
                    }
                    if prefix_len >= 96
                        && let Some(v4) = v6.to_ipv4_mapped()
                    {
                        let v4_prefix = prefix_len - 96;
                        let mask = if v4_prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - v4_prefix)
                        };
                        return Ok(Self::V4 {
                            addr: u32::from(v4) & mask,
                            mask,
                        });
                    }
                    let mask = if prefix_len == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix_len)
                    };
                    Ok(Self::V6 {
                        addr: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = t
                .parse()
                .map_err(|e| format!("invalid IP address {t:?}: {e}"))?;
            match ip.to_canonical() {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    addr: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Ok(Self::V6 {
                    addr: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Self::V4 { addr, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *addr,
            (Self::V6 { addr, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *addr,
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { addr, mask } => {
                write!(f, "{}/{}", Ipv4Addr::from(addr), mask.leading_ones())
            }
            Self::V6 { addr, mask } => {
                write!(f, "{}/{}", Ipv6Addr::from(addr), mask.leading_ones())
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct StorageConfig {
    pub base_path: PathBuf,
    pub pack_target_size: u64,
    pub durability: DurabilityMode,
    pub group_commit_window: Duration,
    pub write_lanes: usize,
    pub stage_mem_limit: u64,
    pub max_upload_size: u64,
    pub punch_hole: bool,
    pub punch_hole_min_bytes: u64,
    pub bg_compact_enabled: bool,
    pub bg_compact_dead_ratio: f64,
    pub bg_compact_min_reclaimable: u64,
    pub bg_compact_concurrency: usize,
    pub cache_bytes: u64,
    pub localfs_fd_cache_size: usize,
    pub repo_idle_timeout: Duration,
    pub max_open_repos: usize,
    pub trash_retention: Duration,
    pub min_free_bytes: u64,
    pub s3_stats_refresh_interval: Duration,
    pub bcachefs_snapshots: BcachefsSnapshotMode,
    pub bcachefs_default_schedule: Option<Duration>,
    pub bcachefs_default_retention: Option<String>,
    pub tombstone_max_age: Duration,
    pub tombstone_max_entries: usize,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            base_path: PathBuf::from("/var/lib/megarest"),
            pack_target_size: DEFAULT_PACK_TARGET_SIZE,
            durability: DurabilityMode::GroupCommit,
            group_commit_window: Duration::from_millis(5),
            write_lanes: DEFAULT_WRITE_LANES,
            stage_mem_limit: 32 * 1024 * 1024,
            max_upload_size: 16 * 1024 * 1024 * 1024,
            punch_hole: false,
            punch_hole_min_bytes: 1024 * 1024,
            bg_compact_enabled: false,
            bg_compact_dead_ratio: 0.50,
            bg_compact_min_reclaimable: 64 * 1024 * 1024,
            bg_compact_concurrency: 1,
            cache_bytes: 256 * 1024 * 1024,
            localfs_fd_cache_size: 512,
            repo_idle_timeout: Duration::from_secs(60),
            max_open_repos: 256,
            trash_retention: Duration::from_secs(720 * 3600),
            min_free_bytes: DEFAULT_MIN_FREE_BYTES,
            s3_stats_refresh_interval: DEFAULT_S3_STATS_REFRESH_INTERVAL,
            bcachefs_snapshots: BcachefsSnapshotMode::Auto,
            bcachefs_default_schedule: None,
            bcachefs_default_retention: Some(DEFAULT_BCACHEFS_SNAPSHOT_RETENTION.to_string()),
            tombstone_max_age: DEFAULT_TOMBSTONE_MAX_AGE,
            tombstone_max_entries: DEFAULT_TOMBSTONE_MAX_ENTRIES,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UiConfig {
    pub enabled: bool,
    pub enabled_explicit_false: bool,
    pub on_main: bool,
    pub listen_http: Vec<String>,
    pub listen_unix: Vec<PathBuf>,
    pub users_file: PathBuf,
    pub session_secret: Option<Vec<u8>>,
    pub session_ttl: Duration,
    pub trusted_proxies: Vec<IpNet>,
    pub slow_request_threshold: Duration,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            enabled_explicit_false: false,
            on_main: false,
            listen_http: Vec::new(),
            listen_unix: Vec::new(),
            users_file: PathBuf::from("/etc/megarest/ui-users.toml"),
            session_secret: None,
            session_ttl: Duration::from_secs(24 * 3600),
            trusted_proxies: vec![
                IpNet::parse("127.0.0.0/8").expect("valid loopback CIDR"),
                IpNet::parse("::1/128").expect("valid IPv6 loopback CIDR"),
            ],
            slow_request_threshold: Duration::from_millis(500),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PortalConfig {
    pub enabled: bool,
    pub enabled_explicit_false: bool,
    pub listen_http: Vec<String>,
    pub listen_unix: Vec<PathBuf>,
    pub session_secret: Option<Vec<u8>>,
    pub session_ttl: Duration,
    pub public_url: Option<String>,
    pub invite_default_ttl: Duration,
    pub proxy_auth_enabled: bool,
    pub proxy_user_header: String,
    pub proxy_groups_header: String,
    pub proxy_group_prefix: String,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            enabled_explicit_false: false,
            listen_http: Vec::new(),
            listen_unix: Vec::new(),
            session_secret: None,
            session_ttl: Duration::from_secs(24 * 3600),
            public_url: None,
            invite_default_ttl: DEFAULT_PORTAL_INVITE_TTL,
            proxy_auth_enabled: false,
            proxy_user_header: "Remote-User".to_string(),
            proxy_groups_header: "Remote-Groups".to_string(),
            proxy_group_prefix: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerCongestionControl {
    #[default]
    Bbr,
    Cubic,
}

impl PeerCongestionControl {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "bbr" => Ok(Self::Bbr),
            "cubic" => Ok(Self::Cubic),
            other => Err(format!(
                "invalid MEGAREST_PEER_CONGESTION_CONTROL {other:?} (expected 'bbr' or 'cubic')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::Cubic => "cubic",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub enabled: bool,
    pub peers_file: Option<PathBuf>,
    pub listen_quic: Vec<String>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub concurrency: usize,
    pub max_bandwidth_bytes_per_sec: u64,
    pub sync_timeout: Duration,
    pub reconcile_interval: Duration,
    pub two_pc_lease: Duration,
    pub congestion_control: PeerCongestionControl,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            peers_file: None,
            listen_quic: Vec::new(),
            tls_cert_file: None,
            tls_key_file: None,
            concurrency: 16,
            max_bandwidth_bytes_per_sec: 0,
            sync_timeout: Duration::from_secs(5),
            reconcile_interval: Duration::from_secs(24 * 3600),
            two_pc_lease: DEFAULT_PEER_2PC_LEASE,
            congestion_control: PeerCongestionControl::Bbr,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigS3Config {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub use_ssl: bool,
    pub path_style: bool,
    pub ca_file: Option<PathBuf>,
    pub poll_interval: Duration,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub storage: StorageConfig,
    pub auth_config_file: PathBuf,
    pub auth_cache_ttl: Duration,
    pub config_s3: Option<ConfigS3Config>,
    pub listen_http: Vec<String>,
    pub listen_https: Vec<String>,
    pub listen_unix: Vec<PathBuf>,
    pub systemd_tls: bool,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub ui: UiConfig,
    pub portal: PortalConfig,
    pub peer: PeerConfig,
    pub log_level: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            storage: StorageConfig::default(),
            auth_config_file: PathBuf::from("/etc/megarest/config.toml"),
            auth_cache_ttl: Duration::from_secs(60),
            config_s3: None,
            listen_http: Vec::new(),
            listen_https: Vec::new(),
            listen_unix: Vec::new(),
            systemd_tls: false,
            tls_cert_file: None,
            tls_key_file: None,
            ui: UiConfig::default(),
            portal: PortalConfig::default(),
            peer: PeerConfig::default(),
            log_level: "info".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedStorageConfig {
    pub base_path: String,
    pub pack_target_size: u64,
    pub durability: &'static str,
    pub group_commit_window_ms: u64,
    pub write_lanes: usize,
    pub stage_mem_limit: u64,
    pub max_upload_size: u64,
    pub punch_hole: bool,
    pub punch_hole_min_bytes: u64,
    pub bg_compact_enabled: bool,
    pub bg_compact_dead_ratio: f64,
    pub bg_compact_min_reclaimable: u64,
    pub bg_compact_concurrency: usize,
    pub cache_bytes: u64,
    pub localfs_fd_cache_size: usize,
    pub repo_idle_timeout_secs: u64,
    pub max_open_repos: usize,
    pub trash_retention_secs: u64,
    pub min_free_bytes: u64,
    pub s3_stats_refresh_interval_secs: u64,
    pub bcachefs_snapshots: &'static str,
    pub bcachefs_default_schedule_secs: Option<u64>,
    pub bcachefs_default_retention: Option<String>,
    pub tombstone_max_age_secs: u64,
    pub tombstone_max_entries: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedUiConfig {
    pub enabled: bool,
    pub enabled_explicit_false: bool,
    pub on_main: bool,
    pub listen_http: Vec<String>,
    pub listen_unix: Vec<String>,
    pub users_file: String,
    pub has_session_secret: bool,
    pub session_ttl_secs: u64,
    pub trusted_proxies: Vec<String>,
    pub slow_request_threshold_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedPortalConfig {
    pub enabled: bool,
    pub enabled_explicit_false: bool,
    pub listen_http: Vec<String>,
    pub listen_unix: Vec<String>,
    pub has_session_secret: bool,
    pub session_ttl_secs: u64,
    pub public_url: Option<String>,
    pub invite_default_ttl_secs: u64,
    pub proxy_auth_enabled: bool,
    pub proxy_user_header: String,
    pub proxy_groups_header: String,
    pub proxy_group_prefix: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedPeerConfig {
    pub enabled: bool,
    pub peers_file: Option<String>,
    pub listen_quic: Vec<String>,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub concurrency: usize,
    pub max_bandwidth_bytes_per_sec: u64,
    pub sync_timeout_secs: u64,
    pub reconcile_interval_secs: u64,
    pub two_pc_lease_secs: u64,
    pub congestion_control: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedConfigS3Config {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub use_ssl: bool,
    pub path_style: bool,
    pub ca_file: Option<String>,
    pub poll_interval_secs: u64,
    pub has_credentials: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedConfigSummary {
    pub storage: RedactedStorageConfig,
    pub auth_config_file: String,
    pub auth_cache_ttl_secs: u64,
    pub config_s3: Option<RedactedConfigS3Config>,
    pub listen_http: Vec<String>,
    pub listen_https: Vec<String>,
    pub listen_unix: Vec<String>,
    pub systemd_tls: bool,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub ui: RedactedUiConfig,
    pub portal: RedactedPortalConfig,
    pub peer: RedactedPeerConfig,
    pub log_level: String,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let vars: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&vars)
    }

    pub fn from_env_file_and_env(env_file: Option<&Path>) -> Result<Self, String> {
        let mut vars = HashMap::new();
        if let Some(p) = env_file {
            let content = std::fs::read_to_string(p)
                .map_err(|e| format!("read env file {}: {e}", p.display()))?;
            for (idx, line) in content.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let Some((k, v)) = t.split_once('=') else {
                    return Err(format!("{}:{}: expected KEY=VALUE", p.display(), idx + 1));
                };
                let key = k.trim();
                let mut val = v.trim();
                if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
                    || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
                {
                    val = &val[1..val.len() - 1];
                }
                vars.insert(key.to_string(), val.to_string());
            }
        }
        for (k, v) in std::env::vars() {
            vars.insert(k, v);
        }
        Self::from_map(&vars)
    }

    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, String> {
        let mut cfg = Config::default();

        let get = |k: &str| -> Option<&str> {
            vars.get(k).map(|s| s.trim()).filter(|s| !s.is_empty())
        };

        if let Some(v) = get("MEGAREST_BASE_PATH") {
            cfg.storage.base_path = PathBuf::from(v);
        }

        if let Some(v) = get("MEGAREST_AUTH_CONFIG_FILE") {
            cfg.auth_config_file = PathBuf::from(v);
        } else if let Some(conf_dir) = get("CONFIGURATION_DIRECTORY") {
            cfg.auth_config_file = PathBuf::from(conf_dir).join("config.toml");
        }

        if let Some(v) = get("MEGAREST_AUTH_CACHE_TTL") {
            cfg.auth_cache_ttl = parse_duration(v)?;
        }

        if let Some(v) = get("MEGAREST_PACK_TARGET_SIZE") {
            let size = parse_bytes(v)?;
            validate_pack_target_size(size)?;
            cfg.storage.pack_target_size = size;
        }

        if let Some(v) = get("MEGAREST_DURABILITY") {
            cfg.storage.durability = match v.to_ascii_lowercase().as_str() {
                "group_commit" | "group-commit" => DurabilityMode::GroupCommit,
                "relaxed" => DurabilityMode::Relaxed,
                other => return Err(format!("invalid MEGAREST_DURABILITY {other:?}")),
            };
        }

        if let Some(v) = get("MEGAREST_GROUP_COMMIT_WINDOW") {
            cfg.storage.group_commit_window = parse_duration(v)?;
        }

        if let Some(v) = get("MEGAREST_WRITE_LANES") {
            let lanes: usize = v
                .trim()
                .parse()
                .map_err(|_| format!("invalid MEGAREST_WRITE_LANES {v:?}"))?;
            if !(1..=MAX_WRITE_LANES).contains(&lanes) {
                return Err(format!(
                    "MEGAREST_WRITE_LANES {lanes} out of valid range [1..={MAX_WRITE_LANES}]"
                ));
            }
            cfg.storage.write_lanes = lanes;
        }

        if let Some(v) = get("MEGAREST_STAGE_MEM_LIMIT") {
            let size = parse_bytes(v)?;
            if size == 0 {
                return Err("MEGAREST_STAGE_MEM_LIMIT must be > 0".to_string());
            }
            cfg.storage.stage_mem_limit = size;
        }

        if let Some(v) = get("MEGAREST_MAX_UPLOAD_SIZE") {
            let size = parse_bytes(v)?;
            if size == 0 {
                return Err("MEGAREST_MAX_UPLOAD_SIZE must be > 0".to_string());
            }
            cfg.storage.max_upload_size = size;
        }

        cfg.storage.punch_hole = parse_bool_opt(get("MEGAREST_PUNCH_HOLE"), false)?;

        if let Some(v) = get("MEGAREST_PUNCH_HOLE_MIN_BYTES") {
            let size = parse_bytes(v)?;
            if size == 0 {
                return Err("MEGAREST_PUNCH_HOLE_MIN_BYTES must be > 0".to_string());
            }
            cfg.storage.punch_hole_min_bytes = size;
        }

        cfg.storage.bg_compact_enabled =
            parse_bool_opt(get("MEGAREST_BG_COMPACT_ENABLED"), false)?;

        if let Some(v) = get("MEGAREST_BG_COMPACT_DEAD_RATIO") {
            let ratio: f64 = v
                .parse()
                .map_err(|e| format!("invalid MEGAREST_BG_COMPACT_DEAD_RATIO {v:?}: {e}"))?;
            if !ratio.is_finite() || ratio <= 0.0 || ratio > 1.0 {
                return Err(format!(
                    "MEGAREST_BG_COMPACT_DEAD_RATIO must be in (0.0, 1.0], got {v:?}"
                ));
            }
            cfg.storage.bg_compact_dead_ratio = ratio;
        }

        if let Some(v) = get("MEGAREST_BG_COMPACT_MIN_RECLAIMABLE") {
            cfg.storage.bg_compact_min_reclaimable = parse_bytes(v)?;
        }

        if let Some(v) = get("MEGAREST_BG_COMPACT_CONCURRENCY") {
            let conc: usize = v
                .parse()
                .map_err(|e| format!("invalid MEGAREST_BG_COMPACT_CONCURRENCY {v:?}: {e}"))?;
            if conc == 0 {
                return Err("MEGAREST_BG_COMPACT_CONCURRENCY must be >= 1".to_string());
            }
            cfg.storage.bg_compact_concurrency = conc;
        }

        if let Some(v) = get("MEGAREST_CACHE_BYTES") {
            cfg.storage.cache_bytes = parse_bytes(v)?;
        }

        if let Some(v) = get("MEGAREST_LOCALFS_FD_CACHE_SIZE") {
            cfg.storage.localfs_fd_cache_size = v
                .parse::<usize>()
                .map_err(|e| format!("invalid MEGAREST_LOCALFS_FD_CACHE_SIZE: {e}"))?;
        }

        if let Some(v) = get("MEGAREST_REPO_IDLE_TIMEOUT") {
            cfg.storage.repo_idle_timeout = parse_duration(v)?;
        }

        if let Some(v) = get("MEGAREST_MAX_OPEN_REPOS") {
            let max_open: usize = v
                .parse()
                .map_err(|e| format!("invalid MEGAREST_MAX_OPEN_REPOS {v:?}: {e}"))?;
            if max_open == 0 {
                return Err("MEGAREST_MAX_OPEN_REPOS must be >= 1".to_string());
            }
            cfg.storage.max_open_repos = max_open;
        }

        if let Some(v) = get("MEGAREST_TRASH_RETENTION") {
            cfg.storage.trash_retention = parse_duration(v)?;
        }

        if let Some(v) = get("MEGAREST_MIN_FREE_BYTES") {
            cfg.storage.min_free_bytes = parse_bytes(v)?;
        }

        if let Some(v) = get("MEGAREST_S3_STATS_REFRESH_INTERVAL") {
            cfg.storage.s3_stats_refresh_interval = parse_duration(v)?;
        }

        if let Some(v) = get("MEGAREST_BCACHEFS_SNAPSHOTS") {
            cfg.storage.bcachefs_snapshots = match v.to_ascii_lowercase().as_str() {
                "auto" => BcachefsSnapshotMode::Auto,
                "1" | "true" | "yes" | "on" => BcachefsSnapshotMode::Enabled,
                "0" | "false" | "no" | "off" => BcachefsSnapshotMode::Disabled,
                other => return Err(format!("invalid MEGAREST_BCACHEFS_SNAPSHOTS {other:?} (expected auto, true, or false)")),
            };
        }

        if let Some(v) = get("MEGAREST_BCACHEFS_DEFAULT_SCHEDULE") {
            if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") {
                cfg.storage.bcachefs_default_schedule = None;
            } else {
                let dur = parse_duration(v)
                    .map_err(|e| format!("invalid MEGAREST_BCACHEFS_DEFAULT_SCHEDULE {v:?}: {e}"))?;
                if dur.is_zero() {
                    return Err(
                        "MEGAREST_BCACHEFS_DEFAULT_SCHEDULE must be > 0 (use \"off\" to disable)"
                            .to_string(),
                    );
                }
                cfg.storage.bcachefs_default_schedule = Some(dur);
            }
        }

        if let Some(v) = get("MEGAREST_BCACHEFS_DEFAULT_RETENTION") {
            if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") {
                cfg.storage.bcachefs_default_retention = None;
            } else {
                let pol = parse_snapshot_retention_spec(v)
                    .map_err(|e| format!("invalid MEGAREST_BCACHEFS_DEFAULT_RETENTION: {e}"))?;
                cfg.storage.bcachefs_default_retention = Some(pol.raw);
            }
        }

        cfg.peer.enabled = parse_bool_opt(get("MEGAREST_PEER_ENABLED"), false)?;
        cfg.peer.peers_file = get("MEGAREST_PEERS_FILE").map(PathBuf::from);
        if let Some(v) = get("MEGAREST_LISTEN_PEER_QUIC") {
            cfg.peer.listen_quic = split_csv(v);
        }
        cfg.peer.tls_cert_file = get("MEGAREST_PEER_TLS_CERT_FILE").map(PathBuf::from);
        cfg.peer.tls_key_file = get("MEGAREST_PEER_TLS_KEY_FILE").map(PathBuf::from);
        if let Some(v) = get("MEGAREST_PEER_CONCURRENCY") {
            let c: usize = v
                .parse()
                .map_err(|e| format!("invalid MEGAREST_PEER_CONCURRENCY {v:?}: {e}"))?;
            if c == 0 {
                return Err("MEGAREST_PEER_CONCURRENCY must be >= 1".to_string());
            }
            cfg.peer.concurrency = c;
        }
        if let Some(v) = get("MEGAREST_PEER_MAX_BANDWIDTH") {
            cfg.peer.max_bandwidth_bytes_per_sec = parse_bandwidth_bytes_per_sec(v)
                .map_err(|e| format!("invalid MEGAREST_PEER_MAX_BANDWIDTH: {e}"))?;
        }
        if let Some(v) = get("MEGAREST_PEER_SYNC_TIMEOUT") {
            let d = parse_duration(v)?;
            if d.is_zero() {
                return Err("MEGAREST_PEER_SYNC_TIMEOUT must be greater than zero".to_string());
            }
            cfg.peer.sync_timeout = d;
        }
        if let Some(v) = get("MEGAREST_PEER_RECONCILE_INTERVAL") {
            cfg.peer.reconcile_interval = parse_duration(v)?;
        }
        if let Some(v) = get("MEGAREST_PEER_2PC_LEASE") {
            let d = parse_duration(v)?;
            if d.is_zero() {
                return Err("MEGAREST_PEER_2PC_LEASE must be greater than zero".to_string());
            }
            cfg.peer.two_pc_lease = d;
        }
        if let Some(v) = get("MEGAREST_PEER_TOMBSTONE_MAX_AGE") {
            cfg.storage.tombstone_max_age = parse_duration(v)?;
        }
        if let Some(v) = get("MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES") {
            cfg.storage.tombstone_max_entries = v
                .parse::<usize>()
                .map_err(|e| format!("invalid MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES {v:?}: {e}"))?;
        }
        if let Some(v) = get("MEGAREST_PEER_CONGESTION_CONTROL") {
            cfg.peer.congestion_control = PeerCongestionControl::parse(v)?;
        }

        if cfg.peer.enabled {
            if cfg.peer.tls_cert_file.is_none() {
                return Err(
                    "MEGAREST_PEER_ENABLED=true requires MEGAREST_PEER_TLS_CERT_FILE to be set"
                        .to_string(),
                );
            }
            if cfg.peer.tls_key_file.is_none() {
                return Err(
                    "MEGAREST_PEER_ENABLED=true requires MEGAREST_PEER_TLS_KEY_FILE to be set"
                        .to_string(),
                );
            }
            if cfg.peer.peers_file.is_none() {
                if get("MEGAREST_PEER_ENDPOINT").is_some()
                    || get("MEGAREST_PEER_CERT_SHA256").is_some()
                {
                    return Err(
                        "MEGAREST_PEER_ENDPOINT and MEGAREST_PEER_CERT_SHA256 were removed in megarest-peer-v2; run `megarest peer migrate` to generate peers.toml and set MEGAREST_PEERS_FILE"
                            .to_string(),
                    );
                }
                return Err(
                    "MEGAREST_PEER_ENABLED=true requires MEGAREST_PEERS_FILE to be set"
                        .to_string(),
                );
            }
        }

        if let Some(v) = get("MEGAREST_LISTEN_HTTP") {
            cfg.listen_http = split_csv(v);
        }
        if let Some(v) = get("MEGAREST_LISTEN_HTTPS") {
            cfg.listen_https = split_csv(v);
        }
        if let Some(v) = get("MEGAREST_LISTEN_UNIX") {
            cfg.listen_unix = split_csv(v).into_iter().map(PathBuf::from).collect();
        }
        cfg.systemd_tls = parse_bool_opt(get("MEGAREST_SYSTEMD_TLS"), false)?;
        cfg.tls_cert_file = get("MEGAREST_TLS_CERT_FILE").map(PathBuf::from);
        cfg.tls_key_file = get("MEGAREST_TLS_KEY_FILE").map(PathBuf::from);

        if let Some(raw_ui_enabled) = get("MEGAREST_UI_ENABLED") {
            let val = parse_bool_opt(Some(raw_ui_enabled), false)?;
            cfg.ui.enabled = val;
            cfg.ui.enabled_explicit_false = !val;
        }
        cfg.ui.on_main = parse_bool_opt(get("MEGAREST_UI_ON_MAIN"), false)?;
        if let Some(v) = get("MEGAREST_LISTEN_UI_HTTP") {
            cfg.ui.listen_http = split_csv(v);
        }
        if let Some(v) = get("MEGAREST_LISTEN_UI_UNIX") {
            cfg.ui.listen_unix = split_csv(v).into_iter().map(PathBuf::from).collect();
        }
        if let Some(v) = get("MEGAREST_UI_USERS_FILE") {
            cfg.ui.users_file = PathBuf::from(v);
        }
        if let Some(s) = get("MEGAREST_UI_SESSION_SECRET") {
            cfg.ui.session_secret = Some(s.as_bytes().to_vec());
        } else if let Some(p) = get("MEGAREST_UI_SESSION_SECRET_FILE") {
            let s = read_secret_file(p)?;
            if s.is_empty() {
                return Err(format!("MEGAREST_UI_SESSION_SECRET_FILE {p} is empty"));
            }
            cfg.ui.session_secret = Some(s.into_bytes());
        }
        if let Some(v) = get("MEGAREST_UI_SESSION_TTL") {
            let ttl = parse_duration(v)?;
            if ttl.is_zero() {
                return Err("MEGAREST_UI_SESSION_TTL must be greater than zero".to_string());
            }
            cfg.ui.session_ttl = ttl;
        }
        if let Some(v) = get("MEGAREST_UI_TRUSTED_PROXIES") {
            let mut proxies = Vec::new();
            for entry in split_csv(v) {
                proxies.push(IpNet::parse(&entry)?);
            }
            cfg.ui.trusted_proxies = proxies;
        }
        if let Some(v) = get("MEGAREST_UI_SLOW_REQUEST_MS") {
            cfg.ui.slow_request_threshold = parse_millis_or_duration(v)?;
        }

        if cfg.ui.enabled_explicit_false
            && (!cfg.ui.listen_http.is_empty() || !cfg.ui.listen_unix.is_empty())
        {
            return Err(
                "MEGAREST_UI_ENABLED=false cannot be combined with dedicated UI listeners (MEGAREST_LISTEN_UI_HTTP / MEGAREST_LISTEN_UI_UNIX)"
                    .to_string(),
            );
        }

        if let Some(raw_portal_enabled) = get("MEGAREST_PORTAL_ENABLED") {
            let val = parse_bool_opt(Some(raw_portal_enabled), false)?;
            cfg.portal.enabled = val;
            cfg.portal.enabled_explicit_false = !val;
        }
        if let Some(v) = get("MEGAREST_LISTEN_PORTAL_HTTP") {
            cfg.portal.listen_http = split_csv(v);
        }
        if let Some(v) = get("MEGAREST_LISTEN_PORTAL_UNIX") {
            cfg.portal.listen_unix = split_csv(v).into_iter().map(PathBuf::from).collect();
        }
        if let (Some(_), Some(_)) = (
            get("MEGAREST_PORTAL_SESSION_SECRET"),
            get("MEGAREST_PORTAL_SESSION_SECRET_FILE"),
        ) {
            return Err(
                "MEGAREST_PORTAL_SESSION_SECRET and MEGAREST_PORTAL_SESSION_SECRET_FILE are mutually exclusive"
                    .to_string(),
            );
        }
        if let Some(s) = get("MEGAREST_PORTAL_SESSION_SECRET") {
            cfg.portal.session_secret = Some(s.as_bytes().to_vec());
        } else if let Some(p) = get("MEGAREST_PORTAL_SESSION_SECRET_FILE") {
            let s = read_secret_file(p)?;
            if s.is_empty() {
                return Err(format!("MEGAREST_PORTAL_SESSION_SECRET_FILE {p} is empty"));
            }
            cfg.portal.session_secret = Some(s.into_bytes());
        }
        if let Some(v) = get("MEGAREST_PORTAL_SESSION_TTL") {
            let ttl = parse_duration(v)?;
            if ttl.is_zero() {
                return Err("MEGAREST_PORTAL_SESSION_TTL must be greater than zero".to_string());
            }
            cfg.portal.session_ttl = ttl;
        }
        if let Some(v) = get("MEGAREST_PORTAL_PUBLIC_URL") {
            cfg.portal.public_url = Some(normalize_portal_public_url(v)?);
        }
        if let Some(v) = get("MEGAREST_PORTAL_INVITE_DEFAULT_TTL") {
            let ttl = parse_duration(v)?;
            if ttl.is_zero() || ttl > MAX_PORTAL_INVITE_TTL {
                return Err(
                    "MEGAREST_PORTAL_INVITE_DEFAULT_TTL must be between 1s and 30d".to_string(),
                );
            }
            cfg.portal.invite_default_ttl = ttl;
        }
        cfg.portal.proxy_auth_enabled =
            parse_bool_opt(get("MEGAREST_PORTAL_PROXY_AUTH_ENABLED"), false)?;
        if let Some(v) = get("MEGAREST_PORTAL_PROXY_USER_HEADER") {
            cfg.portal.proxy_user_header = validate_proxy_header_name(
                "MEGAREST_PORTAL_PROXY_USER_HEADER",
                v,
            )?;
        }
        if let Some(v) = get("MEGAREST_PORTAL_PROXY_GROUPS_HEADER") {
            cfg.portal.proxy_groups_header = validate_proxy_header_name(
                "MEGAREST_PORTAL_PROXY_GROUPS_HEADER",
                v,
            )?;
        }
        if let Some(v) = get("MEGAREST_PORTAL_PROXY_GROUP_PREFIX") {
            if v.chars().any(|c| c.is_ascii_control()) {
                return Err(
                    "MEGAREST_PORTAL_PROXY_GROUP_PREFIX contains control characters".to_string(),
                );
            }
            cfg.portal.proxy_group_prefix = v.to_string();
        }
        if cfg.portal.enabled_explicit_false
            && (!cfg.portal.listen_http.is_empty() || !cfg.portal.listen_unix.is_empty())
        {
            return Err(
                "MEGAREST_PORTAL_ENABLED=false cannot be combined with dedicated portal listeners (MEGAREST_LISTEN_PORTAL_HTTP / MEGAREST_LISTEN_PORTAL_UNIX)"
                    .to_string(),
            );
        }

        if let Some(bucket) = get("MEGAREST_CONFIG_S3_BUCKET") {
            let endpoint = get("MEGAREST_CONFIG_S3_ENDPOINT")
                .ok_or_else(|| {
                    "MEGAREST_CONFIG_S3_BUCKET requires MEGAREST_CONFIG_S3_ENDPOINT to be set"
                        .to_string()
                })?
                .to_string();
            let access_key = get("MEGAREST_CONFIG_S3_ACCESS_KEY")
                .ok_or_else(|| {
                    "MEGAREST_CONFIG_S3_BUCKET requires MEGAREST_CONFIG_S3_ACCESS_KEY to be set"
                        .to_string()
                })?
                .to_string();
            let secret_key = match (
                get("MEGAREST_CONFIG_S3_SECRET_KEY"),
                get("MEGAREST_CONFIG_S3_SECRET_KEY_FILE"),
            ) {
                (Some(_), Some(_)) => {
                    return Err(
                        "MEGAREST_CONFIG_S3_SECRET_KEY and MEGAREST_CONFIG_S3_SECRET_KEY_FILE are mutually exclusive"
                            .to_string(),
                    );
                }
                (Some(s), None) => s.to_string(),
                (None, Some(p)) => {
                    let s = read_secret_file(p)?;
                    if s.is_empty() {
                        return Err(format!(
                            "MEGAREST_CONFIG_S3_SECRET_KEY_FILE {p} is empty"
                        ));
                    }
                    s
                }
                (None, None) => {
                    return Err(
                        "MEGAREST_CONFIG_S3_BUCKET requires MEGAREST_CONFIG_S3_SECRET_KEY or MEGAREST_CONFIG_S3_SECRET_KEY_FILE"
                            .to_string(),
                    );
                }
            };
            let prefix = get("MEGAREST_CONFIG_S3_PREFIX")
                .unwrap_or(DEFAULT_CONFIG_S3_PREFIX)
                .trim_matches('/')
                .to_string();
            let region = get("MEGAREST_CONFIG_S3_REGION")
                .unwrap_or(DEFAULT_CONFIG_S3_REGION)
                .to_string();
            let use_ssl = match get("MEGAREST_CONFIG_S3_USE_SSL") {
                Some(raw) => parse_bool_opt(Some(raw), false)?,
                None => endpoint.len() >= 8 && endpoint[..8].eq_ignore_ascii_case("https://"),
            };
            let path_style = parse_bool_opt(get("MEGAREST_CONFIG_S3_PATH_STYLE"), true)?;
            let ca_file = get("MEGAREST_CONFIG_S3_CA_FILE").map(PathBuf::from);
            let poll_interval = match get("MEGAREST_CONFIG_S3_POLL_INTERVAL") {
                Some(v) => parse_duration(v)?,
                None => DEFAULT_CONFIG_S3_POLL_INTERVAL,
            };
            cfg.config_s3 = Some(ConfigS3Config {
                endpoint,
                bucket: bucket.to_string(),
                prefix,
                access_key,
                secret_key,
                region,
                use_ssl,
                path_style,
                ca_file,
                poll_interval,
            });
        }

        if cfg.peer.enabled && cfg.config_s3.is_some() {
            return Err(
                "MEGAREST_CONFIG_S3_BUCKET cannot be combined with MEGAREST_PEER_ENABLED=true"
                    .to_string(),
            );
        }

        if let Some(v) = get("MEGAREST_LOG_LEVEL") {
            cfg.log_level = v.to_string();
        }

        Ok(cfg)
    }

    /// Returns a non-secret configuration summary safe to render in the Admin UI / JSON tools.
    pub fn redacted_summary(&self) -> RedactedConfigSummary {
        RedactedConfigSummary {
            storage: RedactedStorageConfig {
                base_path: self.storage.base_path.display().to_string(),
                pack_target_size: self.storage.pack_target_size,
                durability: self.storage.durability.as_str(),
                group_commit_window_ms: self.storage.group_commit_window.as_millis() as u64,
                write_lanes: self.storage.write_lanes,
                stage_mem_limit: self.storage.stage_mem_limit,
                max_upload_size: self.storage.max_upload_size,
                punch_hole: self.storage.punch_hole,
                punch_hole_min_bytes: self.storage.punch_hole_min_bytes,
                bg_compact_enabled: self.storage.bg_compact_enabled,
                bg_compact_dead_ratio: self.storage.bg_compact_dead_ratio,
                bg_compact_min_reclaimable: self.storage.bg_compact_min_reclaimable,
                bg_compact_concurrency: self.storage.bg_compact_concurrency,
                cache_bytes: self.storage.cache_bytes,
                localfs_fd_cache_size: self.storage.localfs_fd_cache_size,
                repo_idle_timeout_secs: self.storage.repo_idle_timeout.as_secs(),
                max_open_repos: self.storage.max_open_repos,
                trash_retention_secs: self.storage.trash_retention.as_secs(),
                min_free_bytes: self.storage.min_free_bytes,
                s3_stats_refresh_interval_secs: self.storage.s3_stats_refresh_interval.as_secs(),
                bcachefs_snapshots: self.storage.bcachefs_snapshots.as_str(),
                bcachefs_default_schedule_secs: self
                    .storage
                    .bcachefs_default_schedule
                    .map(|d| d.as_secs()),
                bcachefs_default_retention: self.storage.bcachefs_default_retention.clone(),
                tombstone_max_age_secs: self.storage.tombstone_max_age.as_secs(),
                tombstone_max_entries: self.storage.tombstone_max_entries,
            },
            auth_config_file: self.auth_config_file.display().to_string(),
            auth_cache_ttl_secs: self.auth_cache_ttl.as_secs(),
            config_s3: self.config_s3.as_ref().map(|s3| RedactedConfigS3Config {
                endpoint: s3.endpoint.clone(),
                bucket: s3.bucket.clone(),
                prefix: s3.prefix.clone(),
                region: s3.region.clone(),
                use_ssl: s3.use_ssl,
                path_style: s3.path_style,
                ca_file: s3.ca_file.as_ref().map(|p| p.display().to_string()),
                poll_interval_secs: s3.poll_interval.as_secs(),
                has_credentials: true,
            }),
            listen_http: self.listen_http.clone(),
            listen_https: self.listen_https.clone(),
            listen_unix: self
                .listen_unix
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            systemd_tls: self.systemd_tls,
            tls_cert_file: self
                .tls_cert_file
                .as_ref()
                .map(|p| p.display().to_string()),
            tls_key_file: self.tls_key_file.as_ref().map(|p| p.display().to_string()),
            ui: RedactedUiConfig {
                enabled: self.ui.enabled,
                enabled_explicit_false: self.ui.enabled_explicit_false,
                on_main: self.ui.on_main,
                listen_http: self.ui.listen_http.clone(),
                listen_unix: self
                    .ui
                    .listen_unix
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect(),
                users_file: self.ui.users_file.display().to_string(),
                has_session_secret: self.ui.session_secret.is_some(),
                session_ttl_secs: self.ui.session_ttl.as_secs(),
                trusted_proxies: self
                    .ui
                    .trusted_proxies
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                slow_request_threshold_ms: self.ui.slow_request_threshold.as_millis() as u64,
            },
            portal: RedactedPortalConfig {
                enabled: self.portal.enabled,
                enabled_explicit_false: self.portal.enabled_explicit_false,
                listen_http: self.portal.listen_http.clone(),
                listen_unix: self
                    .portal
                    .listen_unix
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect(),
                has_session_secret: self.portal.session_secret.is_some(),
                session_ttl_secs: self.portal.session_ttl.as_secs(),
                public_url: self.portal.public_url.clone(),
                invite_default_ttl_secs: self.portal.invite_default_ttl.as_secs(),
                proxy_auth_enabled: self.portal.proxy_auth_enabled,
                proxy_user_header: self.portal.proxy_user_header.clone(),
                proxy_groups_header: self.portal.proxy_groups_header.clone(),
                proxy_group_prefix: self.portal.proxy_group_prefix.clone(),
            },
            peer: RedactedPeerConfig {
                enabled: self.peer.enabled,
                peers_file: self
                    .peer
                    .peers_file
                    .as_ref()
                    .map(|p| p.display().to_string()),
                listen_quic: self.peer.listen_quic.clone(),
                tls_cert_file: self
                    .peer
                    .tls_cert_file
                    .as_ref()
                    .map(|p| p.display().to_string()),
                tls_key_file: self
                    .peer
                    .tls_key_file
                    .as_ref()
                    .map(|p| p.display().to_string()),
                concurrency: self.peer.concurrency,
                max_bandwidth_bytes_per_sec: self.peer.max_bandwidth_bytes_per_sec,
                sync_timeout_secs: self.peer.sync_timeout.as_secs(),
                reconcile_interval_secs: self.peer.reconcile_interval.as_secs(),
                two_pc_lease_secs: self.peer.two_pc_lease.as_secs(),
                congestion_control: self.peer.congestion_control.as_str().to_string(),
            },
            log_level: self.log_level.clone(),
        }
    }
}

fn parse_bandwidth_bytes_per_sec(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty bandwidth value".to_string());
    }
    let lower = t.to_ascii_lowercase();
    let stripped = if lower.ends_with("/sec") {
        &t[..t.len() - 4]
    } else if lower.ends_with("/s") {
        &t[..t.len() - 2]
    } else {
        t
    };
    parse_bytes(stripped)
}

pub fn validate_pack_target_size(bytes: u64) -> Result<(), String> {
    if !(MIN_PACK_TARGET_SIZE..=MAX_PACK_TARGET_SIZE).contains(&bytes) {
        return Err(format!(
            "pack_target_size {bytes} out of valid range [{MIN_PACK_TARGET_SIZE}..={MAX_PACK_TARGET_SIZE}] (1MiB..=1TiB)"
        ));
    }
    Ok(())
}

pub fn read_secret_file(p: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(p).map_err(|e| format!("read secret file {p}: {e}"))?;
    Ok(raw.trim_end_matches(['\r', '\n']).to_string())
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn normalize_portal_public_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("invalid MEGAREST_PORTAL_PUBLIC_URL {raw:?}: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "invalid MEGAREST_PORTAL_PUBLIC_URL scheme {other:?} (expected http or https)"
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err(format!(
            "invalid MEGAREST_PORTAL_PUBLIC_URL {raw:?}: missing host"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "invalid MEGAREST_PORTAL_PUBLIC_URL {raw:?}: query and fragment are not allowed"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_proxy_header_name(env_name: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{env_name} must not be empty"));
    }
    http::HeaderName::from_bytes(trimmed.as_bytes())
        .map_err(|e| format!("invalid {env_name} {trimmed:?}: {e}"))?;
    Ok(trimmed.to_string())
}

fn parse_bool_opt(v: Option<&str>, default: bool) -> Result<bool, String> {
    let Some(s) = v else {
        return Ok(default);
    };
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean value {s:?}")),
    }
}

pub fn parse_bytes(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty byte size".to_string());
    }
    let split_idx = t
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(t.len());
    if split_idx == 0 {
        return Err(format!("invalid byte size {s:?}"));
    }
    let num: u64 = t[..split_idx]
        .parse()
        .map_err(|_| format!("invalid byte size {s:?}"))?;
    let unit = t[split_idx..].trim().to_ascii_lowercase();
    let mult = match unit.as_str() {
        "" | "b" => 1u64,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1024,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1024 * 1024,
        "g" | "gb" => 1_000_000_000,
        "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" => 1_000_000_000_000,
        "ti" | "tib" => 1024 * 1024 * 1024 * 1024,
        _ => return Err(format!("unknown byte size unit {unit:?} in {s:?}")),
    };
    num.checked_mul(mult)
        .ok_or_else(|| format!("byte size overflow in {s:?}"))
}

/// Formats byte count in binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.2} {}", UNITS[idx])
}

pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty duration".to_string());
    }
    let split_idx = t
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(t.len());
    if split_idx == 0 {
        return Err(format!("invalid duration {s:?}"));
    }
    let num: u64 = t[..split_idx]
        .parse()
        .map_err(|_| format!("invalid duration {s:?}"))?;
    let unit = t[split_idx..].trim().to_ascii_lowercase();
    match unit.as_str() {
        "ms" => Ok(Duration::from_millis(num)),
        "us" | "µs" => Ok(Duration::from_micros(num)),
        "" | "s" | "sec" => Ok(Duration::from_secs(num)),
        "m" | "min" => num
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration overflow in {s:?}")),
        "h" | "hr" => num
            .checked_mul(3600)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration overflow in {s:?}")),
        "d" | "day" | "days" => num
            .checked_mul(86_400)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration overflow in {s:?}")),
        _ => Err(format!("unknown duration unit {unit:?} in {s:?}")),
    }
}

fn parse_millis_or_duration(s: &str) -> Result<Duration, String> {
    let t = s.trim();
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        let ms: u64 = t
            .parse()
            .map_err(|_| format!("invalid millisecond value {s:?}"))?;
        return Ok(Duration::from_millis(ms));
    }
    parse_duration(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_bytes_up_to_tib_and_durations() {
        assert_eq!(parse_bytes("16384").unwrap(), 16384);
        assert_eq!(parse_bytes("64MiB").unwrap(), 64 * 1024 * 1024);
        assert_eq!(parse_bytes("16GiB").unwrap(), 16 * 1024 * 1024 * 1024);
        assert_eq!(parse_bytes("16G").unwrap(), 16_000_000_000);
        assert_eq!(parse_bytes("1TiB").unwrap(), 1024 * 1024 * 1024 * 1024);
        assert_eq!(parse_bytes("2tb").unwrap(), 2_000_000_000_000);
        assert!(parse_bytes("MiB").is_err());
        assert!(parse_bytes("18446744073709551615GiB").is_err());

        assert_eq!(parse_duration("500us").unwrap(), Duration::from_micros(500));
        assert_eq!(parse_duration("10ms").unwrap(), Duration::from_millis(10));
        assert_eq!(parse_duration("1s").unwrap(), Duration::from_secs(1));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("720h").unwrap(), Duration::from_secs(720 * 3600));
        assert_eq!(parse_duration("7d").unwrap(), Duration::from_secs(7 * 86_400));
        assert_eq!(parse_duration("3days").unwrap(), Duration::from_secs(3 * 86_400));
        assert!(parse_duration("h").is_err());
    }

    #[test]
    fn ipnet_parses_and_canonicalizes_v4_and_v6() {
        let loop4 = IpNet::parse("127.0.0.0/8").unwrap();
        assert!(loop4.contains("127.0.0.1".parse().unwrap()));
        assert!(loop4.contains("::ffff:127.0.0.42".parse().unwrap()));
        assert!(!loop4.contains("10.0.0.1".parse().unwrap()));

        let bare_mapped = IpNet::parse("::ffff:192.168.1.10").unwrap();
        assert!(bare_mapped.contains("192.168.1.10".parse().unwrap()));
        assert!(bare_mapped.contains("::ffff:192.168.1.10".parse().unwrap()));
        assert!(!bare_mapped.contains("192.168.1.11".parse().unwrap()));

        let mapped_cidr = IpNet::parse("::ffff:10.20.0.0/112").unwrap();
        assert!(mapped_cidr.contains("10.20.5.6".parse().unwrap()));
        assert!(!mapped_cidr.contains("10.21.0.1".parse().unwrap()));

        let v6_loop = IpNet::parse("::1/128").unwrap();
        assert!(v6_loop.contains("::1".parse().unwrap()));
        assert!(!v6_loop.contains("::2".parse().unwrap()));

        assert!(IpNet::parse("127.0.0.1/33").is_err());
        assert!(IpNet::parse("::1/129").is_err());
        assert!(IpNet::parse("garbage").is_err());
    }

    #[test]
    fn config_from_map_parses_all_knobs_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let sess_file = dir.path().join("sess.key");
        std::fs::write(&sess_file, "super-secret-session-key\n").unwrap();

        let mut m = HashMap::new();
        m.insert("MEGAREST_BASE_PATH".into(), "/data/backups".into());
        m.insert("MEGAREST_PACK_TARGET_SIZE".into(), "16GiB".into());
        m.insert("MEGAREST_DURABILITY".into(), "relaxed".into());
        m.insert("MEGAREST_GROUP_COMMIT_WINDOW".into(), "12ms".into());
        m.insert("MEGAREST_WRITE_LANES".into(), "8".into());
        m.insert("MEGAREST_STAGE_MEM_LIMIT".into(), "8MiB".into());
        m.insert("MEGAREST_MAX_UPLOAD_SIZE".into(), "32GiB".into());
        m.insert("MEGAREST_PUNCH_HOLE".into(), "true".into());
        m.insert("MEGAREST_PUNCH_HOLE_MIN_BYTES".into(), "2MiB".into());
        m.insert("MEGAREST_BG_COMPACT_ENABLED".into(), "true".into());
        m.insert("MEGAREST_BG_COMPACT_DEAD_RATIO".into(), "0.35".into());
        m.insert("MEGAREST_BG_COMPACT_MIN_RECLAIMABLE".into(), "128MiB".into());
        m.insert("MEGAREST_BG_COMPACT_CONCURRENCY".into(), "2".into());
        m.insert("MEGAREST_CACHE_BYTES".into(), "512MiB".into());
        m.insert("MEGAREST_LOCALFS_FD_CACHE_SIZE".into(), "1024".into());
        m.insert("MEGAREST_REPO_IDLE_TIMEOUT".into(), "90s".into());
        m.insert("MEGAREST_MAX_OPEN_REPOS".into(), "512".into());
        m.insert("MEGAREST_TRASH_RETENTION".into(), "14d".into());
        m.insert("MEGAREST_MIN_FREE_BYTES".into(), "20GiB".into());
        m.insert("MEGAREST_S3_STATS_REFRESH_INTERVAL".into(), "2m".into());
        m.insert("MEGAREST_PEER_ENABLED".into(), "true".into());
        m.insert("MEGAREST_PEERS_FILE".into(), "/etc/megarest/peers.toml".into());
        m.insert("MEGAREST_LISTEN_PEER_QUIC".into(), "0.0.0.0:18443".into());
        m.insert("MEGAREST_PEER_TLS_CERT_FILE".into(), "/etc/megarest/peer.crt".into());
        m.insert("MEGAREST_PEER_TLS_KEY_FILE".into(), "/etc/megarest/peer.key".into());
        m.insert("MEGAREST_PEER_CONCURRENCY".into(), "8".into());
        m.insert("MEGAREST_PEER_MAX_BANDWIDTH".into(), "20MiB/s".into());
        m.insert("MEGAREST_PEER_SYNC_TIMEOUT".into(), "7s".into());
        m.insert("MEGAREST_PEER_RECONCILE_INTERVAL".into(), "12h".into());
        m.insert("MEGAREST_PEER_2PC_LEASE".into(), "15s".into());
        m.insert("MEGAREST_PEER_TOMBSTONE_MAX_AGE".into(), "14d".into());
        m.insert("MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES".into(), "50000".into());
        m.insert("MEGAREST_AUTH_CACHE_TTL".into(), "30s".into());
        m.insert("MEGAREST_UI_ENABLED".into(), "true".into());
        m.insert("MEGAREST_UI_ON_MAIN".into(), "false".into());
        m.insert("MEGAREST_LISTEN_UI_HTTP".into(), "127.0.0.1:18184".into());
        m.insert("MEGAREST_UI_SESSION_SECRET_FILE".into(), sess_file.display().to_string());
        m.insert("MEGAREST_UI_SLOW_REQUEST_MS".into(), "250".into());

        let cfg = Config::from_map(&m).unwrap();
        assert_eq!(cfg.storage.base_path, PathBuf::from("/data/backups"));
        assert_eq!(cfg.storage.pack_target_size, 16 * 1024 * 1024 * 1024);
        assert_eq!(cfg.storage.durability, DurabilityMode::Relaxed);
        assert_eq!(cfg.storage.group_commit_window, Duration::from_millis(12));
        assert_eq!(cfg.storage.write_lanes, 8);
        assert_eq!(cfg.storage.stage_mem_limit, 8 * 1024 * 1024);
        assert_eq!(cfg.storage.max_upload_size, 32 * 1024 * 1024 * 1024);
        assert!(cfg.storage.punch_hole);
        assert_eq!(cfg.storage.punch_hole_min_bytes, 2 * 1024 * 1024);
        assert!(cfg.storage.bg_compact_enabled);
        assert!((cfg.storage.bg_compact_dead_ratio - 0.35).abs() < f64::EPSILON);
        assert_eq!(cfg.storage.bg_compact_min_reclaimable, 128 * 1024 * 1024);
        assert_eq!(cfg.storage.bg_compact_concurrency, 2);
        assert_eq!(cfg.storage.cache_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.storage.localfs_fd_cache_size, 1024);
        assert_eq!(cfg.storage.repo_idle_timeout, Duration::from_secs(90));
        assert_eq!(cfg.storage.max_open_repos, 512);
        assert_eq!(cfg.storage.trash_retention, Duration::from_secs(14 * 86_400));
        assert_eq!(cfg.storage.min_free_bytes, 20 * 1024 * 1024 * 1024);
        assert_eq!(cfg.storage.s3_stats_refresh_interval, Duration::from_secs(120));
        assert!(cfg.peer.enabled);
        assert_eq!(
            cfg.peer.peers_file.as_deref(),
            Some(Path::new("/etc/megarest/peers.toml"))
        );
        assert_eq!(cfg.peer.listen_quic, vec!["0.0.0.0:18443"]);
        assert_eq!(cfg.peer.concurrency, 8);
        assert_eq!(cfg.peer.max_bandwidth_bytes_per_sec, 20 * 1024 * 1024);
        assert_eq!(cfg.peer.sync_timeout, Duration::from_secs(7));
        assert_eq!(cfg.peer.reconcile_interval, Duration::from_secs(12 * 3600));
        assert_eq!(cfg.peer.two_pc_lease, Duration::from_secs(15));
        assert_eq!(
            cfg.storage.tombstone_max_age,
            Duration::from_secs(14 * 86_400)
        );
        assert_eq!(cfg.storage.tombstone_max_entries, 50_000);
        assert_eq!(cfg.peer.congestion_control, PeerCongestionControl::Bbr);
        assert_eq!(cfg.auth_cache_ttl, Duration::from_secs(30));

        let mut cubic_m = m.clone();
        cubic_m.insert("MEGAREST_PEER_CONGESTION_CONTROL".into(), "CUBIC".into());
        assert_eq!(
            Config::from_map(&cubic_m).unwrap().peer.congestion_control,
            PeerCongestionControl::Cubic
        );
        let mut bad_cc = m.clone();
        bad_cc.insert("MEGAREST_PEER_CONGESTION_CONTROL".into(), "reno".into());
        assert!(Config::from_map(&bad_cc).is_err());

        let summary = cfg.redacted_summary();
        assert!(summary.ui.has_session_secret);
        assert!(summary.peer.enabled);
        assert_eq!(
            summary.peer.peers_file.as_deref(),
            Some("/etc/megarest/peers.toml")
        );
        assert_eq!(summary.peer.two_pc_lease_secs, 15);
        assert_eq!(summary.storage.tombstone_max_age_secs, 14 * 86_400);
        assert_eq!(summary.storage.tombstone_max_entries, 50_000);
        assert_eq!(summary.storage.min_free_bytes, 20 * 1024 * 1024 * 1024);
        assert_eq!(summary.storage.s3_stats_refresh_interval_secs, 120);
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("super-secret-session-key"));
    }

    #[test]
    fn validates_pack_target_bounds_and_ui_constraints() {
        let mut small = HashMap::new();
        small.insert("MEGAREST_PACK_TARGET_SIZE".into(), "512KiB".into());
        assert!(Config::from_map(&small).is_err());

        let mut huge = HashMap::new();
        huge.insert("MEGAREST_PACK_TARGET_SIZE".into(), "2TiB".into());
        assert!(Config::from_map(&huge).is_err());

        let mut bad_ui = HashMap::new();
        bad_ui.insert("MEGAREST_UI_ENABLED".into(), "false".into());
        bad_ui.insert("MEGAREST_LISTEN_UI_HTTP".into(), "127.0.0.1:9000".into());
        assert!(Config::from_map(&bad_ui).is_err());

        let mut conf_dir = HashMap::new();
        conf_dir.insert("CONFIGURATION_DIRECTORY".into(), "/run/conf/megarest".into());
        assert_eq!(
            Config::from_map(&conf_dir).unwrap().auth_config_file,
            PathBuf::from("/run/conf/megarest/config.toml")
        );

        conf_dir.insert("MEGAREST_AUTH_CONFIG_FILE".into(), "/custom/auth.toml".into());
        assert_eq!(
            Config::from_map(&conf_dir).unwrap().auth_config_file,
            PathBuf::from("/custom/auth.toml")
        );

        let mut bad_peer_missing = HashMap::new();
        bad_peer_missing.insert("MEGAREST_PEER_ENABLED".into(), "true".into());
        assert!(Config::from_map(&bad_peer_missing).is_err());

        let mut bad_peer_no_file = HashMap::new();
        bad_peer_no_file.insert("MEGAREST_PEER_ENABLED".into(), "true".into());
        bad_peer_no_file.insert("MEGAREST_PEER_TLS_CERT_FILE".into(), "/etc/megarest/peer.crt".into());
        bad_peer_no_file.insert("MEGAREST_PEER_TLS_KEY_FILE".into(), "/etc/megarest/peer.key".into());
        let err = Config::from_map(&bad_peer_no_file).unwrap_err();
        assert!(
            err.contains("MEGAREST_PEERS_FILE"),
            "unexpected error for missing MEGAREST_PEERS_FILE: {err}"
        );

        let mut legacy_endpoint = bad_peer_no_file.clone();
        legacy_endpoint.insert("MEGAREST_PEER_ENDPOINT".into(), "peer.example:18443".into());
        let err_ep = Config::from_map(&legacy_endpoint).unwrap_err();
        assert!(
            err_ep.contains("megarest peer migrate"),
            "expected migration hint for legacy endpoint: {err_ep}"
        );

        let mut legacy_pin = bad_peer_no_file.clone();
        legacy_pin.insert(
            "MEGAREST_PEER_CERT_SHA256".into(),
            "AABBCCDD00112233445566778899AABBCCDDEEFF00112233445566778899AABB".into(),
        );
        let err_pin = Config::from_map(&legacy_pin).unwrap_err();
        assert!(
            err_pin.contains("megarest peer migrate"),
            "expected migration hint for legacy cert pin: {err_pin}"
        );

        let mut zero_lease = HashMap::new();
        zero_lease.insert("MEGAREST_PEER_2PC_LEASE".into(), "0s".into());
        assert!(Config::from_map(&zero_lease).is_err());

        let mut bad_tomb_entries = HashMap::new();
        bad_tomb_entries.insert("MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES".into(), "nope".into());
        assert!(Config::from_map(&bad_tomb_entries).is_err());

        let def_peer = Config::from_map(&HashMap::new()).unwrap();
        assert_eq!(def_peer.peer.two_pc_lease, DEFAULT_PEER_2PC_LEASE);
        assert_eq!(def_peer.storage.tombstone_max_age, DEFAULT_TOMBSTONE_MAX_AGE);
        assert_eq!(
            def_peer.storage.tombstone_max_entries,
            DEFAULT_TOMBSTONE_MAX_ENTRIES
        );

        let mut bw = HashMap::new();
        bw.insert("MEGAREST_PEER_MAX_BANDWIDTH".into(), "50MiB/SEC".into());
        assert_eq!(
            Config::from_map(&bw).unwrap().peer.max_bandwidth_bytes_per_sec,
            50 * 1024 * 1024
        );

        let mut bad_lanes_zero = HashMap::new();
        bad_lanes_zero.insert("MEGAREST_WRITE_LANES".into(), "0".into());
        assert!(Config::from_map(&bad_lanes_zero).is_err());

        let mut bad_lanes_huge = HashMap::new();
        bad_lanes_huge.insert("MEGAREST_WRITE_LANES".into(), "17".into());
        assert!(Config::from_map(&bad_lanes_huge).is_err());
    }

    #[test]
    fn config_s3_parses_defaults_secret_file_ssl_inference_and_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let sec_file = dir.path().join("s3.secret");
        std::fs::write(&sec_file, "top-secret-s3-key\n").unwrap();

        let mut base = HashMap::new();
        base.insert("MEGAREST_CONFIG_S3_ENDPOINT".into(), "https://s3.example.org".into());
        base.insert("MEGAREST_CONFIG_S3_BUCKET".into(), "backup-cfg".into());
        base.insert("MEGAREST_CONFIG_S3_ACCESS_KEY".into(), "AKIATEST".into());
        base.insert("MEGAREST_CONFIG_S3_SECRET_KEY".into(), "inline-secret".into());

        let cfg = Config::from_map(&base).unwrap();
        let s3 = cfg.config_s3.as_ref().unwrap();
        assert_eq!(s3.endpoint, "https://s3.example.org");
        assert_eq!(s3.bucket, "backup-cfg");
        assert_eq!(s3.prefix, "_megarest");
        assert_eq!(s3.region, "us-east-1");
        assert!(s3.use_ssl);
        assert!(s3.path_style);
        assert_eq!(s3.poll_interval, Duration::from_secs(15));

        let summary = cfg.redacted_summary();
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("inline-secret"));
        assert!(!json.contains("AKIATEST"));
        assert!(summary.config_s3.unwrap().has_credentials);

        let mut with_file = HashMap::new();
        with_file.insert("MEGAREST_CONFIG_S3_ENDPOINT".into(), "http://127.0.0.1:9000".into());
        with_file.insert("MEGAREST_CONFIG_S3_BUCKET".into(), "cfg-bkt".into());
        with_file.insert("MEGAREST_CONFIG_S3_PREFIX".into(), "/prod/meta/".into());
        with_file.insert("MEGAREST_CONFIG_S3_ACCESS_KEY".into(), "minio".into());
        with_file.insert(
            "MEGAREST_CONFIG_S3_SECRET_KEY_FILE".into(),
            sec_file.display().to_string(),
        );
        with_file.insert("MEGAREST_CONFIG_S3_PATH_STYLE".into(), "false".into());
        with_file.insert("MEGAREST_CONFIG_S3_POLL_INTERVAL".into(), "0s".into());
        let cfg2 = Config::from_map(&with_file).unwrap();
        let s3_2 = cfg2.config_s3.as_ref().unwrap();
        assert_eq!(s3_2.prefix, "prod/meta");
        assert_eq!(s3_2.secret_key, "top-secret-s3-key");
        assert!(!s3_2.use_ssl);
        assert!(!s3_2.path_style);
        assert_eq!(s3_2.poll_interval, Duration::ZERO);

        // Mutually exclusive inline secret + file
        let mut both = with_file.clone();
        both.insert("MEGAREST_CONFIG_S3_SECRET_KEY".into(), "dup".into());
        assert!(Config::from_map(&both).is_err());

        // Disallowed alongside PEER_ENABLED=true
        let mut peer_combo = base.clone();
        peer_combo.insert("MEGAREST_PEER_ENABLED".into(), "true".into());
        peer_combo.insert("MEGAREST_PEERS_FILE".into(), "/etc/megarest/peers.toml".into());
        peer_combo.insert("MEGAREST_PEER_TLS_CERT_FILE".into(), "/tmp/p.crt".into());
        peer_combo.insert("MEGAREST_PEER_TLS_KEY_FILE".into(), "/tmp/p.key".into());
        assert!(Config::from_map(&peer_combo).is_err());
    }

    #[test]
    fn bcachefs_env_and_retention_policy_parsing() {
        // Default values
        let def = Config::from_map(&HashMap::new()).unwrap();
        assert_eq!(def.storage.bcachefs_snapshots, BcachefsSnapshotMode::Auto);
        assert_eq!(def.storage.bcachefs_default_schedule, None);
        assert_eq!(
            def.storage.bcachefs_default_retention.as_deref(),
            Some("7d:14,30d:6")
        );

        let mut vars = HashMap::new();
        vars.insert("MEGAREST_BCACHEFS_SNAPSHOTS".into(), "true".into());
        vars.insert("MEGAREST_BCACHEFS_DEFAULT_SCHEDULE".into(), "6h".into());
        vars.insert(
            "MEGAREST_BCACHEFS_DEFAULT_RETENTION".into(),
            "24h:7,7d:4,30d:6".into(),
        );
        let cfg = Config::from_map(&vars).unwrap();
        assert_eq!(
            cfg.storage.bcachefs_snapshots,
            BcachefsSnapshotMode::Enabled
        );
        assert_eq!(
            cfg.storage.bcachefs_default_schedule,
            Some(Duration::from_secs(6 * 3600))
        );
        assert_eq!(
            cfg.storage.bcachefs_default_retention.as_deref(),
            Some("24h:7,7d:4,30d:6")
        );

        let summary = cfg.redacted_summary();
        assert_eq!(summary.storage.bcachefs_snapshots, "true");
        assert_eq!(summary.storage.bcachefs_default_schedule_secs, Some(6 * 3600));
        assert_eq!(
            summary.storage.bcachefs_default_retention.as_deref(),
            Some("24h:7,7d:4,30d:6")
        );

        // Simple max-age spec ("14d") and "off" overrides
        let simple = parse_snapshot_retention_spec("14d").unwrap();
        assert_eq!(simple.tiers.len(), 1);
        assert_eq!(simple.tiers[0].window, Duration::from_secs(14 * 86_400));
        assert_eq!(simple.tiers[0].keep, None);

        let tiered = parse_snapshot_retention_spec("30d:6, 24h:7, 7d:4").unwrap();
        assert_eq!(tiered.tiers.len(), 3);
        assert_eq!(tiered.tiers[0].window, Duration::from_secs(24 * 3600));
        assert_eq!(tiered.tiers[0].keep, Some(7));
        assert_eq!(tiered.tiers[1].window, Duration::from_secs(7 * 86_400));
        assert_eq!(tiered.tiers[1].keep, Some(4));
        assert_eq!(tiered.tiers[2].window, Duration::from_secs(30 * 86_400));
        assert_eq!(tiered.tiers[2].keep, Some(6));

        let mut off = HashMap::new();
        off.insert("MEGAREST_BCACHEFS_SNAPSHOTS".into(), "false".into());
        off.insert("MEGAREST_BCACHEFS_DEFAULT_SCHEDULE".into(), "OFF".into());
        off.insert("MEGAREST_BCACHEFS_DEFAULT_RETENTION".into(), "none".into());
        let cfg_off = Config::from_map(&off).unwrap();
        assert_eq!(
            cfg_off.storage.bcachefs_snapshots,
            BcachefsSnapshotMode::Disabled
        );
        assert_eq!(cfg_off.storage.bcachefs_default_schedule, None);
        assert_eq!(cfg_off.storage.bcachefs_default_retention, None);

        // Invalid values rejected
        assert!(parse_snapshot_retention_spec("").is_err());
        assert!(parse_snapshot_retention_spec("7d:0").is_err());
        assert!(parse_snapshot_retention_spec("0s:4").is_err());
        assert!(parse_snapshot_retention_spec("7d:4,").is_err());

        let mut bad_mode = HashMap::new();
        bad_mode.insert("MEGAREST_BCACHEFS_SNAPSHOTS".into(), "maybe".into());
        assert!(Config::from_map(&bad_mode).is_err());

        let mut zero_sched = HashMap::new();
        zero_sched.insert("MEGAREST_BCACHEFS_DEFAULT_SCHEDULE".into(), "0s".into());
        assert!(Config::from_map(&zero_sched).is_err());
    }

    #[test]
    fn portal_env_config_parses_validates_and_redacts() {
        let dir = tempfile::tempdir().unwrap();
        let sec_file = dir.path().join("portal.key");
        std::fs::write(&sec_file, "portal-super-secret\n").unwrap();

        let mut vars = HashMap::new();
        vars.insert("MEGAREST_PORTAL_ENABLED".into(), "true".into());
        vars.insert(
            "MEGAREST_LISTEN_PORTAL_HTTP".into(),
            "127.0.0.1:18185, 127.0.0.1:18186".into(),
        );
        vars.insert(
            "MEGAREST_LISTEN_PORTAL_UNIX".into(),
            "/run/megarest/portal.sock".into(),
        );
        vars.insert(
            "MEGAREST_PORTAL_SESSION_SECRET_FILE".into(),
            sec_file.display().to_string(),
        );
        vars.insert("MEGAREST_PORTAL_SESSION_TTL".into(), "12h".into());
        vars.insert(
            "MEGAREST_PORTAL_PUBLIC_URL".into(),
            "https://backup.example.com/sub/".into(),
        );
        vars.insert("MEGAREST_PORTAL_INVITE_DEFAULT_TTL".into(), "48h".into());
        vars.insert("MEGAREST_PORTAL_PROXY_AUTH_ENABLED".into(), "true".into());
        vars.insert("MEGAREST_PORTAL_PROXY_USER_HEADER".into(), "X-Auth-User".into());
        vars.insert(
            "MEGAREST_PORTAL_PROXY_GROUPS_HEADER".into(),
            "X-Auth-Groups".into(),
        );
        vars.insert("MEGAREST_PORTAL_PROXY_GROUP_PREFIX".into(), "megarest:".into());

        let cfg = Config::from_map(&vars).unwrap();
        assert!(cfg.portal.enabled);
        assert!(!cfg.portal.enabled_explicit_false);
        assert_eq!(
            cfg.portal.listen_http,
            vec!["127.0.0.1:18185", "127.0.0.1:18186"]
        );
        assert_eq!(
            cfg.portal.listen_unix,
            vec![PathBuf::from("/run/megarest/portal.sock")]
        );
        assert_eq!(
            cfg.portal.session_secret.as_deref(),
            Some(b"portal-super-secret".as_slice())
        );
        assert_eq!(cfg.portal.session_ttl, Duration::from_secs(12 * 3600));
        assert_eq!(
            cfg.portal.public_url.as_deref(),
            Some("https://backup.example.com/sub")
        );
        assert_eq!(
            cfg.portal.invite_default_ttl,
            Duration::from_secs(48 * 3600)
        );
        assert!(cfg.portal.proxy_auth_enabled);
        assert_eq!(cfg.portal.proxy_user_header, "X-Auth-User");
        assert_eq!(cfg.portal.proxy_groups_header, "X-Auth-Groups");
        assert_eq!(cfg.portal.proxy_group_prefix, "megarest:");

        let summary = cfg.redacted_summary();
        assert!(summary.portal.has_session_secret);
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("portal-super-secret"));

        // Invalid combinations rejected
        let mut bad_false = HashMap::new();
        bad_false.insert("MEGAREST_PORTAL_ENABLED".into(), "false".into());
        bad_false.insert("MEGAREST_LISTEN_PORTAL_HTTP".into(), "127.0.0.1:18185".into());
        assert!(Config::from_map(&bad_false).is_err());

        let mut bad_url = HashMap::new();
        bad_url.insert(
            "MEGAREST_PORTAL_PUBLIC_URL".into(),
            "ftp://backup.example.com".into(),
        );
        assert!(Config::from_map(&bad_url).is_err());

        let mut bad_invite_ttl = HashMap::new();
        bad_invite_ttl.insert("MEGAREST_PORTAL_INVITE_DEFAULT_TTL".into(), "31d".into());
        assert!(Config::from_map(&bad_invite_ttl).is_err());

        let mut bad_hdr = HashMap::new();
        bad_hdr.insert(
            "MEGAREST_PORTAL_PROXY_USER_HEADER".into(),
            "Bad Header Name".into(),
        );
        assert!(Config::from_map(&bad_hdr).is_err());
    }
}
