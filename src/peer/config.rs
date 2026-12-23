//! Node-local `peers.toml` (`MEGAREST_PEERS_FILE`) schema, validation, and group translation.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{PeerCongestionControl, parse_bytes};
use crate::storage::{parse_hex_sha256, validate_repo_or_group_name};

#[derive(Debug, Error)]
pub enum PeersConfigError {
    #[error("failed to read peers config {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse peers config TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid peers config: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerSyncConfigMode {
    #[default]
    None,
    Pull,
    Push,
    Bidirectional,
}

impl PeerSyncConfigMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pull => "pull",
            Self::Push => "push",
            Self::Bidirectional => "bidirectional",
        }
    }

    pub const fn can_accept_push(&self) -> bool {
        matches!(self, Self::Pull | Self::Bidirectional)
    }

    pub const fn should_push_to(&self) -> bool {
        matches!(self, Self::Push | Self::Bidirectional)
    }
}

impl fmt::Display for PeerSyncConfigMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerGroupRole {
    Active,
    PassiveTarget,
    PassiveSource,
}

impl PeerGroupRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PassiveTarget => "passive_target",
            Self::PassiveSource => "passive_source",
        }
    }
}

impl fmt::Display for PeerGroupRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerGroupMapping {
    pub local: String,
    pub remote: String,
    pub role: PeerGroupRole,
    pub ignore_deletes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntryConfig {
    pub name: String,
    pub cert_sha256: [u8; 32],
    pub cert_sha256_hex: String,
    pub endpoint: Option<String>,
    pub sync_config: PeerSyncConfigMode,
    pub max_bandwidth: Option<u64>,
    pub concurrency: Option<usize>,
    pub congestion_control: Option<PeerCongestionControl>,
    pub allowed_groups: Option<Vec<String>>,
    pub groups: Vec<PeerGroupMapping>,
    group_by_local: HashMap<String, usize>,
    group_by_remote: HashMap<String, usize>,
    allowed_group_set: Option<HashSet<String>>,
}

impl PeerEntryConfig {
    pub fn group_mapping_by_local(&self, local_group: &str) -> Option<&PeerGroupMapping> {
        self.group_by_local
            .get(local_group)
            .map(|&idx| &self.groups[idx])
    }

    pub fn group_mapping_by_remote(&self, remote_group: &str) -> Option<&PeerGroupMapping> {
        self.group_by_remote
            .get(remote_group)
            .map(|&idx| &self.groups[idx])
    }

    fn translate_remote_to_local<'a>(&'a self, remote_group: &'a str) -> Option<&'a str> {
        if let Some(&idx) = self.group_by_remote.get(remote_group) {
            return Some(self.groups[idx].local.as_str());
        }
        // Prevent accessing an explicitly remapped local group under its unmapped name.
        if self.group_by_local.contains_key(remote_group) {
            return None;
        }
        if self.sync_config == PeerSyncConfigMode::None {
            return None;
        }
        match self.allowed_group_set {
            None => Some(remote_group),
            Some(ref allowed) if allowed.contains(remote_group) => Some(remote_group),
            Some(_) => None,
        }
    }

    fn translate_local_to_remote<'a>(&'a self, local_group: &'a str) -> Option<&'a str> {
        if let Some(&idx) = self.group_by_local.get(local_group) {
            return Some(self.groups[idx].remote.as_str());
        }
        // Prevent colliding with the remote side of an existing explicit mapping.
        if self.group_by_remote.contains_key(local_group) {
            return None;
        }
        if self.sync_config == PeerSyncConfigMode::None {
            return None;
        }
        match self.allowed_group_set {
            None => Some(local_group),
            Some(ref allowed) if allowed.contains(local_group) => Some(local_group),
            Some(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersConfig {
    pub node_name: String,
    pub peers: Vec<PeerEntryConfig>,
    by_name: HashMap<String, usize>,
    by_pin: HashMap<[u8; 32], usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedPeerGroupMapping {
    pub local: String,
    pub remote: String,
    pub role: &'static str,
    pub ignore_deletes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedPeerEntry {
    pub name: String,
    pub cert_sha256_hex: String,
    pub endpoint: Option<String>,
    pub sync_config: &'static str,
    pub max_bandwidth_bytes_per_sec: Option<u64>,
    pub concurrency: Option<usize>,
    pub congestion_control: Option<&'static str>,
    pub allowed_groups: Option<Vec<String>>,
    pub groups: Vec<RedactedPeerGroupMapping>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedPeersConfig {
    pub node_name: String,
    pub config_read_only: bool,
    pub peers: Vec<RedactedPeerEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeersConfigFile {
    node_name: String,
    #[serde(default)]
    peers: Vec<PeerEntryFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEntryFile {
    name: String,
    cert_sha256: String,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    sync_config: PeerSyncConfigMode,
    #[serde(default)]
    max_bandwidth: Option<String>,
    #[serde(default)]
    concurrency: Option<usize>,
    #[serde(default)]
    congestion_control: Option<String>,
    #[serde(default)]
    allowed_groups: Option<Vec<String>>,
    #[serde(default)]
    groups: Vec<PeerGroupMappingFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerGroupMappingFile {
    local: String,
    #[serde(default)]
    remote: Option<String>,
    role: PeerGroupRole,
    #[serde(default)]
    ignore_deletes: bool,
}

impl PeersConfig {
    pub fn load_from_file(path: &Path) -> Result<Self, PeersConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| PeersConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, PeersConfigError> {
        let parsed: PeersConfigFile = toml::from_str(raw)?;
        Self::compile(parsed)
    }

    fn compile(file: PeersConfigFile) -> Result<Self, PeersConfigError> {
        validate_node_or_peer_name(&file.node_name)
            .map_err(|e| PeersConfigError::Validation(format!("node_name: {e}")))?;

        let mut peers: Vec<PeerEntryConfig> = Vec::with_capacity(file.peers.len());
        let mut by_name: HashMap<String, usize> = HashMap::with_capacity(file.peers.len());
        let mut by_pin: HashMap<[u8; 32], usize> = HashMap::with_capacity(file.peers.len());

        for raw_peer in file.peers {
            let name = raw_peer.name;
            validate_node_or_peer_name(&name)
                .map_err(|e| PeersConfigError::Validation(format!("peer name: {e}")))?;

            if name == file.node_name {
                return Err(PeersConfigError::Validation(format!(
                    "peer name {name:?} must not equal node_name"
                )));
            }
            if by_name.contains_key(&name) {
                return Err(PeersConfigError::Validation(format!(
                    "duplicate peer name {name:?}"
                )));
            }

            let normalized_pin = raw_peer.cert_sha256.trim().to_ascii_lowercase();
            let cert_sha256 = parse_hex_sha256(&normalized_pin).map_err(|e| {
                PeersConfigError::Validation(format!("peer {name:?}: invalid cert_sha256: {e}"))
            })?;
            if let Some(&existing_idx) = by_pin.get(&cert_sha256) {
                let existing_name: &str = &peers[existing_idx].name;
                return Err(PeersConfigError::Validation(format!(
                    "peer {name:?}: duplicate cert_sha256 already assigned to peer {existing_name:?}"
                )));
            }
            let cert_sha256_hex = hex::encode(cert_sha256);

            let endpoint = match raw_peer.endpoint {
                Some(ep) => {
                    let trimmed = ep.trim();
                    if trimmed.is_empty() {
                        return Err(PeersConfigError::Validation(format!(
                            "peer {name:?}: endpoint must not be empty"
                        )));
                    }
                    Some(trimmed.to_string())
                }
                None => None,
            };

            let max_bandwidth = match raw_peer.max_bandwidth {
                Some(ref raw_bw) => Some(parse_bandwidth_bytes_per_sec(raw_bw).map_err(|e| {
                    PeersConfigError::Validation(format!(
                        "peer {name:?}: invalid max_bandwidth: {e}"
                    ))
                })?),
                None => None,
            };

            if raw_peer.concurrency == Some(0) {
                return Err(PeersConfigError::Validation(format!(
                    "peer {name:?}: concurrency must be >= 1"
                )));
            }

            let congestion_control = match raw_peer.congestion_control {
                Some(ref raw_cc) => Some(PeerCongestionControl::parse(raw_cc).map_err(|_| {
                    PeersConfigError::Validation(format!(
                        "peer {name:?}: invalid congestion_control {raw_cc:?} (expected 'bbr' or 'cubic')"
                    ))
                })?),
                None => None,
            };

            let (allowed_groups, allowed_group_set) = match raw_peer.allowed_groups {
                Some(list) => {
                    let mut out = Vec::with_capacity(list.len());
                    let mut set = HashSet::with_capacity(list.len());
                    for group in list {
                        validate_repo_or_group_name(&group).map_err(|e| {
                            PeersConfigError::Validation(format!(
                                "peer {name:?}: invalid allowed_groups entry: {e}"
                            ))
                        })?;
                        if !set.insert(group.clone()) {
                            return Err(PeersConfigError::Validation(format!(
                                "peer {name:?}: duplicate allowed_groups entry {group:?}"
                            )));
                        }
                        out.push(group);
                    }
                    (Some(out), Some(set))
                }
                None => (None, None),
            };

            let mut groups = Vec::with_capacity(raw_peer.groups.len());
            let mut group_by_local = HashMap::with_capacity(raw_peer.groups.len());
            let mut group_by_remote = HashMap::with_capacity(raw_peer.groups.len());

            for raw_group in raw_peer.groups {
                let local = raw_group.local;
                validate_repo_or_group_name(&local).map_err(|e| {
                    PeersConfigError::Validation(format!(
                        "peer {name:?}: invalid groups.local: {e}"
                    ))
                })?;

                let remote = match raw_group.remote {
                    Some(r) => {
                        validate_repo_or_group_name(&r).map_err(|e| {
                            PeersConfigError::Validation(format!(
                                "peer {name:?}: invalid groups.remote for local {local:?}: {e}"
                            ))
                        })?;
                        r
                    }
                    None => local.clone(),
                };

                if raw_group.ignore_deletes && raw_group.role != PeerGroupRole::PassiveSource {
                    return Err(PeersConfigError::Validation(format!(
                        "peer {name:?}: group {local:?}: ignore_deletes = true is only allowed when role = \"passive_source\""
                    )));
                }
                if group_by_local.contains_key(&local) {
                    return Err(PeersConfigError::Validation(format!(
                        "peer {name:?}: duplicate groups.local entry {local:?}"
                    )));
                }
                if group_by_remote.contains_key(&remote) {
                    return Err(PeersConfigError::Validation(format!(
                        "peer {name:?}: duplicate groups.remote entry {remote:?}"
                    )));
                }
                if allowed_group_set
                    .as_ref()
                    .is_some_and(|allowed| !allowed.contains(&local))
                {
                    return Err(PeersConfigError::Validation(format!(
                        "peer {name:?}: group {local:?} is excluded from allowed_groups"
                    )));
                }

                let group_idx = groups.len();
                group_by_local.insert(local.clone(), group_idx);
                group_by_remote.insert(remote.clone(), group_idx);
                groups.push(PeerGroupMapping {
                    local,
                    remote,
                    role: raw_group.role,
                    ignore_deletes: raw_group.ignore_deletes,
                });
            }

            let peer_idx = peers.len();
            by_name.insert(name.clone(), peer_idx);
            by_pin.insert(cert_sha256, peer_idx);
            peers.push(PeerEntryConfig {
                name,
                cert_sha256,
                cert_sha256_hex,
                endpoint,
                sync_config: raw_peer.sync_config,
                max_bandwidth,
                concurrency: raw_peer.concurrency,
                congestion_control,
                allowed_groups,
                groups,
                group_by_local,
                group_by_remote,
                allowed_group_set,
            });
        }

        Ok(Self {
            node_name: file.node_name,
            peers,
            by_name,
            by_pin,
        })
    }

    pub fn peer(&self, name: &str) -> Option<&PeerEntryConfig> {
        self.by_name.get(name).map(|&idx| &self.peers[idx])
    }

    pub fn peer_by_pin(&self, sha256: &[u8; 32]) -> Option<&PeerEntryConfig> {
        self.by_pin.get(sha256).map(|&idx| &self.peers[idx])
    }

    pub fn pin_map(&self) -> HashMap<[u8; 32], String> {
        self.peers
            .iter()
            .map(|p| (p.cert_sha256, p.name.clone()))
            .collect()
    }

    pub fn is_config_read_only(&self) -> bool {
        self.peers
            .iter()
            .any(|p| p.sync_config == PeerSyncConfigMode::Pull)
            && !self.peers.iter().any(|p| {
                matches!(
                    p.sync_config,
                    PeerSyncConfigMode::Push | PeerSyncConfigMode::Bidirectional
                )
            })
    }

    pub fn can_accept_config_push(&self, peer_name: &str) -> bool {
        self.peer(peer_name)
            .is_some_and(|p| p.sync_config.can_accept_push())
    }

    pub fn should_push_config_to(&self, peer_name: &str) -> bool {
        self.peer(peer_name)
            .is_some_and(|p| p.sync_config.should_push_to())
    }

    pub fn translate_remote_to_local<'a>(
        &'a self,
        peer_name: &str,
        remote_group: &'a str,
    ) -> Option<&'a str> {
        self.peer(peer_name)
            .and_then(|p| p.translate_remote_to_local(remote_group))
    }

    pub fn translate_local_to_remote<'a>(
        &'a self,
        peer_name: &str,
        local_group: &'a str,
    ) -> Option<&'a str> {
        self.peer(peer_name)
            .and_then(|p| p.translate_local_to_remote(local_group))
    }

    /// Returns a read-only summary safe to expose in the Admin UI and `megarest peer status`.
    pub fn redacted_summary(&self) -> RedactedPeersConfig {
        RedactedPeersConfig {
            node_name: self.node_name.clone(),
            config_read_only: self.is_config_read_only(),
            peers: self
                .peers
                .iter()
                .map(|p| RedactedPeerEntry {
                    name: p.name.clone(),
                    cert_sha256_hex: p.cert_sha256_hex.clone(),
                    endpoint: p.endpoint.clone(),
                    sync_config: p.sync_config.as_str(),
                    max_bandwidth_bytes_per_sec: p.max_bandwidth,
                    concurrency: p.concurrency,
                    congestion_control: p.congestion_control.map(PeerCongestionControl::as_str),
                    allowed_groups: p.allowed_groups.clone(),
                    groups: p
                        .groups
                        .iter()
                        .map(|g| RedactedPeerGroupMapping {
                            local: g.local.clone(),
                            remote: g.remote.clone(),
                            role: g.role.as_str(),
                            ignore_deletes: g.ignore_deletes,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

/// Validates a node or peer name against `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn validate_node_or_peer_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "invalid node/peer name length for {name:?} (expected 1..=64)"
        ));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid node/peer name {name:?}: must start with lowercase ASCII letter or digit"
        ));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-') {
            return Err(format!(
                "invalid node/peer name {name:?}: disallowed character {:?}",
                b as char
            ));
        }
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    const PIN_HOME: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PIN_NAS: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const PIN_BOB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PIN_EXTRA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn parses_valid_fleet_nas_and_federated_config() {
        let toml = format!(
            r#"
node_name = "colo"

[[peers]]
name = "home"
cert_sha256 = "{}"
sync_config = "bidirectional"
max_bandwidth = "40MiB/s"
concurrency = 16
congestion_control = "BBR"

[[peers]]
name = "nas"
cert_sha256 = "{PIN_NAS}"
endpoint = "  nas.internal:18443  "
sync_config = "push"
max_bandwidth = "25MB/sec"
congestion_control = "cubic"
allowed_groups = ["photos", "work"]

[[peers.groups]]
local = "photos"
role = "passive_target"

[[peers]]
name = "friend-bob"
cert_sha256 = "{PIN_BOB}"
endpoint = "backup.bob.example:18443"
max_bandwidth = "10MiB"

[[peers.groups]]
local = "photos"
remote = "from-paul-photos"
role = "passive_target"

[[peers.groups]]
local = "friend-bob-family"
remote = "family"
role = "passive_source"
ignore_deletes = true
"#,
            PIN_HOME.to_ascii_uppercase()
        );

        let cfg = PeersConfig::from_toml_str(&toml).unwrap();
        assert_eq!(cfg.node_name, "colo");
        assert_eq!(cfg.peers.len(), 3);
        assert!(!cfg.is_config_read_only());

        let home = cfg.peer("home").unwrap();
        assert_eq!(home.cert_sha256_hex, PIN_HOME);
        assert_eq!(home.endpoint, None);
        assert_eq!(home.sync_config, PeerSyncConfigMode::Bidirectional);
        assert_eq!(home.max_bandwidth, Some(40 * 1024 * 1024));
        assert_eq!(home.concurrency, Some(16));
        assert_eq!(home.congestion_control, Some(PeerCongestionControl::Bbr));
        assert!(cfg.peer_by_pin(&home.cert_sha256).is_some());
        assert_eq!(
            cfg.peer_by_pin(&home.cert_sha256).unwrap().name,
            "home"
        );

        let nas = cfg.peer("nas").unwrap();
        assert_eq!(nas.endpoint.as_deref(), Some("nas.internal:18443"));
        assert_eq!(nas.sync_config, PeerSyncConfigMode::Push);
        assert_eq!(nas.max_bandwidth, Some(25_000_000));
        assert_eq!(nas.congestion_control, Some(PeerCongestionControl::Cubic));
        assert_eq!(nas.groups.len(), 1);
        assert_eq!(nas.groups[0].local, "photos");
        assert_eq!(nas.groups[0].remote, "photos");
        assert_eq!(nas.groups[0].role, PeerGroupRole::PassiveTarget);
        assert!(!nas.groups[0].ignore_deletes);

        let bob = cfg.peer("friend-bob").unwrap();
        assert_eq!(bob.sync_config, PeerSyncConfigMode::None);
        assert_eq!(bob.max_bandwidth, Some(10 * 1024 * 1024));
        assert_eq!(bob.groups.len(), 2);
        let fam = bob.group_mapping_by_local("friend-bob-family").unwrap();
        assert_eq!(fam.remote, "family");
        assert_eq!(fam.role, PeerGroupRole::PassiveSource);
        assert!(fam.ignore_deletes);
        assert_eq!(
            bob.group_mapping_by_remote("from-paul-photos").unwrap().local,
            "photos"
        );

        let pin_map = cfg.pin_map();
        assert_eq!(pin_map.len(), 3);
        assert_eq!(pin_map.get(&home.cert_sha256).map(String::as_str), Some("home"));
        assert_eq!(pin_map.get(&nas.cert_sha256).map(String::as_str), Some("nas"));
        assert_eq!(pin_map.get(&bob.cert_sha256).map(String::as_str), Some("friend-bob"));

        let summary = cfg.redacted_summary();
        assert_eq!(summary.node_name, "colo");
        assert!(!summary.config_read_only);
        assert_eq!(summary.peers.len(), 3);
        assert_eq!(summary.peers[0].sync_config, "bidirectional");
        assert_eq!(summary.peers[0].congestion_control, Some("bbr"));
        assert_eq!(summary.peers[2].sync_config, "none");
        assert_eq!(summary.peers[2].groups[1].role, "passive_source");
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json["node_name"], "colo");
        assert_eq!(json["peers"][1]["max_bandwidth_bytes_per_sec"], 25_000_000);
        assert_eq!(json["peers"][2]["groups"][1]["ignore_deletes"], true);
    }

    #[test]
    fn load_from_file_reads_valid_file_and_reports_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        std::fs::write(
            &path,
            format!(
                "node_name = \"nas\"\n\n[[peers]]\nname = \"colo\"\ncert_sha256 = \"{PIN_HOME}\"\nsync_config = \"pull\"\n"
            ),
        )
        .unwrap();

        let cfg = PeersConfig::load_from_file(&path).unwrap();
        assert_eq!(cfg.node_name, "nas");
        assert!(cfg.is_config_read_only());

        let missing = dir.path().join("does-not-exist.toml");
        assert!(matches!(
            PeersConfig::load_from_file(&missing),
            Err(PeersConfigError::Io { .. })
        ));
    }

    #[test]
    fn directional_sync_config_helpers_behave_correctly() {
        assert!(!PeerSyncConfigMode::None.can_accept_push());
        assert!(!PeerSyncConfigMode::None.should_push_to());
        assert!(PeerSyncConfigMode::Pull.can_accept_push());
        assert!(!PeerSyncConfigMode::Pull.should_push_to());
        assert!(!PeerSyncConfigMode::Push.can_accept_push());
        assert!(PeerSyncConfigMode::Push.should_push_to());
        assert!(PeerSyncConfigMode::Bidirectional.can_accept_push());
        assert!(PeerSyncConfigMode::Bidirectional.should_push_to());

        assert_eq!(PeerSyncConfigMode::None.as_str(), "none");
        assert_eq!(PeerSyncConfigMode::Pull.as_str(), "pull");
        assert_eq!(PeerSyncConfigMode::Push.as_str(), "push");
        assert_eq!(PeerSyncConfigMode::Bidirectional.as_str(), "bidirectional");

        // No peers -> not read-only.
        let empty = PeersConfig::from_toml_str("node_name = \"solo\"\n").unwrap();
        assert!(!empty.is_config_read_only());
        assert!(!empty.can_accept_config_push("missing"));
        assert!(!empty.should_push_config_to("missing"));

        // Pull + None -> read-only follower.
        let follower = PeersConfig::from_toml_str(&format!(
            r#"
node_name = "nas"
[[peers]]
name = "colo"
cert_sha256 = "{PIN_HOME}"
sync_config = "pull"
[[peers]]
name = "friend"
cert_sha256 = "{PIN_BOB}"
sync_config = "none"
"#
        ))
        .unwrap();
        assert!(follower.is_config_read_only());
        assert!(follower.can_accept_config_push("colo"));
        assert!(!follower.should_push_config_to("colo"));
        assert!(!follower.can_accept_config_push("friend"));
        assert!(!follower.should_push_config_to("friend"));
        assert!(!follower.can_accept_config_push("unknown"));
        assert!(!follower.should_push_config_to("unknown"));

        // Pull + Push (relay) -> not read-only.
        let relay = PeersConfig::from_toml_str(&format!(
            r#"
node_name = "mid"
[[peers]]
name = "up"
cert_sha256 = "{PIN_HOME}"
sync_config = "pull"
[[peers]]
name = "down"
cert_sha256 = "{PIN_NAS}"
sync_config = "push"
"#
        ))
        .unwrap();
        assert!(!relay.is_config_read_only());
        assert!(relay.can_accept_config_push("up"));
        assert!(!relay.should_push_config_to("up"));
        assert!(!relay.can_accept_config_push("down"));
        assert!(relay.should_push_config_to("down"));

        // Pull + Bidirectional -> not read-only.
        let mixed = PeersConfig::from_toml_str(&format!(
            r#"
node_name = "edge"
[[peers]]
name = "up"
cert_sha256 = "{PIN_HOME}"
sync_config = "pull"
[[peers]]
name = "mesh"
cert_sha256 = "{PIN_EXTRA}"
sync_config = "bidirectional"
"#
        ))
        .unwrap();
        assert!(!mixed.is_config_read_only());
        assert!(mixed.can_accept_config_push("mesh"));
        assert!(mixed.should_push_config_to("mesh"));
    }

    #[test]
    fn group_translation_enforces_remapping_allowlists_and_fail_closed_external() {
        let cfg = PeersConfig::from_toml_str(&format!(
            r#"
node_name = "colo"

[[peers]]
name = "home"
cert_sha256 = "{PIN_HOME}"
sync_config = "bidirectional"

[[peers.groups]]
local = "alpha"
remote = "home-alpha"
role = "active"

[[peers]]
name = "office"
cert_sha256 = "{PIN_NAS}"
sync_config = "push"
allowed_groups = ["photos", "work"]

[[peers]]
name = "empty-allow"
cert_sha256 = "{PIN_EXTRA}"
sync_config = "push"
allowed_groups = []

[[peers]]
name = "friend-bob"
cert_sha256 = "{PIN_BOB}"
sync_config = "none"

[[peers.groups]]
local = "photos"
remote = "from-paul-photos"
role = "passive_target"

[[peers.groups]]
local = "a"
remote = "b"
role = "passive_target"

[[peers.groups]]
local = "b"
remote = "a"
role = "passive_source"
"#
        ))
        .unwrap();

        // Fleet peer with no allowed_groups: explicit remap works, unmapped identity works,
        // and cross-accessing the remapped group under the wrong side is rejected.
        assert_eq!(
            cfg.translate_remote_to_local("home", "home-alpha"),
            Some("alpha")
        );
        assert_eq!(
            cfg.translate_local_to_remote("home", "alpha"),
            Some("home-alpha")
        );
        assert_eq!(cfg.translate_remote_to_local("home", "alpha"), None);
        assert_eq!(cfg.translate_local_to_remote("home", "home-alpha"), None);
        assert_eq!(
            cfg.translate_remote_to_local("home", "shared"),
            Some("shared")
        );
        assert_eq!(
            cfg.translate_local_to_remote("home", "shared"),
            Some("shared")
        );

        // Fleet peer with allowed_groups restriction.
        assert_eq!(
            cfg.translate_remote_to_local("office", "photos"),
            Some("photos")
        );
        assert_eq!(
            cfg.translate_local_to_remote("office", "work"),
            Some("work")
        );
        assert_eq!(cfg.translate_remote_to_local("office", "secret"), None);
        assert_eq!(cfg.translate_local_to_remote("office", "secret"), None);

        // Empty allowlist denies all unmapped groups.
        assert_eq!(
            cfg.translate_remote_to_local("empty-allow", "photos"),
            None
        );
        assert_eq!(
            cfg.translate_local_to_remote("empty-allow", "photos"),
            None
        );

        // External peer (sync_config = "none"): explicit mappings work, unmapped denied.
        assert_eq!(
            cfg.translate_remote_to_local("friend-bob", "from-paul-photos"),
            Some("photos")
        );
        assert_eq!(
            cfg.translate_local_to_remote("friend-bob", "photos"),
            Some("from-paul-photos")
        );
        assert_eq!(cfg.translate_remote_to_local("friend-bob", "photos"), None);
        assert_eq!(
            cfg.translate_local_to_remote("friend-bob", "from-paul-photos"),
            None
        );
        assert_eq!(cfg.translate_remote_to_local("friend-bob", "work"), None);
        assert_eq!(cfg.translate_local_to_remote("friend-bob", "work"), None);

        // Swap mappings work cleanly in both directions.
        assert_eq!(cfg.translate_remote_to_local("friend-bob", "b"), Some("a"));
        assert_eq!(cfg.translate_remote_to_local("friend-bob", "a"), Some("b"));
        assert_eq!(cfg.translate_local_to_remote("friend-bob", "a"), Some("b"));
        assert_eq!(cfg.translate_local_to_remote("friend-bob", "b"), Some("a"));

        // Unknown peer returns None.
        assert_eq!(cfg.translate_remote_to_local("unknown", "photos"), None);
        assert_eq!(cfg.translate_local_to_remote("unknown", "photos"), None);
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_enum_values() {
        let cases = [
            "node_name = \"colo\"\nextra = true\n".to_string(),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nbogus = 1\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \"p\"\nrole = \"active\"\nbogus = 1\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nsync_config = \"maybe\"\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \"p\"\nrole = \"mirror\"\n"
            ),
        ];

        for raw in cases {
            assert!(
                matches!(PeersConfig::from_toml_str(&raw), Err(PeersConfigError::Parse(_))),
                "expected Parse error for:\n{raw}"
            );
        }
    }

    #[test]
    fn validates_node_and_peer_names() {
        let max_ok = "a".repeat(64);
        let too_long = "a".repeat(65);
        for ok in ["a", "0", "home", "colo-1.prod_02", max_ok.as_str()] {
            assert!(validate_node_or_peer_name(ok).is_ok(), "should accept {ok:?}");
        }
        for bad in ["", "Home", "-home", ".home", "_home", "a/b", "a b", too_long.as_str()] {
            assert!(validate_node_or_peer_name(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn rejects_validation_errors() {
        let long_name = "p".repeat(65);
        let upper_pin = PIN_HOME.to_ascii_uppercase();
        let cases = [
            // Invalid node_name
            "node_name = \"Colo\"\n".to_string(),
            // Invalid peer.name
            format!("node_name = \"colo\"\n[[peers]]\nname = \"{long_name}\"\ncert_sha256 = \"{PIN_HOME}\"\n"),
            // peer.name == node_name
            format!("node_name = \"colo\"\n[[peers]]\nname = \"colo\"\ncert_sha256 = \"{PIN_HOME}\"\n"),
            // Duplicate peer.name
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_NAS}\"\n"
            ),
            // Non-64-hex cert_sha256
            "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"abcd\"\n".to_string(),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{}:00\"\n",
                &PIN_HOME[..61]
            ),
            // Duplicate cert_sha256 (case-insensitive)
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers]]\nname = \"other\"\ncert_sha256 = \"{upper_pin}\"\n"
            ),
            // Empty endpoint
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nendpoint = \"   \"\n"
            ),
            // concurrency = 0
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nconcurrency = 0\n"
            ),
            // Invalid max_bandwidth
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nmax_bandwidth = \"fast\"\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nmax_bandwidth = \"/s\"\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nmax_bandwidth = \"\"\n"
            ),
            // Invalid congestion_control
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\ncongestion_control = \"reno\"\n"
            ),
            // Empty and duplicate allowed_groups
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nallowed_groups = [\"\"]\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nallowed_groups = [\".hidden\"]\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nallowed_groups = [\"photos\", \"photos\"]\n"
            ),
            // Invalid group names
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \".bad\"\nrole = \"active\"\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \"good\"\nremote = \"bad/name\"\nrole = \"active\"\n"
            ),
            // ignore_deletes on non-passive_source
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \"photos\"\nrole = \"active\"\nignore_deletes = true\n"
            ),
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \"photos\"\nrole = \"passive_target\"\nignore_deletes = true\n"
            ),
            // Duplicate local group within peer
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \"photos\"\nremote = \"r1\"\nrole = \"active\"\n[[peers.groups]]\nlocal = \"photos\"\nremote = \"r2\"\nrole = \"passive_target\"\n"
            ),
            // Duplicate remote group within peer
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\n[[peers.groups]]\nlocal = \"l1\"\nremote = \"shared\"\nrole = \"active\"\n[[peers.groups]]\nlocal = \"l2\"\nremote = \"shared\"\nrole = \"passive_target\"\n"
            ),
            // Group local name excluded from allowed_groups
            format!(
                "node_name = \"colo\"\n[[peers]]\nname = \"home\"\ncert_sha256 = \"{PIN_HOME}\"\nallowed_groups = [\"work\"]\n[[peers.groups]]\nlocal = \"photos\"\nrole = \"passive_target\"\n"
            ),
        ];

        for raw in cases {
            assert!(
                matches!(
                    PeersConfig::from_toml_str(&raw),
                    Err(PeersConfigError::Validation(_))
                ),
                "expected Validation error for:\n{raw}"
            );
        }
    }
}
