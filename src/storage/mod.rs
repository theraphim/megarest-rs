//! Core storage domain types, naming/hash validation, and repository statistics.

pub mod bcachefs;
pub mod fd_cache;
pub mod local_repo;
pub mod multi_repo;
pub mod pack_format;
pub mod peer_state;
pub mod redb_index;
pub mod s3_repo;
pub mod verify;

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum ObjectKind {
    Config = 0,
    Keys = 1,
    Locks = 2,
    Snapshots = 3,
    Index = 4,
    Data = 5,
}

impl ObjectKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Config),
            1 => Some(Self::Keys),
            2 => Some(Self::Locks),
            3 => Some(Self::Snapshots),
            4 => Some(Self::Index),
            5 => Some(Self::Data),
            _ => None,
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "config" => Some(Self::Config),
            "keys" => Some(Self::Keys),
            "locks" => Some(Self::Locks),
            "snapshots" => Some(Self::Snapshots),
            "index" => Some(Self::Index),
            "data" => Some(Self::Data),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Keys => "keys",
            Self::Locks => "locks",
            Self::Snapshots => "snapshots",
            Self::Index => "index",
            Self::Data => "data",
        }
    }

    #[inline]
    pub fn is_immutable(self) -> bool {
        self != Self::Config
    }

    #[inline]
    pub fn is_pack_stored(self) -> bool {
        self != Self::Locks
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectRepo {
    pub group: String,
    pub repo: String,
}

impl fmt::Display for ObjectRepo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.group, self.repo)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectId {
    pub kind: ObjectKind,
    pub id: Option<[u8; 32]>,
}

impl ObjectId {
    pub fn config() -> Self {
        Self {
            kind: ObjectKind::Config,
            id: None,
        }
    }

    pub fn with_digest(kind: ObjectKind, digest: [u8; 32]) -> Result<Self, String> {
        if kind == ObjectKind::Config {
            return Err("config singleton must not have an object ID".to_string());
        }
        Ok(Self {
            kind,
            id: Some(digest),
        })
    }

    pub fn to_db_key(&self) -> Vec<u8> {
        match self.id {
            Some(digest) => {
                let mut key = Vec::with_capacity(33);
                key.push(self.kind as u8);
                key.extend_from_slice(&digest);
                key
            }
            None => vec![self.kind as u8],
        }
    }
}

/// Validates `{group}` and `{repo}` segments against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`.
///
/// Disallowing leading `.` prevents collisions with `.trash-*`, `.purging-*`, `.snapshots`, and `.peer-state.redb`.
pub fn validate_repo_or_group_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!("invalid name length for {name:?} (expected 1..=128)"));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid name {name:?}: must start with ASCII letter or digit"
        ));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-') {
            return Err(format!(
                "invalid name {name:?}: disallowed character {:?}",
                b as char
            ));
        }
    }
    Ok(())
}

/// Strictly parses a 64-character lowercase hex SHA-256 object ID (`^[0-9a-f]{64}$`).
pub fn parse_hex_sha256(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!(
            "invalid hex SHA-256 length {} (expected 64)",
            s.len()
        ));
    }
    if !s
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("invalid lowercase hex SHA-256 {s:?}"));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|e| format!("hex decode failed: {e}"))?;
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RepoStats {
    pub initialized: bool,
    pub logical_bytes: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub dead_bytes: u64,
    pub punched_bytes: u64,
    pub snapshot_count: u64,
    pub deletes_since_compaction: u64,
    pub last_modified_unix: u64,
    pub last_compaction_unix: u64,
    pub compaction_in_progress: bool,
    pub pack_count: u64,
}

impl RepoStats {
    #[inline]
    pub fn reclaimable_bytes(&self) -> u64 {
        self.dead_bytes.saturating_sub(self.punched_bytes)
    }
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("object already exists (immutable): {0}")]
    AlreadyExists(String),
    #[error("repository already exists: {0}")]
    RepoAlreadyExists(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("repository busy: {0}")]
    RepoBusy(String),
    #[error("checksum mismatch")]
    ChecksumMismatch,
    #[error("storage corruption detected: {0}")]
    Corrupt(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("payload too large ({0} bytes)")]
    PayloadTooLarge(u64),
    #[error("insufficient storage: {0}")]
    InsufficientStorage(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("format error: {0}")]
    Format(#[from] pack_format::FormatError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("index db error: {0}")]
    Db(String),
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlobEntry {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackSummary {
    pub vol_id: u64,
    pub sealed: bool,
    pub live_blobs: u64,
    pub total_blobs: u64,
    pub live_bytes: u64,
    pub dead_bytes: u64,
    pub punched_bytes: u64,
    pub reclaimable_bytes: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub created_unix: u64,
    pub sealed_unix: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct CompactOptions {
    pub target_vol_id: Option<u64>,
    pub dead_ratio_threshold: f64,
    pub min_reclaimable_bytes: u64,
    pub seal_active_if_dirty: bool,
}

impl Default for CompactOptions {
    fn default() -> Self {
        Self {
            target_vol_id: None,
            dead_ratio_threshold: 0.50,
            min_reclaimable_bytes: 64 * 1024 * 1024,
            seal_active_if_dirty: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CompactProgress {
    pub packs_done: u64,
    pub packs_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub needles_done: u64,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CompactReport {
    pub packs_unlinked: u64,
    pub packs_compacted: u64,
    pub needles_copied: u64,
    pub damaged_dropped: u64,
    pub duplicates_dropped: u64,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct VerifyProgress {
    pub objects_done: u64,
    pub objects_total: u64,
    pub bytes_verified: u64,
    pub corrupt_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub blobs_verified: u64,
    pub locks_verified: u64,
    pub bytes_verified: u64,
    pub corrupt_items: Vec<String>,
}

impl VerifyReport {
    #[inline]
    pub fn corrupt_count(&self) -> usize {
        self.corrupt_items.len()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UploadTimings {
    pub body_read: Duration,
    pub storage: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrashEntry {
    pub group: String,
    pub repo: String,
    pub trash_name: String,
    pub deleted_at_unix_ns: i64,
    pub disk_bytes: u64,
}

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn unix_now_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_validation_rules() {
        assert!(validate_repo_or_group_name("hosts").is_ok());
        assert!(validate_repo_or_group_name("host-01.prod_eu").is_ok());
        assert!(validate_repo_or_group_name("123").is_ok());
        assert!(validate_repo_or_group_name("").is_err());
        assert!(validate_repo_or_group_name(".").is_err());
        assert!(validate_repo_or_group_name("..").is_err());
        assert!(validate_repo_or_group_name(".trash-repo-1").is_err());
        assert!(validate_repo_or_group_name("-leading-dash").is_err());
        assert!(validate_repo_or_group_name("_leading-underscore").is_err());
        assert!(validate_repo_or_group_name("a/b").is_err());
        assert!(validate_repo_or_group_name(&"a".repeat(128)).is_ok());
        assert!(validate_repo_or_group_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn hex_sha256_requires_lowercase_64() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(parse_hex_sha256(&valid).is_ok());
        assert!(parse_hex_sha256(&valid.to_ascii_uppercase()).is_err());
        assert!(parse_hex_sha256("abcd").is_err());
        assert!(parse_hex_sha256(&format!("{}z", &valid[..63])).is_err());
    }

    #[test]
    fn object_id_keys_and_reclaimable_bytes() {
        assert_eq!(ObjectId::config().to_db_key(), vec![0]);
        let d = [0xAB; 32];
        let k = ObjectId::with_digest(ObjectKind::Data, d).unwrap().to_db_key();
        assert_eq!(k.len(), 33);
        assert_eq!(k[0], 5);
        assert_eq!(&k[1..], &d);
        assert!(ObjectId::with_digest(ObjectKind::Config, d).is_err());

        let stats = RepoStats {
            dead_bytes: 100,
            punched_bytes: 40,
            ..Default::default()
        };
        assert_eq!(stats.reclaimable_bytes(), 60);
        let over = RepoStats {
            dead_bytes: 30,
            punched_bytes: 50,
            ..Default::default()
        };
        assert_eq!(over.reclaimable_bytes(), 0);
    }
}
