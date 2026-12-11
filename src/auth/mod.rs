//! TOML authentication & per-group backend config (`config.toml`), `[default]` inheritance,
//! `has_local_repos` safety guard, and TTL-bounded verified bcrypt credential cache.

pub mod migrate;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::{
    ConfigS3Config, parse_bytes, parse_duration, parse_snapshot_retention_spec, read_secret_file,
    validate_pack_target_size,
};
use crate::storage::{parse_hex_sha256, unix_now_secs, validate_repo_or_group_name};
use crate::telemetry;

type HmacSha256 = Hmac<Sha256>;

const AUTH_CACHE_MAX_ENTRIES: usize = 4096;
pub const DEFAULT_PORTAL_INVITE_TTL: Duration = Duration::from_secs(72 * 3600);
pub const MAX_PORTAL_INVITE_TTL: Duration = Duration::from_secs(30 * 86_400);

/// Generates a random 192-bit capability token (`mr1_<base64url>`) and its lowercase hex SHA-256 digest.
pub fn generate_capability_token() -> (String, String) {
    let mut raw = [0u8; 24];
    rand::rng().fill_bytes(&mut raw);
    let secret = format!(
        "mr1_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let hash_hex = hex::encode(Sha256::digest(secret.as_bytes()));
    (secret, hash_hex)
}

/// Generates a random 192-bit single-use portal invite secret (`mri1_<base64url>`) and its lowercase hex SHA-256 digest.
pub fn generate_portal_invite_secret() -> (String, String) {
    let mut raw = [0u8; 24];
    rand::rng().fill_bytes(&mut raw);
    let secret = format!(
        "mri1_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let hash_hex = hex::encode(Sha256::digest(secret.as_bytes()));
    (secret, hash_hex)
}

/// Strictly validates `[[portal_providers]].id` against `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn validate_portal_provider_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err(format!(
            "invalid portal provider id {id:?} (expected 1..=64 ASCII characters)"
        ));
    }
    let bytes = id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid portal provider id {id:?}: must start with lowercase letter or digit"
        ));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Err(format!(
                "invalid portal provider id {id:?}: disallowed character {:?}",
                b as char
            ));
        }
    }
    Ok(())
}

/// Canonicalizes `[[portal_users]].username` using `LOWER(BTRIM(username))` and validates safety rules.
pub fn normalize_portal_username(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!(
            "invalid portal username {raw:?} (expected 1..=128 characters)"
        ));
    }
    if trimmed.chars().any(|c| c.is_ascii_control() || c == ':') {
        return Err(format!(
            "invalid portal username {raw:?}: contains disallowed control characters or ':'"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates and normalizes a `[[portal_users]].identities` allowlist entry (`<provider_id>:<value>`).
pub fn normalize_portal_identity(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some((prov, val)) = trimmed.split_once(':') else {
        return Err(format!(
            "invalid portal identity {raw:?} (expected <provider_id>:<email_or_handle>)"
        ));
    };
    let prov_norm = prov.trim().to_ascii_lowercase();
    validate_portal_provider_id(&prov_norm)?;
    let val_norm = val.trim().to_ascii_lowercase();
    if val_norm.is_empty() || val_norm.chars().any(|c| c.is_ascii_control()) {
        return Err(format!("invalid identity value in {raw:?}"));
    }
    Ok(format!("{prov_norm}:{val_norm}"))
}

/// Validates and normalizes an immutable pinned identity (`<provider_id>:{sub|id}:<immutable_id>`).
pub fn normalize_pinned_identity(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some((prov, rest)) = trimmed.split_once(':') else {
        return Err(format!(
            "invalid pinned identity {raw:?} (expected <provider_id>:sub:<id> or <provider_id>:id:<id>)"
        ));
    };
    let prov_norm = prov.trim().to_ascii_lowercase();
    validate_portal_provider_id(&prov_norm)?;
    let Some((kind_tag, id_val)) = rest.split_once(':') else {
        return Err(format!(
            "invalid pinned identity {raw:?} (expected <provider_id>:sub:<id> or <provider_id>:id:<id>)"
        ));
    };
    let tag_norm = kind_tag.trim().to_ascii_lowercase();
    if tag_norm != "sub" && tag_norm != "id" {
        return Err(format!(
            "invalid pinned identity qualifier {kind_tag:?} in {raw:?} (expected 'sub' or 'id')"
        ));
    }
    let id_clean = id_val.trim();
    if id_clean.is_empty() || id_clean.chars().any(|c| c.is_ascii_control()) {
        return Err(format!("invalid pinned identity subject/id in {raw:?}"));
    }
    Ok(format!("{prov_norm}:{tag_norm}:{id_clean}"))
}

static DUMMY_HASH_COST_4: OnceLock<String> = OnceLock::new();
static DUMMY_HASH_COST_10: OnceLock<String> = OnceLock::new();
static DUMMY_HASH_COST_12: OnceLock<String> = OnceLock::new();

fn dummy_bcrypt_for_cost(cost: u32) -> &'static str {
    if cost <= 6 {
        DUMMY_HASH_COST_4
            .get_or_init(|| {
                bcrypt::hash("megarest-constant-time-dummy-password", 4)
                    .expect("precompute cost-4 dummy bcrypt hash")
            })
            .as_str()
    } else if cost <= 10 {
        DUMMY_HASH_COST_10
            .get_or_init(|| {
                bcrypt::hash("megarest-constant-time-dummy-password", 10)
                    .expect("precompute cost-10 dummy bcrypt hash")
            })
            .as_str()
    } else {
        DUMMY_HASH_COST_12
            .get_or_init(|| {
                bcrypt::hash("megarest-constant-time-dummy-password", 12)
                    .expect("precompute cost-12 dummy bcrypt hash")
            })
            .as_str()
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Validates canonical `$2a$` / `$2b$` / `$2y$` bcrypt hash formatting (rejects legacy SHA-1).
pub fn validate_bcrypt_hash(hash: &str) -> Result<(), String> {
    let version = if hash.starts_with("$2a$") {
        bcrypt::Version::TwoA
    } else if hash.starts_with("$2b$") {
        bcrypt::Version::TwoB
    } else if hash.starts_with("$2y$") {
        bcrypt::Version::TwoY
    } else {
        return Err("password_hash must start with $2a$, $2b$, or $2y$ (SHA-1 is not supported)".to_string());
    };

    let parts: bcrypt::HashParts = hash
        .parse()
        .map_err(|e| format!("invalid bcrypt password_hash: {e}"))?;
    let cost = parts.get_cost();
    if !(4..=31).contains(&cost) {
        return Err(format!("invalid bcrypt cost {cost} (expected 4..=31)"));
    }

    let salt_bytes = bcrypt::BASE_64
        .decode(parts.get_salt())
        .map_err(|e| format!("invalid bcrypt salt encoding: {e}"))?;
    if salt_bytes.len() != 16 {
        return Err("invalid bcrypt salt length".to_string());
    }

    if parts.format_for_version(version) != hash {
        return Err("malformed bcrypt hash formatting".to_string());
    }

    let tail = hash
        .rsplit('$')
        .next()
        .and_then(|rest| rest.get(22..))
        .ok_or_else(|| "missing bcrypt digest body".to_string())?;
    let digest_bytes = bcrypt::BASE_64
        .decode(tail)
        .map_err(|e| format!("invalid bcrypt digest encoding: {e}"))?;
    if digest_bytes.len() != 23 {
        return Err("invalid bcrypt digest length".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Local,
    S3,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    pub name: String,
    pub password_hash: String,
    #[serde(default)]
    pub can_delete: bool,
    #[serde(default)]
    pub can_delete_repo: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigMeta {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub updated_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_node: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityTokenConfig {
    pub id: String,
    pub token_hash: String,
    #[serde(default)]
    pub can_delete: bool,
    #[serde(default)]
    pub can_delete_repo: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_unix: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_target_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_retention: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_access_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_use_ssl: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_path_style: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_target_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_retention: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_access_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_use_ssl: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_path_style: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<CapabilityTokenConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalUserConfig {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_identities: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalProviderKind {
    Oidc,
    Google,
    Github,
}

impl PortalProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Google => "google",
            Self::Github => "github",
        }
    }
}

impl FromStr for PortalProviderKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "oidc" => Ok(Self::Oidc),
            "google" => Ok(Self::Google),
            "github" => Ok(Self::Github),
            other => Err(format!(
                "invalid portal provider kind {other:?} (expected oidc, google, or github)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalProviderConfig {
    pub id: String,
    pub kind: PortalProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_prefix: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalInviteConfig {
    pub id: String,
    pub token_hash: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub expires_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<ConfigMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub portal_users: Vec<PortalUserConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub portal_providers: Vec<PortalProviderConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub portal_invites: Vec<PortalInviteConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, GroupConfig>,
}

impl AuthConfigFile {
    pub fn parse(toml_text: &str) -> Result<Self, String> {
        toml::from_str(toml_text).map_err(|e| format!("parse config.toml: {e}"))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledUser {
    pub name: String,
    pub password_hash: String,
    pub can_delete: bool,
    pub can_delete_repo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveS3Config {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub use_ssl: bool,
    pub path_style: bool,
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveBackend {
    Local { pack_target_size: u64 },
    S3(EffectiveS3Config),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledToken {
    pub id: String,
    pub group: String,
    pub token_hash: [u8; 32],
    pub can_delete: bool,
    pub can_delete_repo: bool,
    pub repos: Option<HashSet<String>>,
    pub expires_unix: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct CompiledGroup {
    pub name: String,
    pub backend: EffectiveBackend,
    pub replicate: bool,
    pub quota_bytes: Option<u64>,
    pub snapshot_schedule: Option<Duration>,
    pub snapshot_retention: Option<String>,
    pub users: HashMap<String, CompiledUser>,
    pub tokens: Vec<CompiledToken>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalSecretSource {
    None,
    Inline(String),
    File(PathBuf),
    Env(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPortalUser {
    pub username: String,
    pub canonical_username: String,
    pub password_hash: Option<String>,
    pub groups: Vec<String>,
    pub identities: Vec<String>,
    pub pinned_identities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPortalProvider {
    pub id: String,
    pub kind: PortalProviderKind,
    pub display_name: String,
    pub issuer: Option<String>,
    pub client_id: String,
    pub secret_source: PortalSecretSource,
    pub groups_claim: Option<String>,
    pub group_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPortalInvite {
    pub id: String,
    pub token_hash: [u8; 32],
    pub username: String,
    pub groups: Vec<String>,
    pub expires_unix: u64,
}

#[derive(Debug, Clone)]
pub struct CompiledAuth {
    pub meta: Option<ConfigMeta>,
    pub global_users: HashMap<String, CompiledUser>,
    pub groups: BTreeMap<String, CompiledGroup>,
    pub tokens_by_hash: HashMap<[u8; 32], CompiledToken>,
    pub portal_users: BTreeMap<String, CompiledPortalUser>,
    pub portal_providers: BTreeMap<String, CompiledPortalProvider>,
    pub portal_invites: Vec<CompiledPortalInvite>,
    pub portal_invites_by_hash: HashMap<[u8; 32], CompiledPortalInvite>,
    pub dummy_bcrypt_hash: String,
}

impl Default for CompiledAuth {
    fn default() -> Self {
        let default_cost = if cfg!(test) { 4 } else { 10 };
        Self {
            meta: None,
            global_users: HashMap::new(),
            groups: BTreeMap::new(),
            tokens_by_hash: HashMap::new(),
            portal_users: BTreeMap::new(),
            portal_providers: BTreeMap::new(),
            portal_invites: Vec::new(),
            portal_invites_by_hash: HashMap::new(),
            dummy_bcrypt_hash: dummy_bcrypt_for_cost(default_cost).to_string(),
        }
    }
}

/// Checks whether `$BASE_PATH/{group}` already contains any local repo (`packs/` or legacy `volumes/`).
pub fn has_local_repos(base_path: &Path, group: &str) -> bool {
    let group_dir = base_path.join(group);
    let Ok(entries) = std::fs::read_dir(&group_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let repo_path = entry.path();
        if repo_path.join("packs").is_dir() || repo_path.join("volumes").is_dir() {
            return true;
        }
    }
    false
}

fn compile_user_map(scope: &str, list: &[UserConfig]) -> Result<HashMap<String, CompiledUser>, String> {
    let mut out = HashMap::with_capacity(list.len());
    for u in list {
        let name = u.name.trim();
        if name.is_empty() {
            return Err(format!("{scope}: user has empty name"));
        }
        if name.chars().any(|c| c.is_ascii_control()) {
            return Err(format!("{scope}: user {name:?} contains control characters"));
        }
        if out.contains_key(name) {
            return Err(format!("{scope}: duplicate username {name:?}"));
        }
        let hash = u.password_hash.trim();
        validate_bcrypt_hash(hash).map_err(|e| format!("{scope} user {name:?}: {e}"))?;
        out.insert(
            name.to_string(),
            CompiledUser {
                name: name.to_string(),
                password_hash: hash.to_string(),
                can_delete: u.can_delete,
                can_delete_repo: u.can_delete_repo,
            },
        );
    }
    Ok(out)
}

fn resolve_secret_input(
    scope: &str,
    inline: Option<&str>,
    file: Option<&Path>,
) -> Result<Option<String>, String> {
    match (
        inline.map(str::trim).filter(|s| !s.is_empty()),
        file,
    ) {
        (Some(_), Some(_)) => Err(format!(
            "{scope}: s3_secret_key and s3_secret_key_file are mutually exclusive"
        )),
        (Some(val), None) => Ok(Some(val.to_string())),
        (None, Some(path)) => {
            let p_str = path.to_str().ok_or_else(|| {
                format!("{scope}: s3_secret_key_file path is not valid UTF-8")
            })?;
            let sec = read_secret_file(p_str)?;
            if sec.is_empty() {
                return Err(format!(
                    "{scope}: s3_secret_key_file {} is empty",
                    path.display()
                ));
            }
            Ok(Some(sec))
        }
        (None, None) => Ok(None),
    }
}

fn resolve_pack_target_size(
    scope: &str,
    group_val: Option<&str>,
    default_val: Option<&str>,
    fallback: u64,
) -> Result<u64, String> {
    let raw = group_val
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| default_val.map(str::trim).filter(|s| !s.is_empty()));
    match raw {
        Some(s) => {
            let size = parse_bytes(s).map_err(|e| format!("{scope} pack_target_size: {e}"))?;
            validate_pack_target_size(size).map_err(|e| format!("{scope}: {e}"))?;
            Ok(size)
        }
        None => {
            validate_pack_target_size(fallback)?;
            Ok(fallback)
        }
    }
}

fn parse_quota_override(scope: &str, raw: Option<&str>) -> Result<Option<Option<u64>>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{scope}: quota must not be empty (use \"none\" to disable)"
        ));
    }
    if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("off") {
        return Ok(Some(None));
    }
    let bytes = parse_bytes(trimmed).map_err(|e| format!("{scope} quota: {e}"))?;
    if bytes == 0 {
        return Err(format!(
            "{scope}: quota must be > 0 (use \"none\" to disable)"
        ));
    }
    Ok(Some(Some(bytes)))
}

fn parse_snapshot_schedule_override(
    scope: &str,
    raw: Option<&str>,
) -> Result<Option<Option<Duration>>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{scope}: snapshot_schedule must not be empty (use \"off\" to disable)"
        ));
    }
    if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Some(None));
    }
    let dur = parse_duration(trimmed).map_err(|e| format!("{scope} snapshot_schedule: {e}"))?;
    if dur.is_zero() {
        return Err(format!(
            "{scope}: snapshot_schedule must be > 0 (use \"off\" to disable)"
        ));
    }
    Ok(Some(Some(dur)))
}

fn parse_snapshot_retention_override(
    scope: &str,
    raw: Option<&str>,
) -> Result<Option<Option<String>>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{scope}: snapshot_retention must not be empty (use \"off\" to disable)"
        ));
    }
    if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Some(None));
    }
    let pol = parse_snapshot_retention_spec(trimmed)
        .map_err(|e| format!("{scope} snapshot_retention: {e}"))?;
    Ok(Some(Some(pol.raw)))
}

#[derive(Debug, Clone, Default)]
pub struct AuthCompileDefaults<'a> {
    pub config_s3: Option<&'a ConfigS3Config>,
    pub bcachefs_default_schedule: Option<Duration>,
    pub bcachefs_default_retention: Option<&'a str>,
}

impl CompiledAuth {
    pub fn from_file_doc(
        doc: &AuthConfigFile,
        base_path: &Path,
        default_pack_target_size: u64,
    ) -> Result<Self, String> {
        Self::from_file_doc_with_defaults(
            doc,
            base_path,
            default_pack_target_size,
            AuthCompileDefaults::default(),
        )
    }

    pub fn from_file_doc_with_s3_defaults(
        doc: &AuthConfigFile,
        base_path: &Path,
        default_pack_target_size: u64,
        config_s3: Option<&ConfigS3Config>,
    ) -> Result<Self, String> {
        Self::from_file_doc_with_defaults(
            doc,
            base_path,
            default_pack_target_size,
            AuthCompileDefaults {
                config_s3,
                ..Default::default()
            },
        )
    }

    pub fn from_file_doc_with_defaults(
        doc: &AuthConfigFile,
        base_path: &Path,
        default_pack_target_size: u64,
        defaults: AuthCompileDefaults<'_>,
    ) -> Result<Self, String> {
        let config_s3 = defaults.config_s3;
        let global_users = compile_user_map("global", &doc.users)?;

        let mut def_quota = None;
        let mut def_snap_sched = defaults.bcachefs_default_schedule.filter(|d| !d.is_zero());
        let mut def_snap_ret = defaults
            .bcachefs_default_retention
            .map(|raw| {
                parse_snapshot_retention_spec(raw)
                    .map(|p| p.raw)
                    .map_err(|e| format!("MEGAREST_BCACHEFS_DEFAULT_RETENTION: {e}"))
            })
            .transpose()?;

        if let Some(def) = doc.default.as_ref() {
            // Validate mutually exclusive default S3 secret fields and optional default pack_target_size.
            resolve_secret_input(
                "[default]",
                def.s3_secret_key.as_deref(),
                def.s3_secret_key_file.as_deref(),
            )?;
            if let Some(pts) = def.pack_target_size.as_deref() {
                let sz = parse_bytes(pts).map_err(|e| format!("[default] pack_target_size: {e}"))?;
                validate_pack_target_size(sz).map_err(|e| format!("[default]: {e}"))?;
            }
            if let Some(q) = parse_quota_override("[default]", def.quota.as_deref())? {
                def_quota = q;
            }
            if let Some(sched) =
                parse_snapshot_schedule_override("[default]", def.snapshot_schedule.as_deref())?
            {
                def_snap_sched = sched;
            }
            if let Some(ret) =
                parse_snapshot_retention_override("[default]", def.snapshot_retention.as_deref())?
            {
                def_snap_ret = ret;
            }
        }

        let def = doc.default.as_ref();
        let def_backend = def.and_then(|d| d.backend).unwrap_or(BackendKind::Local);

        let mut groups = BTreeMap::new();
        let mut tokens_by_hash = HashMap::new();
        for (group_name, gcfg) in &doc.groups {
            validate_repo_or_group_name(group_name)
                .map_err(|e| format!("invalid group name {group_name:?}: {e}"))?;
            let scope = format!("[groups.{group_name}]");
            let users = compile_user_map(&scope, &gcfg.users)?;

            let group_secret = resolve_secret_input(
                &scope,
                gcfg.s3_secret_key.as_deref(),
                gcfg.s3_secret_key_file.as_deref(),
            )?;

            let mut eff_kind = gcfg.backend.unwrap_or(def_backend);
            if gcfg.backend.is_none()
                && eff_kind == BackendKind::S3
                && has_local_repos(base_path, group_name)
            {
                tracing::error!(
                    group = %group_name,
                    "group would inherit default S3 backend but already has local repos; keeping local (set backend = \"local\" explicitly to silence)"
                );
                eff_kind = BackendKind::Local;
            }

            let backend = match eff_kind {
                BackendKind::Local => {
                    let pack_target_size = resolve_pack_target_size(
                        &scope,
                        gcfg.pack_target_size.as_deref(),
                        def.and_then(|d| d.pack_target_size.as_deref()),
                        default_pack_target_size,
                    )?;
                    EffectiveBackend::Local { pack_target_size }
                }
                BackendKind::S3 => {
                    let group_endpoint = gcfg
                        .s3_endpoint
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let default_endpoint = def
                        .and_then(|d| d.s3_endpoint.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let endpoint_overridden = group_endpoint.is_some() || default_endpoint.is_some();

                    let endpoint = group_endpoint
                        .or(default_endpoint)
                        .or_else(|| config_s3.map(|s| s.endpoint.as_str()))
                        .ok_or_else(|| format!("{scope}: missing s3_endpoint"))?
                        .to_string();

                    let bucket = gcfg
                        .s3_bucket
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            def.and_then(|d| d.s3_bucket.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .or_else(|| config_s3.map(|s| s.bucket.as_str()))
                        .ok_or_else(|| format!("{scope}: missing s3_bucket"))?
                        .to_string();

                    let access_key = gcfg
                        .s3_access_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            def.and_then(|d| d.s3_access_key.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .or_else(|| config_s3.map(|s| s.access_key.as_str()))
                        .ok_or_else(|| format!("{scope}: missing s3_access_key"))?
                        .to_string();

                    let default_secret = if let Some(d) = def {
                        resolve_secret_input(
                            "[default]",
                            d.s3_secret_key.as_deref(),
                            d.s3_secret_key_file.as_deref(),
                        )?
                    } else {
                        None
                    };
                    let secret_key = group_secret
                        .or(default_secret)
                        .or_else(|| config_s3.map(|s| s.secret_key.clone()))
                        .ok_or_else(|| {
                            format!("{scope}: missing s3_secret_key or s3_secret_key_file")
                        })?;

                    let prefix = gcfg
                        .s3_prefix
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(group_name)
                        .to_string();

                    let region = gcfg
                        .s3_region
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            def.and_then(|d| d.s3_region.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .or_else(|| config_s3.map(|s| s.region.as_str()))
                        .unwrap_or("us-east-1")
                        .to_string();

                    let use_ssl = gcfg
                        .s3_use_ssl
                        .or_else(|| def.and_then(|d| d.s3_use_ssl))
                        .unwrap_or_else(|| {
                            if !endpoint_overridden && let Some(s3) = config_s3 {
                                s3.use_ssl
                            } else {
                                endpoint.len() >= 8
                                    && endpoint[..8].eq_ignore_ascii_case("https://")
                            }
                        });

                    let path_style = gcfg
                        .s3_path_style
                        .or_else(|| def.and_then(|d| d.s3_path_style))
                        .or_else(|| config_s3.map(|s| s.path_style))
                        .unwrap_or(true);

                    let ca_file = gcfg
                        .s3_ca_file
                        .clone()
                        .or_else(|| def.and_then(|d| d.s3_ca_file.clone()))
                        .or_else(|| config_s3.and_then(|s| s.ca_file.clone()));

                    EffectiveBackend::S3(EffectiveS3Config {
                        endpoint,
                        bucket,
                        prefix,
                        access_key,
                        secret_key,
                        region,
                        use_ssl,
                        path_style,
                        ca_file,
                    })
                }
            };

            let replicate = match eff_kind {
                BackendKind::S3 => {
                    if gcfg.replicate == Some(true) {
                        return Err(format!(
                            "{scope}: replicate = true is not supported on backend = \"s3\""
                        ));
                    }
                    false
                }
                BackendKind::Local => gcfg
                    .replicate
                    .or(def.and_then(|d| d.replicate))
                    .unwrap_or(true),
            };

            let quota_bytes = parse_quota_override(&scope, gcfg.quota.as_deref())?
                .unwrap_or(def_quota);
            let snapshot_schedule =
                parse_snapshot_schedule_override(&scope, gcfg.snapshot_schedule.as_deref())?
                    .unwrap_or(def_snap_sched);
            let snapshot_retention =
                parse_snapshot_retention_override(&scope, gcfg.snapshot_retention.as_deref())?
                    .unwrap_or_else(|| def_snap_ret.clone());

            let mut seen_token_ids = HashSet::new();
            let mut compiled_tokens = Vec::with_capacity(gcfg.tokens.len());
            for tok in &gcfg.tokens {
                let id = tok.id.trim();
                if id.is_empty() {
                    return Err(format!("{scope}: capability token id must not be empty"));
                }
                if !seen_token_ids.insert(id.to_string()) {
                    return Err(format!("{scope}: duplicate capability token id {id:?}"));
                }
                let token_hash = parse_hex_sha256(tok.token_hash.trim())
                    .map_err(|e| format!("{scope} token {id:?}: invalid token_hash: {e}"))?;
                let repos = if tok.repos.is_empty() {
                    None
                } else {
                    let mut set = HashSet::with_capacity(tok.repos.len());
                    for r in &tok.repos {
                        validate_repo_or_group_name(r)
                            .map_err(|e| format!("{scope} token {id:?} repo {r:?}: {e}"))?;
                        set.insert(r.clone());
                    }
                    Some(set)
                };
                if tokens_by_hash.contains_key(&token_hash) {
                    return Err(format!(
                        "{scope} token {id:?}: duplicate capability token_hash across configuration"
                    ));
                }
                let ct = CompiledToken {
                    id: id.to_string(),
                    group: group_name.clone(),
                    token_hash,
                    can_delete: tok.can_delete,
                    can_delete_repo: tok.can_delete_repo,
                    repos,
                    expires_unix: tok.expires_unix,
                };
                tokens_by_hash.insert(token_hash, ct.clone());
                compiled_tokens.push(ct);
            }

            groups.insert(
                group_name.clone(),
                CompiledGroup {
                    name: group_name.clone(),
                    backend,
                    replicate,
                    quota_bytes,
                    snapshot_schedule,
                    snapshot_retention,
                    users,
                    tokens: compiled_tokens,
                },
            );
        }

        let mut portal_providers = BTreeMap::new();
        for prov in &doc.portal_providers {
            let id = prov.id.trim();
            validate_portal_provider_id(id)
                .map_err(|e| format!("[[portal_providers]]: {e}"))?;
            let scope = format!("[[portal_providers]] id={id:?}");
            if portal_providers.contains_key(id) {
                return Err(format!("{scope}: duplicate portal provider id"));
            }
            let client_id = prov.client_id.trim();
            if client_id.is_empty() {
                return Err(format!("{scope}: client_id must not be empty"));
            }

            let inline = prov
                .client_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let file = prov
                .client_secret_file
                .as_ref()
                .filter(|p| !p.as_os_str().is_empty())
                .cloned();
            let env_name = prov
                .client_secret_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let set_count =
                usize::from(inline.is_some()) + usize::from(file.is_some()) + usize::from(env_name.is_some());
            if set_count > 1 {
                return Err(format!(
                    "{scope}: client_secret, client_secret_file, and client_secret_env are mutually exclusive"
                ));
            }
            let secret_source = if let Some(s) = inline {
                PortalSecretSource::Inline(s)
            } else if let Some(p) = file {
                PortalSecretSource::File(p)
            } else if let Some(ev) = env_name {
                if ev.contains('=') || ev.chars().any(|c| c.is_ascii_control()) {
                    return Err(format!("{scope}: invalid client_secret_env {ev:?}"));
                }
                PortalSecretSource::Env(ev)
            } else {
                PortalSecretSource::None
            };

            let issuer = prov
                .issuer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let groups_claim = prov
                .groups_claim
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let group_prefix = prov
                .group_prefix
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            match prov.kind {
                PortalProviderKind::Oidc => {
                    let Some(ref iss) = issuer else {
                        return Err(format!("{scope}: issuer is required for kind = \"oidc\""));
                    };
                    if !(iss.starts_with("https://") || iss.starts_with("http://")) {
                        return Err(format!(
                            "{scope}: issuer {iss:?} must start with https:// or http://"
                        ));
                    }
                }
                PortalProviderKind::Google | PortalProviderKind::Github => {
                    if issuer.is_some() {
                        return Err(format!(
                            "{scope}: issuer is disallowed on kind = {:?}",
                            prov.kind.as_str()
                        ));
                    }
                    if groups_claim.is_some() || group_prefix.is_some() {
                        return Err(format!(
                            "{scope}: groups_claim and group_prefix are rejected on kind = {:?}",
                            prov.kind.as_str()
                        ));
                    }
                }
            }

            let display_name = prov
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(match prov.kind {
                    PortalProviderKind::Google => "Google",
                    PortalProviderKind::Github => "GitHub",
                    PortalProviderKind::Oidc => id,
                })
                .to_string();

            portal_providers.insert(
                id.to_string(),
                CompiledPortalProvider {
                    id: id.to_string(),
                    kind: prov.kind,
                    display_name,
                    issuer,
                    client_id: client_id.to_string(),
                    secret_source,
                    groups_claim,
                    group_prefix,
                },
            );
        }

        let mut portal_users = BTreeMap::new();
        for pu in &doc.portal_users {
            let canonical = normalize_portal_username(&pu.username)
                .map_err(|e| format!("[[portal_users]]: {e}"))?;
            let scope = format!("[[portal_users]] username={canonical:?}");
            if portal_users.contains_key(&canonical) {
                return Err(format!("{scope}: duplicate portal username"));
            }
            let password_hash = match pu.password_hash.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(h) => {
                    validate_bcrypt_hash(h).map_err(|e| format!("{scope}: {e}"))?;
                    Some(h.to_string())
                }
                None => None,
            };
            if pu.groups.is_empty() {
                return Err(format!("{scope}: groups must contain at least one declared group"));
            }
            let mut pu_groups = Vec::with_capacity(pu.groups.len());
            let mut seen_groups = HashSet::new();
            for g in &pu.groups {
                let gt = g.trim();
                if !groups.contains_key(gt) {
                    return Err(format!("{scope}: references undeclared group {gt:?}"));
                }
                if seen_groups.insert(gt.to_string()) {
                    pu_groups.push(gt.to_string());
                }
            }

            let mut identities = Vec::with_capacity(pu.identities.len());
            for ident in &pu.identities {
                let norm = normalize_portal_identity(ident)
                    .map_err(|e| format!("{scope}: {e}"))?;
                if !identities.contains(&norm) {
                    identities.push(norm);
                }
            }

            let mut pinned_identities = Vec::with_capacity(pu.pinned_identities.len());
            for pinned in &pu.pinned_identities {
                let norm = normalize_pinned_identity(pinned)
                    .map_err(|e| format!("{scope}: {e}"))?;
                if !pinned_identities.contains(&norm) {
                    pinned_identities.push(norm);
                }
            }

            portal_users.insert(
                canonical.clone(),
                CompiledPortalUser {
                    username: canonical.clone(),
                    canonical_username: canonical,
                    password_hash,
                    groups: pu_groups,
                    identities,
                    pinned_identities,
                },
            );
        }

        let mut seen_invite_ids = HashSet::new();
        let mut portal_invites = Vec::with_capacity(doc.portal_invites.len());
        let mut portal_invites_by_hash = HashMap::with_capacity(doc.portal_invites.len());
        for inv in &doc.portal_invites {
            let id = inv.id.trim();
            if id.is_empty() {
                return Err("[[portal_invites]]: invite id must not be empty".to_string());
            }
            let scope = format!("[[portal_invites]] id={id:?}");
            if !seen_invite_ids.insert(id.to_string()) {
                return Err(format!("{scope}: duplicate portal invite id"));
            }
            let token_hash = parse_hex_sha256(inv.token_hash.trim())
                .map_err(|e| format!("{scope}: invalid token_hash: {e}"))?;
            if tokens_by_hash.contains_key(&token_hash) || portal_invites_by_hash.contains_key(&token_hash) {
                return Err(format!("{scope}: duplicate token_hash across configuration"));
            }
            let username = normalize_portal_username(&inv.username)
                .map_err(|e| format!("{scope}: {e}"))?;
            if inv.groups.is_empty() {
                return Err(format!("{scope}: groups must contain at least one declared group"));
            }
            let mut inv_groups = Vec::with_capacity(inv.groups.len());
            let mut seen_groups = HashSet::new();
            for g in &inv.groups {
                let gt = g.trim();
                if !groups.contains_key(gt) {
                    return Err(format!("{scope}: references undeclared group {gt:?}"));
                }
                if seen_groups.insert(gt.to_string()) {
                    inv_groups.push(gt.to_string());
                }
            }
            if inv.expires_unix == 0 {
                return Err(format!("{scope}: expires_unix must be greater than zero"));
            }
            let compiled_inv = CompiledPortalInvite {
                id: id.to_string(),
                token_hash,
                username,
                groups: inv_groups,
                expires_unix: inv.expires_unix,
            };
            portal_invites_by_hash.insert(token_hash, compiled_inv.clone());
            portal_invites.push(compiled_inv);
        }

        let max_cost = global_users
            .values()
            .chain(groups.values().flat_map(|g| g.users.values()))
            .filter_map(|u| u.password_hash.parse::<bcrypt::HashParts>().ok())
            .map(|p| p.get_cost())
            .max()
            .unwrap_or(if cfg!(test) { 4 } else { 10 });
        let dummy_bcrypt_hash = dummy_bcrypt_for_cost(max_cost).to_string();

        Ok(Self {
            meta: doc.meta.clone(),
            global_users,
            groups,
            tokens_by_hash,
            portal_users,
            portal_providers,
            portal_invites,
            portal_invites_by_hash,
            dummy_bcrypt_hash,
        })
    }

    pub fn is_all_s3(&self) -> bool {
        self.groups
            .values()
            .all(|g| matches!(g.backend, EffectiveBackend::S3(_)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredPerm {
    ReadWrite,
    DeleteBlob,
    DeleteRepo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPrincipal {
    pub username: String,
    pub group: String,
    pub can_delete: bool,
    pub can_delete_repo: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("group {0:?} not found in auth configuration")]
    GroupNotFound(String),
    #[error("authentication failed or insufficient permissions")]
    Forbidden,
    #[error("password verification failed: {0}")]
    Internal(String),
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum TokenAuthError {
    #[error("capability token not found, expired, or out of scope")]
    NotFound,
    #[error("capability token lacks required permission")]
    Forbidden,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    auth_gen: u64,
    group: String,
    username: String,
    pw_hmac: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct CachedCreds {
    can_delete: bool,
    can_delete_repo: bool,
    expires_at: Instant,
}

#[derive(Default)]
struct AuthCache {
    map: HashMap<CacheKey, CachedCreds>,
    order: VecDeque<CacheKey>,
}

impl AuthCache {
    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<CachedCreds> {
        if let Some(&entry) = self.map.get(key) {
            if entry.expires_at > now {
                return Some(entry);
            }
            self.map.remove(key);
        }
        None
    }

    fn insert(&mut self, key: CacheKey, val: CachedCreds, now: Instant) {
        if self.map.len() >= AUTH_CACHE_MAX_ENTRIES {
            // Evict expired entries from the front first, then enforce strict capacity bound.
            while let Some(front) = self.order.front() {
                let remove_front = self
                    .map
                    .get(front)
                    .is_none_or(|e| e.expires_at <= now)
                    || self.map.len() >= AUTH_CACHE_MAX_ENTRIES;
                if remove_front {
                    let k = self.order.pop_front().unwrap();
                    self.map.remove(&k);
                } else {
                    break;
                }
                if self.map.len() < AUTH_CACHE_MAX_ENTRIES {
                    break;
                }
            }
        }
        if !self.map.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.map.insert(key, val);
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

pub struct AuthStore {
    compiled: ArcSwap<CompiledAuth>,
    auth_gen: AtomicU64,
    hmac_key: [u8; 32],
    cache_ttl: Duration,
    cache: Mutex<AuthCache>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_invalidations: AtomicU64,
}

impl AuthStore {
    pub fn new(initial: CompiledAuth, cache_ttl: Duration) -> Self {
        let mut hmac_key = [0u8; 32];
        rand::rng().fill_bytes(&mut hmac_key);
        Self {
            compiled: ArcSwap::from_pointee(initial),
            auth_gen: AtomicU64::new(1),
            hmac_key,
            cache_ttl,
            cache: Mutex::new(AuthCache::default()),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_invalidations: AtomicU64::new(0),
        }
    }

    pub fn cache_stats(&self) -> (u64, u64, u64) {
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed),
            self.cache_invalidations.load(Ordering::Relaxed),
        )
    }

    pub fn snapshot(&self) -> Arc<CompiledAuth> {
        self.compiled.load_full()
    }

    pub fn auth_gen(&self) -> u64 {
        self.auth_gen.load(Ordering::Acquire)
    }

    /// Atomically swaps in a new `CompiledAuth` and bumps `auth_gen`, instantly invalidating cache.
    pub fn reload(&self, next: CompiledAuth) -> u64 {
        self.compiled.store(Arc::new(next));
        let new_gen = self.auth_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let mut g = self.cache.lock();
        let evicted = g.map.len() as u64;
        g.clear();
        if evicted > 0 {
            self.cache_invalidations
                .fetch_add(evicted, Ordering::Relaxed);
        }
        new_gen
    }

    fn compute_pw_hmac(&self, password: &str) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC key size is valid");
        mac.update(password.as_bytes());
        mac.finalize().into_bytes().into()
    }

    pub async fn verify_request(
        &self,
        group: &str,
        username: &str,
        password: &str,
        perm: RequiredPerm,
    ) -> Result<AuthPrincipal, AuthError> {
        let current_gen = self.auth_gen.load(Ordering::Acquire);
        let auth = self.compiled.load();

        let grp_opt = auth.groups.get(group);
        let global_cand = auth.global_users.get(username).cloned();
        let group_cand = grp_opt.and_then(|g| g.users.get(username)).cloned();

        // Cross-group invisibility & constant-time external scanner defense:
        // When the target group is missing OR the user does not belong to this group
        // (and is not a global user), check whether the user has valid credentials in
        // another context; if valid, return 404 GroupNotFound (hiding other groups),
        // otherwise burn dummy bcrypt time and return 403 Forbidden.
        if grp_opt.is_none() || (global_cand.is_none() && group_cand.is_none()) {
            let mut other_hashes: Vec<String> = Vec::new();
            if grp_opt.is_none()
                && let Some(g) = global_cand.as_ref()
            {
                other_hashes.push(g.password_hash.clone());
            }
            for other_grp in auth.groups.values() {
                if other_grp.name == group {
                    continue;
                }
                if let Some(u) = other_grp.users.get(username)
                    && !other_hashes.iter().any(|h| h == &u.password_hash)
                {
                    other_hashes.push(u.password_hash.clone());
                }
            }

            let pw_owned = password.to_string();
            let dummy_hash = auth.dummy_bcrypt_hash.clone();
            let matched_other = tokio::task::spawn_blocking(move || -> bool {
                if other_hashes.is_empty() {
                    let _ = bcrypt::verify(&pw_owned, &dummy_hash);
                    false
                } else {
                    other_hashes
                        .iter()
                        .any(|h| bcrypt::verify(&pw_owned, h).unwrap_or(false))
                }
            })
            .await
            .map_err(|e| AuthError::Internal(format!("bcrypt task panicked: {e}")))?;

            return if matched_other {
                Err(AuthError::GroupNotFound(group.to_string()))
            } else {
                Err(AuthError::Forbidden)
            };
        }

        let cache_key = if !self.cache_ttl.is_zero() {
            let key = CacheKey {
                auth_gen: current_gen,
                group: group.to_string(),
                username: username.to_string(),
                pw_hmac: self.compute_pw_hmac(password),
            };
            if let Some(hit) = self.cache.lock().get(&key, Instant::now()) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return check_perm(username, group, hit.can_delete, hit.can_delete_repo, perm);
            }
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            Some(key)
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            None
        };

        let pw_owned = password.to_string();

        let verified = tokio::task::spawn_blocking(move || -> Option<(bool, bool)> {
            match (global_cand, group_cand) {
                (Some(g), None) => {
                    if bcrypt::verify(&pw_owned, &g.password_hash).unwrap_or(false) {
                        Some((g.can_delete, g.can_delete_repo))
                    } else {
                        None
                    }
                }
                (None, Some(l)) => {
                    if bcrypt::verify(&pw_owned, &l.password_hash).unwrap_or(false) {
                        Some((l.can_delete, l.can_delete_repo))
                    } else {
                        None
                    }
                }
                (Some(g), Some(l)) => {
                    let g_ok = bcrypt::verify(&pw_owned, &g.password_hash).unwrap_or(false);
                    let l_ok = if l.password_hash == g.password_hash {
                        g_ok
                    } else {
                        bcrypt::verify(&pw_owned, &l.password_hash).unwrap_or(false)
                    };
                    if g_ok || l_ok {
                        Some((
                            (g_ok && g.can_delete) || (l_ok && l.can_delete),
                            (g_ok && g.can_delete_repo) || (l_ok && l.can_delete_repo),
                        ))
                    } else {
                        None
                    }
                }
                (None, None) => None,
            }
        })
        .await
        .map_err(|e| AuthError::Internal(format!("bcrypt task panicked: {e}")))?;

        let Some((can_delete, can_delete_repo)) = verified else {
            return Err(AuthError::Forbidden);
        };

        if let Some(key) = cache_key {
            let now = Instant::now();
            self.cache.lock().insert(
                key,
                CachedCreds {
                    can_delete,
                    can_delete_repo,
                    expires_at: now + self.cache_ttl,
                },
                now,
            );
        }

        check_perm(username, group, can_delete, can_delete_repo, perm)
    }

    pub fn verify_token_request(
        &self,
        raw_token: &str,
        repo: &str,
        perm: RequiredPerm,
    ) -> Result<AuthPrincipal, TokenAuthError> {
        if raw_token.is_empty() {
            telemetry::record_auth_token_request("not_found");
            return Err(TokenAuthError::NotFound);
        }

        let digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
        let auth = self.compiled.load();
        let Some(tok) = auth.tokens_by_hash.get(&digest) else {
            telemetry::record_auth_token_request("not_found");
            return Err(TokenAuthError::NotFound);
        };

        if !ct_eq_32(&digest, &tok.token_hash) {
            telemetry::record_auth_token_request("not_found");
            return Err(TokenAuthError::NotFound);
        }

        if tok.expires_unix.is_some_and(|exp| unix_now_secs() >= exp) {
            telemetry::record_auth_token_request("expired");
            return Err(TokenAuthError::NotFound);
        }

        if tok.repos.as_ref().is_some_and(|allowed| !allowed.contains(repo)) {
            telemetry::record_auth_token_request("scope_denied");
            return Err(TokenAuthError::NotFound);
        }

        let allowed = match perm {
            RequiredPerm::ReadWrite => true,
            RequiredPerm::DeleteBlob => tok.can_delete,
            RequiredPerm::DeleteRepo => tok.can_delete_repo,
        };
        if !allowed {
            telemetry::record_auth_token_request("scope_denied");
            return Err(TokenAuthError::Forbidden);
        }

        telemetry::record_auth_token_request("ok");
        Ok(AuthPrincipal {
            username: format!("token:{}", tok.id),
            group: tok.group.clone(),
            can_delete: tok.can_delete,
            can_delete_repo: tok.can_delete_repo,
        })
    }
}

fn check_perm(
    username: &str,
    group: &str,
    can_delete: bool,
    can_delete_repo: bool,
    perm: RequiredPerm,
) -> Result<AuthPrincipal, AuthError> {
    let allowed = match perm {
        RequiredPerm::ReadWrite => true,
        RequiredPerm::DeleteBlob => can_delete,
        RequiredPerm::DeleteRepo => can_delete_repo,
    };
    if !allowed {
        return Err(AuthError::Forbidden);
    }
    Ok(AuthPrincipal {
        username: username.to_string(),
        group: group.to_string(),
        can_delete,
        can_delete_repo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_PACK_TARGET_SIZE;

    fn hash4(pw: &str) -> String {
        bcrypt::hash(pw, 4).unwrap()
    }

    #[test]
    fn rejects_sha1_and_unknown_toml_fields() {
        let sha1_toml = r#"
[[users]]
name = "bob"
password_hash = "adc83b19e793491b1c6ea0fd8b46cd9f32e592fc"
"#;
        let doc = AuthConfigFile::parse(sha1_toml).unwrap();
        let dir = tempfile::tempdir().unwrap();
        assert!(CompiledAuth::from_file_doc(&doc, dir.path(), DEFAULT_PACK_TARGET_SIZE).is_err());

        let unknown_field = r#"
[[users]]
name = "bob"
password_hash = "$2b$04$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG"
extra = true
"#;
        assert!(AuthConfigFile::parse(unknown_field).is_err());
    }

    #[test]
    fn default_inheritance_tristate_ssl_and_has_local_repos_guard() {
        let dir = tempfile::tempdir().unwrap();
        // Existing local repo with `packs/` under group `legacy_auto`
        std::fs::create_dir_all(dir.path().join("legacy_auto/host1/packs")).unwrap();
        // Existing legacy Go repo with `volumes/` under group `legacy_vol`
        std::fs::create_dir_all(dir.path().join("legacy_vol/host2/volumes")).unwrap();

        let sec_file = dir.path().join("s3.secret");
        std::fs::write(&sec_file, "top-secret\n").unwrap();

        let toml_text = format!(
            r#"
[default]
backend = "s3"
pack_target_size = "16GiB"
s3_endpoint = "https://ceph.internal:7480"
s3_bucket = "backups"
s3_access_key = "AKID"
s3_secret_key_file = "{}"
s3_use_ssl = true
s3_path_style = true

[groups.cloud]
# inherits s3, ssl=true, prefix="cloud"

[groups.nossl]
backend = "s3"
s3_endpoint = "http://minio.local:9000"
s3_use_ssl = false
s3_prefix = "custom/nossl"

[groups.legacy_auto]
# omits backend, has packs/ on disk -> safety guard keeps local!

[groups.legacy_vol]
# omits backend, has volumes/ on disk -> safety guard keeps local!

[groups.explicit_local]
backend = "local"
pack_target_size = "8GiB"
"#,
            sec_file.display()
        );

        let doc = AuthConfigFile::parse(&toml_text).unwrap();
        let compiled =
            CompiledAuth::from_file_doc(&doc, dir.path(), DEFAULT_PACK_TARGET_SIZE).unwrap();

        match &compiled.groups["cloud"].backend {
            EffectiveBackend::S3(s3) => {
                assert_eq!(s3.prefix, "cloud");
                assert_eq!(s3.secret_key, "top-secret");
                assert!(s3.use_ssl);
                assert!(s3.path_style);
            }
            other => panic!("expected S3, got {other:?}"),
        }

        match &compiled.groups["nossl"].backend {
            EffectiveBackend::S3(s3) => {
                assert_eq!(s3.prefix, "custom/nossl");
                assert!(!s3.use_ssl);
            }
            other => panic!("expected S3, got {other:?}"),
        }

        match &compiled.groups["legacy_auto"].backend {
            EffectiveBackend::Local { pack_target_size } => {
                assert_eq!(*pack_target_size, 16 * 1024 * 1024 * 1024);
            }
            other => panic!("expected Local safety guard, got {other:?}"),
        }

        assert!(matches!(
            compiled.groups["legacy_vol"].backend,
            EffectiveBackend::Local { .. }
        ));

        match &compiled.groups["explicit_local"].backend {
            EffectiveBackend::Local { pack_target_size } => {
                assert_eq!(*pack_target_size, 8 * 1024 * 1024 * 1024);
            }
            other => panic!("expected Local, got {other:?}"),
        }
    }

    #[test]
    fn misconfigured_s3_and_secret_mutual_exclusion_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let bad_missing = r#"
[groups.s3bad]
backend = "s3"
s3_endpoint = "https://s3.local"
"#;
        let doc = AuthConfigFile::parse(bad_missing).unwrap();
        assert!(CompiledAuth::from_file_doc(&doc, dir.path(), DEFAULT_PACK_TARGET_SIZE).is_err());

        let bad_both_secrets = r#"
[groups.s3both]
backend = "s3"
s3_endpoint = "https://s3.local"
s3_bucket = "b"
s3_access_key = "a"
s3_secret_key = "sec"
s3_secret_key_file = "/tmp/other"
"#;
        let doc2 = AuthConfigFile::parse(bad_both_secrets).unwrap();
        assert!(CompiledAuth::from_file_doc(&doc2, dir.path(), DEFAULT_PACK_TARGET_SIZE).is_err());
    }

    #[tokio::test]
    async fn auth_store_permissions_cache_and_reload_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let admin_hash = hash4("admin-pw");
        let reader_hash = hash4("reader-pw");

        let toml1 = format!(
            r#"
[[users]]
name = "alice"
password_hash = "{admin_hash}"
can_delete = true
can_delete_repo = true

[groups.hosts]
[[groups.hosts.users]]
name = "bob"
password_hash = "{reader_hash}"
can_delete = false
"#
        );
        let doc1 = AuthConfigFile::parse(&toml1).unwrap();
        let c1 = CompiledAuth::from_file_doc(&doc1, dir.path(), DEFAULT_PACK_TARGET_SIZE).unwrap();
        let store = AuthStore::new(c1, Duration::from_secs(60));

        // Unknown group -> GroupNotFound
        assert_eq!(
            store
                .verify_request("nope", "alice", "admin-pw", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::GroupNotFound("nope".to_string()))
        );

        // Wrong password & unknown user -> Forbidden
        assert_eq!(
            store
                .verify_request("hosts", "alice", "wrong", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::Forbidden)
        );
        assert_eq!(
            store
                .verify_request("hosts", "unknown", "pw", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::Forbidden)
        );

        // Bob can ReadWrite, cannot DeleteBlob or DeleteRepo
        assert!(
            store
                .verify_request("hosts", "bob", "reader-pw", RequiredPerm::ReadWrite)
                .await
                .is_ok()
        );
        // Second call hits cache
        assert!(
            store
                .verify_request("hosts", "bob", "reader-pw", RequiredPerm::ReadWrite)
                .await
                .is_ok()
        );
        assert_eq!(
            store
                .verify_request("hosts", "bob", "reader-pw", RequiredPerm::DeleteBlob)
                .await,
            Err(AuthError::Forbidden)
        );

        // Alice has DeleteRepo
        assert!(
            store
                .verify_request("hosts", "alice", "admin-pw", RequiredPerm::DeleteRepo)
                .await
                .is_ok()
        );

        // Reload removing alice and granting bob can_delete -> auth_gen bumps & invalidates cache!
        let toml2 = format!(
            r#"
[groups.hosts]
[[groups.hosts.users]]
name = "bob"
password_hash = "{reader_hash}"
can_delete = true
"#
        );
        let doc2 = AuthConfigFile::parse(&toml2).unwrap();
        let c2 = CompiledAuth::from_file_doc(&doc2, dir.path(), DEFAULT_PACK_TARGET_SIZE).unwrap();
        let new_gen = store.reload(c2);
        assert_eq!(new_gen, 2);

        assert_eq!(
            store
                .verify_request("hosts", "alice", "admin-pw", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::Forbidden)
        );
        assert!(
            store
                .verify_request("hosts", "bob", "reader-pw", RequiredPerm::DeleteBlob)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn extended_config_fields_group_hidden_basic_auth_and_capability_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let alice_hash = hash4("alice-pw");
        let bob_hash = hash4("bob-pw");
        let raw_tok1 = "mr1_test_device_token_1";
        let tok1_hash = hex::encode(Sha256::digest(raw_tok1.as_bytes()));
        let raw_tok2 = "mr1_test_expired_token_2";
        let tok2_hash = hex::encode(Sha256::digest(raw_tok2.as_bytes()));

        let toml_ok = format!(
            r#"
[meta]
version = 5
updated_unix = 1796694000
origin_node = "node-a"

[default]
backend = "local"
replicate = true
quota = "1TiB"
snapshot_schedule = "6h"
snapshot_retention = "7d:28,30d:12"

[groups.alice]
quota = "250GiB"

[[groups.alice.users]]
name = "alice"
password_hash = "{alice_hash}"
can_delete = false

[[groups.alice.tokens]]
id = "alice-laptop"
token_hash = "{tok1_hash}"
can_delete = false
can_delete_repo = false
repos = ["laptop"]

[groups.bob]
quota = "none"
replicate = false
snapshot_schedule = "off"
snapshot_retention = "off"

[[groups.bob.users]]
name = "bob"
password_hash = "{bob_hash}"
can_delete = true

[[groups.bob.tokens]]
id = "bob-expired"
token_hash = "{tok2_hash}"
can_delete = true
expires_unix = 100
"#
        );

        let doc = AuthConfigFile::parse(&toml_ok).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, dir.path(), DEFAULT_PACK_TARGET_SIZE).unwrap();
        assert_eq!(compiled.meta.as_ref().unwrap().version, 5);
        assert!(compiled.groups["alice"].replicate);
        assert_eq!(compiled.groups["alice"].quota_bytes, Some(250 * 1024 * 1024 * 1024));
        assert_eq!(
            compiled.groups["alice"].snapshot_schedule,
            Some(Duration::from_secs(6 * 3600))
        );
        assert_eq!(
            compiled.groups["alice"].snapshot_retention.as_deref(),
            Some("7d:28,30d:12")
        );
        assert!(!compiled.groups["bob"].replicate);
        assert_eq!(compiled.groups["bob"].quota_bytes, None);
        assert_eq!(compiled.groups["bob"].snapshot_schedule, None);
        assert_eq!(compiled.groups["bob"].snapshot_retention, None);

        let store = AuthStore::new(compiled, Duration::from_secs(60));

        // Cross-group Basic Auth invisibility: valid Alice hitting existing `bob` or bogus `nope`
        // returns identical GroupNotFound (404).
        assert_eq!(
            store
                .verify_request("bob", "alice", "alice-pw", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::GroupNotFound("bob".to_string()))
        );
        assert_eq!(
            store
                .verify_request("nope", "alice", "alice-pw", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::GroupNotFound("nope".to_string()))
        );
        // Invalid credentials return uniform Forbidden (403) on both existing and non-existent groups.
        assert_eq!(
            store
                .verify_request("alice", "alice", "wrong", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::Forbidden)
        );
        assert_eq!(
            store
                .verify_request("nope", "alice", "wrong", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::Forbidden)
        );
        assert_eq!(
            store
                .verify_request("alice", "scanner", "pw", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::Forbidden)
        );
        assert_eq!(
            store
                .verify_request("nope", "scanner", "pw", RequiredPerm::ReadWrite)
                .await,
            Err(AuthError::Forbidden)
        );

        // Capability token checks: ok on scoped repo, 403 on delete, 404 on unlisted repo/expired/unknown.
        let p = store
            .verify_token_request(raw_tok1, "laptop", RequiredPerm::ReadWrite)
            .unwrap();
        assert_eq!(p.group, "alice");
        assert_eq!(p.username, "token:alice-laptop");
        assert_eq!(
            store.verify_token_request(raw_tok1, "laptop", RequiredPerm::DeleteBlob),
            Err(TokenAuthError::Forbidden)
        );
        assert_eq!(
            store.verify_token_request(raw_tok1, "desktop", RequiredPerm::ReadWrite),
            Err(TokenAuthError::NotFound)
        );
        assert_eq!(
            store.verify_token_request(raw_tok2, "nas", RequiredPerm::ReadWrite),
            Err(TokenAuthError::NotFound)
        );
        assert_eq!(
            store.verify_token_request("mr1_unknown", "laptop", RequiredPerm::ReadWrite),
            Err(TokenAuthError::NotFound)
        );

        // Reject replicate = true on S3 backend.
        let bad_s3_rep = r#"
[groups.cloud]
backend = "s3"
replicate = true
s3_endpoint = "https://s3.local"
s3_bucket = "b"
s3_access_key = "a"
s3_secret_key = "s"
"#;
        let doc_bad = AuthConfigFile::parse(bad_s3_rep).unwrap();
        assert!(CompiledAuth::from_file_doc(&doc_bad, dir.path(), DEFAULT_PACK_TARGET_SIZE).is_err());

        // Reject duplicate token_hash across groups.
        let dup_tok = format!(
            r#"
[groups.g1]
[[groups.g1.tokens]]
id = "t1"
token_hash = "{tok1_hash}"

[groups.g2]
[[groups.g2.tokens]]
id = "t2"
token_hash = "{tok1_hash}"
"#
        );
        let doc_dup = AuthConfigFile::parse(&dup_tok).unwrap();
        assert!(CompiledAuth::from_file_doc(&doc_dup, dir.path(), DEFAULT_PACK_TARGET_SIZE).is_err());
    }

    #[test]
    fn compiled_auth_inherits_s3_config_defaults_without_prefix_leakage() {
        let dir = tempfile::tempdir().unwrap();
        let s3_defaults = crate::config::ConfigS3Config {
            endpoint: "http://127.0.0.1:9000".to_string(),
            bucket: "shared-bkt".to_string(),
            prefix: "_megarest".to_string(),
            access_key: "ak-global".to_string(),
            secret_key: "sk-global".to_string(),
            region: "eu-central-1".to_string(),
            use_ssl: false,
            path_style: false,
            ca_file: Some(PathBuf::from("/etc/ssl/custom-ca.pem")),
            poll_interval: Duration::from_secs(15),
        };

        let toml_text = r#"
[default]
backend = "s3"

[groups.alice]

[groups.bob]
s3_bucket = "bob-dedicated"
s3_prefix = "bob-custom"
s3_path_style = true
"#;
        let doc = AuthConfigFile::parse(toml_text).unwrap();
        let compiled = CompiledAuth::from_file_doc_with_s3_defaults(
            &doc,
            dir.path(),
            DEFAULT_PACK_TARGET_SIZE,
            Some(&s3_defaults),
        )
        .unwrap();
        assert!(compiled.is_all_s3());

        let alice = match &compiled.groups["alice"].backend {
            EffectiveBackend::S3(c) => c,
            _ => panic!("expected alice to inherit s3"),
        };
        assert_eq!(alice.endpoint, "http://127.0.0.1:9000");
        assert_eq!(alice.bucket, "shared-bkt");
        assert_eq!(alice.prefix, "alice");
        assert_eq!(alice.access_key, "ak-global");
        assert_eq!(alice.secret_key, "sk-global");
        assert_eq!(alice.region, "eu-central-1");
        assert!(!alice.use_ssl);
        assert!(!alice.path_style);
        assert_eq!(alice.ca_file.as_deref(), Some(Path::new("/etc/ssl/custom-ca.pem")));

        let bob = match &compiled.groups["bob"].backend {
            EffectiveBackend::S3(c) => c,
            _ => panic!("expected bob to use s3"),
        };
        assert_eq!(bob.bucket, "bob-dedicated");
        assert_eq!(bob.prefix, "bob-custom");
        assert!(bob.path_style);
        assert_eq!(bob.access_key, "ak-global");

        // Adding a local group flips is_all_s3() to false.
        let mixed_toml = r#"
[groups.cloud]
backend = "s3"
[groups.localdisk]
backend = "local"
"#;
        let doc_mixed = AuthConfigFile::parse(mixed_toml).unwrap();
        let compiled_mixed = CompiledAuth::from_file_doc_with_s3_defaults(
            &doc_mixed,
            dir.path(),
            DEFAULT_PACK_TARGET_SIZE,
            Some(&s3_defaults),
        )
        .unwrap();
        assert!(!compiled_mixed.is_all_s3());
    }

    #[test]
    fn bcachefs_snapshot_three_level_inheritance_and_explicit_off() {
        let dir = tempfile::tempdir().unwrap();
        let toml_text = r#"
[default]
snapshot_retention = "off"

[groups.inherited]

[groups.custom]
snapshot_schedule = "2h"
snapshot_retention = "14d"

[groups.disabled]
snapshot_schedule = "off"
"#;
        let doc = AuthConfigFile::parse(toml_text).unwrap();
        let compiled = CompiledAuth::from_file_doc_with_defaults(
            &doc,
            dir.path(),
            DEFAULT_PACK_TARGET_SIZE,
            AuthCompileDefaults {
                config_s3: None,
                bcachefs_default_schedule: Some(Duration::from_secs(12 * 3600)),
                bcachefs_default_retention: Some("7d:14,30d:6"),
            },
        )
        .unwrap();

        // Inherits env schedule because [default] omitted snapshot_schedule,
        // but respects explicit [default] snapshot_retention = "off"!
        assert_eq!(
            compiled.groups["inherited"].snapshot_schedule,
            Some(Duration::from_secs(12 * 3600))
        );
        assert_eq!(compiled.groups["inherited"].snapshot_retention, None);

        // Group custom overrides both schedule and simple max-age retention ("14d").
        assert_eq!(
            compiled.groups["custom"].snapshot_schedule,
            Some(Duration::from_secs(2 * 3600))
        );
        assert_eq!(
            compiled.groups["custom"].snapshot_retention.as_deref(),
            Some("14d")
        );

        // Group disabled explicitly opts out with "off".
        assert_eq!(compiled.groups["disabled"].snapshot_schedule, None);
        assert_eq!(compiled.groups["disabled"].snapshot_retention, None);

        // When [default] omits both, env retention ("7d:14,30d:6") flows down cleanly.
        let toml_no_default_off = r#"
[groups.friend]
"#;
        let doc2 = AuthConfigFile::parse(toml_no_default_off).unwrap();
        let compiled2 = CompiledAuth::from_file_doc_with_defaults(
            &doc2,
            dir.path(),
            DEFAULT_PACK_TARGET_SIZE,
            AuthCompileDefaults {
                config_s3: None,
                bcachefs_default_schedule: Some(Duration::from_secs(6 * 3600)),
                bcachefs_default_retention: Some("7d:14,30d:6"),
            },
        )
        .unwrap();
        assert_eq!(
            compiled2.groups["friend"].snapshot_schedule,
            Some(Duration::from_secs(6 * 3600))
        );
        assert_eq!(
            compiled2.groups["friend"].snapshot_retention.as_deref(),
            Some("7d:14,30d:6")
        );
    }

    #[test]
    fn portal_schema_validation_and_secret_generators() {
        let dir = tempfile::tempdir().unwrap();
        let h = bcrypt::hash("pw-portal", 4).unwrap();

        let (tok_a, tok_a_hash) = generate_capability_token();
        let (tok_b, tok_b_hash) = generate_capability_token();
        assert!(tok_a.starts_with("mr1_"));
        assert!(tok_b.starts_with("mr1_"));
        assert_ne!(tok_a, tok_b);
        assert_eq!(tok_a_hash, hex::encode(Sha256::digest(tok_a.as_bytes())));

        let (inv_a, inv_a_hash) = generate_portal_invite_secret();
        let (inv_b, _) = generate_portal_invite_secret();
        assert!(inv_a.starts_with("mri1_"));
        assert!(inv_b.starts_with("mri1_"));
        assert_ne!(inv_a, inv_b);
        assert_eq!(inv_a_hash, hex::encode(Sha256::digest(inv_a.as_bytes())));

        // Valid config with OIDC + Google + GitHub providers, portal_users, and portal_invites
        let valid_toml = format!(
            r#"
[groups.friends]

[[groups.friends.tokens]]
id = "cap-1"
token_hash = "{tok_a_hash}"

[[portal_providers]]
id = "authentik"
kind = "oidc"
display_name = "Homelab SSO"
issuer = "https://auth.example.com/application/o/megarest/"
client_id = "cid-oidc"
client_secret_env = "OIDC_SECRET"
groups_claim = "groups"
group_prefix = "backup-"

[[portal_providers]]
id = "google"
kind = "google"
client_id = "cid-google"
client_secret = "gsec"

[[portal_providers]]
id = "github"
kind = "github"
client_id = "cid-gh"

[[portal_users]]
username = "  Alice  "
password_hash = "{h}"
groups = ["friends", "friends"]
identities = ["Google:Alice@Example.com", "github:alice-gh"]
pinned_identities = ["github:id:12345"]

[[portal_invites]]
id = "inv-1"
token_hash = "{inv_a_hash}"
username = "friend1"
groups = ["friends"]
expires_unix = 1900000000
"#
        );
        let doc = AuthConfigFile::parse(&valid_toml).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, dir.path(), DEFAULT_PACK_TARGET_SIZE).unwrap();
        assert_eq!(compiled.portal_providers.len(), 3);
        assert_eq!(compiled.portal_providers["authentik"].display_name, "Homelab SSO");
        assert_eq!(compiled.portal_providers["google"].display_name, "Google");
        assert_eq!(compiled.portal_providers["github"].display_name, "GitHub");
        assert_eq!(
            compiled.portal_providers["authentik"].secret_source,
            PortalSecretSource::Env("OIDC_SECRET".into())
        );

        let pu = &compiled.portal_users["alice"];
        assert_eq!(pu.canonical_username, "alice");
        assert_eq!(pu.groups, vec!["friends".to_string()]);
        assert_eq!(
            pu.identities,
            vec!["google:alice@example.com".to_string(), "github:alice-gh".to_string()]
        );
        assert_eq!(pu.pinned_identities, vec!["github:id:12345".to_string()]);
        assert_eq!(compiled.portal_invites.len(), 1);
        let inv_hash_arr: [u8; 32] = hex::decode(&inv_a_hash).unwrap().try_into().unwrap();
        assert!(compiled.portal_invites_by_hash.contains_key(&inv_hash_arr));

        let expect_err = |toml_str: &str, substr: &str| {
            let parsed = AuthConfigFile::parse(toml_str);
            match parsed {
                Err(e) => assert!(e.contains(substr), "parse err {e:?} missing {substr:?}"),
                Ok(d) => {
                    let e = CompiledAuth::from_file_doc(&d, dir.path(), DEFAULT_PACK_TARGET_SIZE)
                        .expect_err("expected validation failure");
                    assert!(e.contains(substr), "compile err {e:?} missing {substr:?}");
                }
            }
        };

        // Invalid provider id
        expect_err(
            "[groups.g]\n[[portal_providers]]\nid = \"Bad/ID\"\nkind = \"github\"\nclient_id = \"c\"\n",
            "invalid portal provider id",
        );
        // Duplicate provider id
        expect_err(
            "[groups.g]\n[[portal_providers]]\nid = \"gh\"\nkind = \"github\"\nclient_id = \"c\"\n\
             [[portal_providers]]\nid = \"gh\"\nkind = \"github\"\nclient_id = \"c2\"\n",
            "duplicate portal provider id",
        );
        // OIDC missing issuer
        expect_err(
            "[groups.g]\n[[portal_providers]]\nid = \"sso\"\nkind = \"oidc\"\nclient_id = \"c\"\n",
            "issuer is required",
        );
        // Google with issuer or groups_claim rejected
        expect_err(
            "[groups.g]\n[[portal_providers]]\nid = \"g\"\nkind = \"google\"\nclient_id = \"c\"\nissuer = \"https://accounts.google.com\"\n",
            "issuer is disallowed",
        );
        expect_err(
            "[groups.g]\n[[portal_providers]]\nid = \"gh\"\nkind = \"github\"\nclient_id = \"c\"\ngroups_claim = \"teams\"\n",
            "groups_claim and group_prefix are rejected",
        );
        // Mutually exclusive secret sources
        expect_err(
            "[groups.g]\n[[portal_providers]]\nid = \"gh\"\nkind = \"github\"\nclient_id = \"c\"\nclient_secret = \"a\"\nclient_secret_env = \"B\"\n",
            "mutually exclusive",
        );
        // Duplicate portal user case-insensitively
        expect_err(
            "[groups.g]\n[[portal_users]]\nusername = \"Alice\"\ngroups = [\"g\"]\n\
             [[portal_users]]\nusername = \"alice\"\ngroups = [\"g\"]\n",
            "duplicate portal username",
        );
        // Undeclared group on portal user
        expect_err(
            "[groups.g]\n[[portal_users]]\nusername = \"alice\"\ngroups = [\"missing\"]\n",
            "undeclared group",
        );
        // Invalid identity & pinned_identity formatting
        expect_err(
            "[groups.g]\n[[portal_users]]\nusername = \"alice\"\ngroups = [\"g\"]\nidentities = [\"no-colon\"]\n",
            "invalid portal identity",
        );
        expect_err(
            "[groups.g]\n[[portal_users]]\nusername = \"alice\"\ngroups = [\"g\"]\npinned_identities = [\"gh:email:foo\"]\n",
            "expected 'sub' or 'id'",
        );
        // Invite validations: duplicate id, duplicate hash with capability token, expires_unix = 0
        expect_err(
            &format!(
                "[groups.g]\n[[portal_invites]]\nid = \"i1\"\ntoken_hash = \"{inv_a_hash}\"\nusername = \"u\"\ngroups = [\"g\"]\nexpires_unix = 1\n\
                 [[portal_invites]]\nid = \"i1\"\ntoken_hash = \"{tok_b_hash}\"\nusername = \"u2\"\ngroups = [\"g\"]\nexpires_unix = 1\n"
            ),
            "duplicate portal invite id",
        );
        expect_err(
            &format!(
                "[groups.g]\n[[groups.g.tokens]]\nid = \"t1\"\ntoken_hash = \"{tok_a_hash}\"\n\
                 [[portal_invites]]\nid = \"i1\"\ntoken_hash = \"{tok_a_hash}\"\nusername = \"u\"\ngroups = [\"g\"]\nexpires_unix = 1\n"
            ),
            "duplicate token_hash",
        );
        expect_err(
            &format!(
                "[groups.g]\n[[portal_invites]]\nid = \"i1\"\ntoken_hash = \"{inv_a_hash}\"\nusername = \"u\"\ngroups = [\"g\"]\nexpires_unix = 0\n"
            ),
            "expires_unix must be greater than zero",
        );
    }

    #[test]
    fn packaged_sample_configs_parse_and_compile_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let raw_cfg = include_str!("../../megarest.config.toml");
        let doc = AuthConfigFile::parse(raw_cfg).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, dir.path(), 1024 * 1024).unwrap();
        assert!(compiled.groups.contains_key("default"));

        let raw_ui = include_str!("../../megarest.ui-users.toml");
        let ui_tbl = crate::ui::users::UiUsersTable::parse(raw_ui).unwrap();
        assert!(ui_tbl.is_empty());
    }
}
