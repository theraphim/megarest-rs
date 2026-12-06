//! TOML authentication & per-group backend config (`config.toml`), `[default]` inheritance,
//! `has_local_repos` safety guard, and TTL-bounded verified bcrypt credential cache.

pub mod migrate;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

use crate::config::{parse_bytes, read_secret_file, validate_pack_target_size};
use crate::storage::validate_repo_or_group_name;

type HmacSha256 = Hmac<Sha256>;

const AUTH_CACHE_MAX_ENTRIES: usize = 4096;

static DUMMY_BCRYPT_HASH: OnceLock<String> = OnceLock::new();

fn dummy_bcrypt_hash() -> &'static str {
    DUMMY_BCRYPT_HASH
        .get_or_init(|| {
            let cost = if cfg!(test) { 4 } else { 12 };
            bcrypt::hash("megarest-constant-time-dummy-password", cost)
                .expect("precompute dummy bcrypt hash")
        })
        .as_str()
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
pub struct DefaultConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_target_size: Option<String>,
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfigFile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserConfig>,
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

#[derive(Debug, Clone)]
pub struct CompiledGroup {
    pub name: String,
    pub backend: EffectiveBackend,
    pub users: HashMap<String, CompiledUser>,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledAuth {
    pub global_users: HashMap<String, CompiledUser>,
    pub groups: BTreeMap<String, CompiledGroup>,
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

impl CompiledAuth {
    pub fn from_file_doc(
        doc: &AuthConfigFile,
        base_path: &Path,
        default_pack_target_size: u64,
    ) -> Result<Self, String> {
        let global_users = compile_user_map("global", &doc.users)?;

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
        }

        let def = doc.default.as_ref();
        let def_backend = def.and_then(|d| d.backend).unwrap_or(BackendKind::Local);

        let mut groups = BTreeMap::new();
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
                    let endpoint = gcfg
                        .s3_endpoint
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            def.and_then(|d| d.s3_endpoint.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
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
                        .ok_or_else(|| format!("{scope}: missing s3_secret_key or s3_secret_key_file"))?;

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
                        .unwrap_or("us-east-1")
                        .to_string();

                    let use_ssl = gcfg
                        .s3_use_ssl
                        .or_else(|| def.and_then(|d| d.s3_use_ssl))
                        .unwrap_or_else(|| {
                            endpoint.len() >= 8
                                && endpoint[..8].eq_ignore_ascii_case("https://")
                        });

                    let path_style = gcfg
                        .s3_path_style
                        .or_else(|| def.and_then(|d| d.s3_path_style))
                        .unwrap_or(true);

                    let ca_file = gcfg
                        .s3_ca_file
                        .clone()
                        .or_else(|| def.and_then(|d| d.s3_ca_file.clone()));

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

            groups.insert(
                group_name.clone(),
                CompiledGroup {
                    name: group_name.clone(),
                    backend,
                    users,
                },
            );
        }

        Ok(Self {
            global_users,
            groups,
        })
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

        let Some(grp) = auth.groups.get(group) else {
            return Err(AuthError::GroupNotFound(group.to_string()));
        };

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

        let global_cand = auth.global_users.get(username).cloned();
        let group_cand = grp.users.get(username).cloned();
        let pw_owned = password.to_string();

        let verified = tokio::task::spawn_blocking(move || -> Option<(bool, bool)> {
            match (global_cand, group_cand) {
                (None, None) => {
                    let _ = bcrypt::verify(&pw_owned, dummy_bcrypt_hash());
                    None
                }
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
}
