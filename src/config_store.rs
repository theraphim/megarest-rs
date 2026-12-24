//! Pluggable configuration store supporting Local File, 2-node QUIC replication, and Stateless S3 CAS + ETag polling.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, PutMode, PutOptions, PutPayload, UpdateVersion};
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthCompileDefaults, AuthConfigFile, CompiledAuth, ConfigMeta};
use crate::config::ConfigS3Config;
use crate::peer::PeerReplicationEngine;
use crate::peer::config::PeersConfig;
use crate::peer::wire::{ConfigPushRequest, ConfigPushResponse, MAX_CONFIG_PUSH_TOML_BYTES};
use crate::reload::{ReloadTrigger, Reloader};
use crate::storage::fd_cache::sync_dir;
use crate::storage::peer_state::{
    NodeMeta, PeerConfigSync, PeerStateStore, RECENT_SHA256_CAP, push_recent_sha256,
};
use crate::storage::s3_repo::build_s3_object_store;
use crate::storage::unix_now_secs;
use crate::telemetry;
use crate::ui::users::{UiUsersFileDoc, UiUsersTable};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const DEFAULT_FILE_MODE: u32 = 0o640;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigTarget {
    Config,
    UiUsers,
}

impl ConfigTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::UiUsers => "ui_users",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "config" => Some(Self::Config),
            "ui_users" => Some(Self::UiUsers),
            _ => None,
        }
    }

    pub const fn filename(self) -> &'static str {
        match self {
            Self::Config => "config.toml",
            Self::UiUsers => "ui-users.toml",
        }
    }

    pub const fn is_ui_users(self) -> bool {
        matches!(self, Self::UiUsers)
    }
}

impl fmt::Display for ConfigTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.filename())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigBackendKind {
    Local,
    Quic,
    S3,
}

impl ConfigBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Quic => "quic",
            Self::S3 => "s3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct ConfigVersionTuple {
    pub version: u64,
    pub updated_unix: u64,
    pub origin_node: [u8; 16],
}

impl ConfigVersionTuple {
    pub fn from_meta(meta: &ConfigMeta) -> Self {
        Self {
            version: meta.version,
            updated_unix: meta.updated_unix,
            origin_node: origin_node_to_bytes(meta.origin_node.as_deref()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDocSnapshot {
    pub target: ConfigTarget,
    pub raw_toml: String,
    pub sha256: [u8; 32],
    pub etag: Option<String>,
    pub meta: ConfigMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigHeadMeta {
    pub exists: bool,
    pub etag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ConfigWriteResult {
    pub snapshot: ConfigDocSnapshot,
    pub peer_pushed: bool,
    pub peer_push_error: Option<String>,
}

#[derive(Debug, Error)]
pub enum ConfigStoreError {
    #[error("config target not found: {0}")]
    NotFound(String),
    #[error("concurrent config modification detected (ETag mismatch): {0}")]
    PreconditionFailed(String),
    #[error("configuration is read-only on this node: {0}")]
    ReadOnly(String),
    #[error("invalid configuration: {0}")]
    Validation(String),
    #[error("config file I/O error: {0}")]
    Io(String),
    #[error("S3 config store error: {0}")]
    S3(String),
    #[error("operation not supported: {0}")]
    NotSupported(String),
}

#[derive(Debug, Clone)]
pub struct ConfigValidator {
    pub base_path: PathBuf,
    pub default_pack_target_size: u64,
    pub config_s3: Option<ConfigS3Config>,
    pub bcachefs_default_schedule: Option<Duration>,
    pub bcachefs_default_retention: Option<String>,
    pub local_node_name: Option<String>,
    pub peers_config: Arc<ArcSwap<Option<PeersConfig>>>,
}

impl ConfigValidator {
    pub fn new(
        base_path: PathBuf,
        default_pack_target_size: u64,
        config_s3: Option<ConfigS3Config>,
    ) -> Self {
        Self {
            base_path,
            default_pack_target_size,
            config_s3,
            bcachefs_default_schedule: None,
            bcachefs_default_retention: None,
            local_node_name: None,
            peers_config: Arc::new(ArcSwap::from_pointee(None)),
        }
    }

    pub fn with_bcachefs_defaults(
        mut self,
        schedule: Option<Duration>,
        retention: Option<String>,
    ) -> Self {
        self.bcachefs_default_schedule = schedule;
        self.bcachefs_default_retention = retention;
        self
    }

    pub fn with_peers_config(
        mut self,
        local_node_name: Option<String>,
        peers_config: Arc<ArcSwap<Option<PeersConfig>>>,
    ) -> Self {
        self.local_node_name = local_node_name;
        self.peers_config = peers_config;
        self
    }

    pub fn peers_config_handle(&self) -> Arc<ArcSwap<Option<PeersConfig>>> {
        Arc::clone(&self.peers_config)
    }

    pub fn validate_and_compile_auth(
        &self,
        toml_text: &str,
    ) -> Result<(AuthConfigFile, CompiledAuth), ConfigStoreError> {
        let doc = AuthConfigFile::parse(toml_text).map_err(ConfigStoreError::Validation)?;
        let peers_snap = self.peers_config.load();
        let peers_ref: Option<&PeersConfig> = (**peers_snap).as_ref();
        let local_node_name = self
            .local_node_name
            .as_deref()
            .or_else(|| peers_ref.map(|p| p.node_name.as_str()));
        let compiled = CompiledAuth::from_file_doc_with_local_node(
            &doc,
            &self.base_path,
            self.default_pack_target_size,
            AuthCompileDefaults {
                config_s3: self.config_s3.as_ref(),
                bcachefs_default_schedule: self.bcachefs_default_schedule,
                bcachefs_default_retention: self.bcachefs_default_retention.as_deref(),
                ..AuthCompileDefaults::default()
            },
            local_node_name,
            peers_ref,
        )
        .map_err(ConfigStoreError::Validation)?;
        Ok((doc, compiled))
    }

    pub fn validate_and_parse_ui_users(
        &self,
        toml_text: &str,
    ) -> Result<(UiUsersFileDoc, UiUsersTable), ConfigStoreError> {
        let doc = UiUsersFileDoc::parse(toml_text).map_err(ConfigStoreError::Validation)?;
        let table = UiUsersTable::from_doc(&doc).map_err(ConfigStoreError::Validation)?;
        Ok((doc, table))
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Converts an optional `origin_node` string (typically 32-hex node UUID) into a 16-byte tie-breaker key.
pub fn origin_node_to_bytes(origin_node: Option<&str>) -> [u8; 16] {
    let Some(raw) = origin_node.map(str::trim).filter(|s| !s.is_empty()) else {
        return [0u8; 16];
    };
    if let Ok(decoded) = hex::decode(raw)
        && decoded.len() == 16
    {
        let mut out = [0u8; 16];
        out.copy_from_slice(&decoded);
        return out;
    }
    let digest: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    if out == [0u8; 16] {
        out[0] = 1;
    }
    out
}

pub fn bytes_to_origin_node(node_id: [u8; 16]) -> Option<String> {
    if node_id == [0u8; 16] {
        None
    } else {
        Some(hex::encode(node_id))
    }
}

/// Derives the User Portal session signing key from a shared secret with strict domain separation.
pub fn derive_portal_session_secret(raw_secret: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"megarest-portal-session-v1\0");
    hasher.update(raw_secret);
    hasher.finalize().into()
}

/// Atomically writes `bytes` to `path` via same-directory temp file + `fsync` + `rename` + parent dir sync,
/// preserving existing UNIX mode if present or defaulting to `default_mode` (`0o640`).
pub fn atomic_write_file(path: &Path, bytes: &[u8], default_mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("create parent dir {}: {e}", parent.display()))?;

    #[cfg(unix)]
    let existing_mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o640)
            .filter(|&m| m != 0)
    };

    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{filename}.tmp.{}.{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = existing_mode.unwrap_or(default_mode);
            let _ = f.set_permissions(fs::Permissions::from_mode(mode));
        }
        f.write_all(bytes)
            .map_err(|e| format!("write temp file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp file {}: {e}", tmp_path.display()))?;
        drop(f);
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp_path.display(), path.display()))?;
        sync_dir(parent).map_err(|e| format!("sync dir {}: {e}", parent.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn write_conflict_backup(path: &Path, displaced: &[u8], now_unix: u64) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config.toml");

    for suffix in 0..1024u32 {
        let name = if suffix == 0 {
            format!("{base_name}.conflict-{now_unix}")
        } else {
            format!("{base_name}.conflict-{now_unix}-{suffix}")
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            atomic_write_file(&candidate, displaced, DEFAULT_FILE_MODE)?;
            return Ok(candidate);
        }
    }
    Err(format!(
        "exhausted conflict backup filenames for {}",
        path.display()
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct S3PollState {
    pub config_etag: Option<String>,
    pub ui_users_exists: bool,
    pub ui_users_etag: Option<String>,
}

impl S3PollState {
    pub fn from_initial(
        config_snap: &ConfigDocSnapshot,
        ui_users_snap: Option<&ConfigDocSnapshot>,
    ) -> Self {
        Self {
            config_etag: config_snap.etag.clone(),
            ui_users_exists: ui_users_snap.is_some(),
            ui_users_etag: ui_users_snap.and_then(|s| s.etag.clone()),
        }
    }
}

enum ConfigStoreBackend {
    Local {
        auth_config_path: PathBuf,
        ui_users_path: PathBuf,
        peer_state: Option<Arc<PeerStateStore>>,
    },
    S3 {
        store: Arc<dyn ObjectStore>,
        prefix: String,
        bucket_display: String,
        poll_interval: Duration,
    },
}

/// Unified async configuration backend for `config.toml`, `ui-users.toml`, and `ui-session.secret`.
pub struct ConfigStore {
    backend: ConfigStoreBackend,
    validator: ConfigValidator,
    write_lock: Mutex<()>,
    peer_replicator: OnceLock<Weak<PeerReplicationEngine>>,
    reloader: OnceLock<Weak<Reloader>>,
}

impl ConfigStore {
    pub fn local(
        auth_config_path: PathBuf,
        ui_users_path: PathBuf,
        validator: ConfigValidator,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend: ConfigStoreBackend::Local {
                auth_config_path,
                ui_users_path,
                peer_state: None,
            },
            validator,
            write_lock: Mutex::new(()),
            peer_replicator: OnceLock::new(),
            reloader: OnceLock::new(),
        })
    }

    pub fn local_with_peer(
        auth_config_path: PathBuf,
        ui_users_path: PathBuf,
        peer_state: Arc<PeerStateStore>,
        validator: ConfigValidator,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend: ConfigStoreBackend::Local {
                auth_config_path,
                ui_users_path,
                peer_state: Some(peer_state),
            },
            validator,
            write_lock: Mutex::new(()),
            peer_replicator: OnceLock::new(),
            reloader: OnceLock::new(),
        })
    }

    pub fn s3_from_config(
        s3_cfg: &ConfigS3Config,
        validator: ConfigValidator,
    ) -> Result<Arc<Self>, ConfigStoreError> {
        let store = build_s3_object_store(
            &s3_cfg.endpoint,
            &s3_cfg.bucket,
            &s3_cfg.access_key,
            &s3_cfg.secret_key,
            &s3_cfg.region,
            s3_cfg.use_ssl,
            s3_cfg.path_style,
            s3_cfg.ca_file.as_deref(),
        )
        .map_err(|e| ConfigStoreError::S3(e.to_string()))?;

        Ok(Self::s3_from_object_store(
            store,
            s3_cfg.prefix.clone(),
            s3_cfg.bucket.clone(),
            s3_cfg.poll_interval,
            validator,
        ))
    }

    pub fn s3_from_object_store(
        store: Arc<dyn ObjectStore>,
        prefix: String,
        bucket_display: String,
        poll_interval: Duration,
        validator: ConfigValidator,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend: ConfigStoreBackend::S3 {
                store,
                prefix: prefix.trim_matches('/').to_string(),
                bucket_display,
                poll_interval,
            },
            validator,
            write_lock: Mutex::new(()),
            peer_replicator: OnceLock::new(),
            reloader: OnceLock::new(),
        })
    }

    pub fn attach_peer_replicator(&self, repl: &Arc<PeerReplicationEngine>) {
        let _ = self.peer_replicator.set(Arc::downgrade(repl));
    }

    pub fn attach_reloader(&self, reloader: &Arc<Reloader>) {
        let _ = self.reloader.set(Arc::downgrade(reloader));
    }

    pub fn backend_kind(&self) -> ConfigBackendKind {
        match &self.backend {
            ConfigStoreBackend::Local {
                peer_state: Some(_),
                ..
            } => ConfigBackendKind::Quic,
            ConfigStoreBackend::Local {
                peer_state: None, ..
            } => ConfigBackendKind::Local,
            ConfigStoreBackend::S3 { .. } => ConfigBackendKind::S3,
        }
    }

    #[inline]
    pub fn is_s3(&self) -> bool {
        matches!(self.backend, ConfigStoreBackend::S3 { .. })
    }

    /// Returns `true` when running in QUIC peer mode with only `sync_config = "pull"` peers
    /// (zero `"push"` or `"bidirectional"` peers), blocking local config edits.
    pub fn is_read_only(&self) -> bool {
        if self.backend_kind() != ConfigBackendKind::Quic {
            return false;
        }
        let peers_snap = self.validator.peers_config.load();
        (**peers_snap)
            .as_ref()
            .is_some_and(PeersConfig::is_config_read_only)
    }

    fn ensure_writable(&self) -> Result<(), ConfigStoreError> {
        if self.is_read_only() {
            return Err(ConfigStoreError::ReadOnly(
                "configuration is managed by upstream peer(s) (sync_config = \"pull\")".into(),
            ));
        }
        Ok(())
    }

    pub fn s3_poll_interval(&self) -> Duration {
        match &self.backend {
            ConfigStoreBackend::S3 { poll_interval, .. } => *poll_interval,
            ConfigStoreBackend::Local { .. } => Duration::ZERO,
        }
    }

    pub fn validator(&self) -> &ConfigValidator {
        &self.validator
    }

    pub fn local_path(&self, target: ConfigTarget) -> Option<&Path> {
        match &self.backend {
            ConfigStoreBackend::Local {
                auth_config_path,
                ui_users_path,
                ..
            } => Some(match target {
                ConfigTarget::Config => auth_config_path.as_path(),
                ConfigTarget::UiUsers => ui_users_path.as_path(),
            }),
            ConfigStoreBackend::S3 { .. } => None,
        }
    }

    pub fn peer_state(&self) -> Option<&Arc<PeerStateStore>> {
        match &self.backend {
            ConfigStoreBackend::Local { peer_state, .. } => peer_state.as_ref(),
            ConfigStoreBackend::S3 { .. } => None,
        }
    }

    pub fn target_display(&self, target: ConfigTarget) -> String {
        match &self.backend {
            ConfigStoreBackend::Local {
                auth_config_path,
                ui_users_path,
                ..
            } => match target {
                ConfigTarget::Config => auth_config_path.display().to_string(),
                ConfigTarget::UiUsers => ui_users_path.display().to_string(),
            },
            ConfigStoreBackend::S3 {
                prefix,
                bucket_display,
                ..
            } => {
                if prefix.is_empty() {
                    format!("s3://{bucket_display}/{}", target.filename())
                } else {
                    format!("s3://{bucket_display}/{prefix}/{}", target.filename())
                }
            }
        }
    }

    pub fn session_secret_display(&self) -> String {
        match &self.backend {
            ConfigStoreBackend::Local { .. } => "local process memory / env".to_string(),
            ConfigStoreBackend::S3 {
                prefix,
                bucket_display,
                ..
            } => {
                if prefix.is_empty() {
                    format!("s3://{bucket_display}/ui-session.secret")
                } else {
                    format!("s3://{bucket_display}/{prefix}/ui-session.secret")
                }
            }
        }
    }

    pub fn compile_auth_from_str(&self, toml_text: &str) -> Result<CompiledAuth, ConfigStoreError> {
        self.validator
            .validate_and_compile_auth(toml_text)
            .map(|(_, compiled)| compiled)
    }

    fn s3_object_path(&self, name: &str) -> Result<ObjectPath, ConfigStoreError> {
        let ConfigStoreBackend::S3 { prefix, .. } = &self.backend else {
            return Err(ConfigStoreError::NotSupported(
                "not an S3 config store".to_string(),
            ));
        };
        let raw = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        ObjectPath::parse(raw).map_err(|e| ConfigStoreError::S3(format!("bad S3 path: {e}")))
    }

    pub async fn load(&self, target: ConfigTarget) -> Result<ConfigDocSnapshot, ConfigStoreError> {
        match &self.backend {
            ConfigStoreBackend::Local { .. } => {
                let path = self.local_path(target).unwrap().to_path_buf();
                let raw_toml = tokio::task::spawn_blocking(move || match fs::read_to_string(&path) {
                    Ok(s) => Ok(s),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        Err(ConfigStoreError::NotFound(path.display().to_string()))
                    }
                    Err(e) => Err(ConfigStoreError::Io(format!("read {}: {e}", path.display()))),
                })
                .await
                .map_err(|e| ConfigStoreError::Io(format!("read task panicked: {e}")))??;

                Ok(snapshot_from_raw(target, raw_toml, None))
            }
            ConfigStoreBackend::S3 { store, .. } => {
                let obj_path = self.s3_object_path(target.filename())?;
                let res = store.get(&obj_path).await.map_err(|e| match e {
                    object_store::Error::NotFound { .. } => {
                        ConfigStoreError::NotFound(self.target_display(target))
                    }
                    other => ConfigStoreError::S3(format!("get {obj_path}: {other}")),
                })?;
                let etag = res.meta.e_tag.clone();
                let raw_bytes = res
                    .bytes()
                    .await
                    .map_err(|e| ConfigStoreError::S3(format!("read {obj_path}: {e}")))?;
                let raw_toml = String::from_utf8(raw_bytes.to_vec()).map_err(|_| {
                    ConfigStoreError::Validation(format!("{obj_path} is not valid UTF-8"))
                })?;
                Ok(snapshot_from_raw(target, raw_toml, etag))
            }
        }
    }

    pub async fn head(&self, target: ConfigTarget) -> Result<ConfigHeadMeta, ConfigStoreError> {
        match &self.backend {
            ConfigStoreBackend::Local { .. } => {
                let path = self.local_path(target).unwrap().to_path_buf();
                tokio::task::spawn_blocking(move || match fs::metadata(&path) {
                    Ok(m) => Ok(ConfigHeadMeta {
                        exists: m.is_file(),
                        etag: None,
                    }),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ConfigHeadMeta {
                        exists: false,
                        etag: None,
                    }),
                    Err(e) => Err(ConfigStoreError::Io(format!("stat {}: {e}", path.display()))),
                })
                .await
                .map_err(|e| ConfigStoreError::Io(format!("head task panicked: {e}")))?
            }
            ConfigStoreBackend::S3 { store, .. } => {
                let obj_path = self.s3_object_path(target.filename())?;
                match store.head(&obj_path).await {
                    Ok(meta) => Ok(ConfigHeadMeta {
                        exists: true,
                        etag: meta.e_tag,
                    }),
                    Err(object_store::Error::NotFound { .. }) => Ok(ConfigHeadMeta {
                        exists: false,
                        etag: None,
                    }),
                    Err(e) => Err(ConfigStoreError::S3(format!("head {obj_path}: {e}"))),
                }
            }
        }
    }

    /// Probes S3 config-store reachability (`HEAD config.toml`) for stateless zero-disk health checks.
    pub async fn health_probe(&self) -> Result<(), ConfigStoreError> {
        match &self.backend {
            ConfigStoreBackend::Local { .. } => Ok(()),
            ConfigStoreBackend::S3 { store, .. } => {
                let obj_path = self.s3_object_path(ConfigTarget::Config.filename())?;
                store
                    .head(&obj_path)
                    .await
                    .map(|_| ())
                    .map_err(|e| ConfigStoreError::S3(format!("head {obj_path}: {e}")))
            }
        }
    }

    /// Loads or atomically initializes `s3://{bucket}/{prefix}/ui-session.secret` via `PutMode::Create`.
    pub async fn ensure_shared_ui_session_secret(&self) -> Result<Option<Vec<u8>>, ConfigStoreError> {
        let ConfigStoreBackend::S3 { store, .. } = &self.backend else {
            return Ok(None);
        };
        let obj_path = self.s3_object_path("ui-session.secret")?;

        match store.get(&obj_path).await {
            Ok(res) => {
                let bytes = res
                    .bytes()
                    .await
                    .map_err(|e| ConfigStoreError::S3(format!("read {obj_path}: {e}")))?;
                let trimmed = trim_secret_bytes(&bytes);
                if trimmed.is_empty() {
                    return Err(ConfigStoreError::S3(format!("{obj_path} is empty")));
                }
                return Ok(Some(trimmed));
            }
            Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => return Err(ConfigStoreError::S3(format!("get {obj_path}: {e}"))),
        }

        let mut raw = [0u8; 32];
        rand::rng().fill_bytes(&mut raw);
        let encoded = hex::encode(raw).into_bytes();

        match store
            .put_opts(
                &obj_path,
                PutPayload::from(Bytes::from(encoded.clone())),
                PutOptions::from(PutMode::Create),
            )
            .await
        {
            Ok(_) => {
                tracing::info!(
                    secret = %self.session_secret_display(),
                    "initialized shared S3 UI session secret"
                );
                Ok(Some(encoded))
            }
            Err(object_store::Error::AlreadyExists { .. } | object_store::Error::Precondition { .. }) => {
                let res = store
                    .get(&obj_path)
                    .await
                    .map_err(|e| ConfigStoreError::S3(format!("get {obj_path}: {e}")))?;
                let bytes = res
                    .bytes()
                    .await
                    .map_err(|e| ConfigStoreError::S3(format!("read {obj_path}: {e}")))?;
                let trimmed = trim_secret_bytes(&bytes);
                if trimmed.is_empty() {
                    return Err(ConfigStoreError::S3(format!("{obj_path} is empty")));
                }
                Ok(Some(trimmed))
            }
            Err(e) => Err(ConfigStoreError::S3(format!("create {obj_path}: {e}"))),
        }
    }

    /// Validates, persists (atomically or via S3 `If-Match` CAS), reloads local state, and pushes over QUIC.
    pub async fn save_raw_cas(
        &self,
        target: ConfigTarget,
        raw_toml: String,
        expected_etag: Option<&str>,
    ) -> Result<ConfigWriteResult, ConfigStoreError> {
        self.save_raw_cas_inner(target, raw_toml, expected_etag, None)
            .await
    }

    async fn save_raw_cas_inner(
        &self,
        target: ConfigTarget,
        raw_toml: String,
        expected_etag: Option<&str>,
        expected_local_sha: Option<[u8; 32]>,
    ) -> Result<ConfigWriteResult, ConfigStoreError> {
        self.ensure_writable()?;
        let validator = self.validator.clone();
        let text_for_val = raw_toml.clone();
        tokio::task::spawn_blocking(move || match target {
            ConfigTarget::Config => validator.validate_and_compile_auth(&text_for_val).map(|_| ()),
            ConfigTarget::UiUsers => validator.validate_and_parse_ui_users(&text_for_val).map(|_| ()),
        })
        .await
        .map_err(|e| ConfigStoreError::Io(format!("validation task panicked: {e}")))??;

        let new_sha = sha256_bytes(raw_toml.as_bytes());
        let parsed_meta = extract_meta(target, &raw_toml);

        let (snapshot, prev_sha_opt) = {
            let _guard = self.write_lock.lock().await;
            match &self.backend {
                ConfigStoreBackend::Local { peer_state, .. } => {
                    let path = self.local_path(target).unwrap().to_path_buf();
                    let display = self.target_display(target);
                    let bytes = raw_toml.as_bytes().to_vec();
                    let prev_sha = tokio::task::spawn_blocking(
                        move || -> Result<[u8; 32], ConfigStoreError> {
                            let prev = match fs::read(&path) {
                                Ok(existing) => sha256_bytes(&existing),
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => [0u8; 32],
                                Err(e) => {
                                    return Err(ConfigStoreError::Io(format!(
                                        "read {}: {e}",
                                        path.display()
                                    )));
                                }
                            };
                            if let Some(exp_sha) = expected_local_sha
                                && prev != exp_sha
                            {
                                return Err(ConfigStoreError::PreconditionFailed(display));
                            }
                            atomic_write_file(&path, &bytes, DEFAULT_FILE_MODE)
                                .map_err(ConfigStoreError::Io)?;
                            Ok(prev)
                        },
                    )
                    .await
                    .map_err(|e| ConfigStoreError::Io(format!("write task panicked: {e}")))??;

                    if let Some(ps) = peer_state {
                        update_peer_meta_local_write(ps, target, &parsed_meta, prev_sha, new_sha)?;
                    }

                    let snap = ConfigDocSnapshot {
                        target,
                        raw_toml,
                        sha256: new_sha,
                        etag: None,
                        meta: parsed_meta,
                    };
                    (snap, Some(prev_sha))
                }
                ConfigStoreBackend::S3 { store, .. } => {
                    let obj_path = self.s3_object_path(target.filename())?;
                    let mode = match expected_etag {
                        Some(etag) => PutMode::Update(UpdateVersion {
                            e_tag: Some(etag.to_string()),
                            version: None,
                        }),
                        None => PutMode::Create,
                    };
                    let opts = PutOptions::from(mode);
                    let payload = PutPayload::from(Bytes::from(raw_toml.clone().into_bytes()));
                    match store.put_opts(&obj_path, payload, opts).await {
                        Ok(put_res) => {
                            telemetry::record_config_store_sync("s3", "ok");
                            let snap = ConfigDocSnapshot {
                                target,
                                raw_toml,
                                sha256: new_sha,
                                etag: put_res.e_tag,
                                meta: parsed_meta,
                            };
                            (snap, None)
                        }
                        Err(
                            object_store::Error::Precondition { .. }
                            | object_store::Error::AlreadyExists { .. },
                        ) => {
                            telemetry::record_config_store_sync("s3", "conflict");
                            return Err(ConfigStoreError::PreconditionFailed(
                                self.target_display(target),
                            ));
                        }
                        Err(e) => {
                            telemetry::record_config_store_sync("s3", "error");
                            return Err(ConfigStoreError::S3(format!("put {obj_path}: {e}")));
                        }
                    }
                }
            }
        };

        self.trigger_reloader(ReloadTrigger::Ui).await;

        let mut peer_pushed = false;
        let mut peer_push_error = None;
        if let Some(prev_sha) = prev_sha_opt {
            if self.peer_state().is_some() {
                if let Some(repl) = self.peer_replicator.get().and_then(Weak::upgrade) {
                    match repl.push_config_target_to_all(target, prev_sha).await {
                        Ok(_) => {
                            peer_pushed = true;
                            telemetry::record_config_store_sync("quic", "ok");
                        }
                        Err(err) => {
                            peer_push_error = Some(err);
                            telemetry::record_config_store_sync("quic", "deferred");
                        }
                    }
                } else {
                    telemetry::record_config_store_sync("local", "ok");
                }
            } else {
                telemetry::record_config_store_sync("local", "ok");
            }
        }

        Ok(ConfigWriteResult {
            snapshot,
            peer_pushed,
            peer_push_error,
        })
    }

    /// Reads `config.toml`, applies `mutate`, bumps `[meta]`, validates, and saves with S3 CAS retry.
    pub async fn update_auth_config<F>(
        &self,
        max_retries: usize,
        mut mutate: F,
    ) -> Result<ConfigWriteResult, ConfigStoreError>
    where
        F: FnMut(&mut AuthConfigFile) -> Result<(), ConfigStoreError>,
    {
        self.ensure_writable()?;
        let attempts = max_retries.saturating_add(1).max(1);
        for attempt in 0..attempts {
            let snap = self.load(ConfigTarget::Config).await?;
            let mut doc =
                AuthConfigFile::parse(&snap.raw_toml).map_err(ConfigStoreError::Validation)?;
            mutate(&mut doc)?;

            let next_meta = self.compute_next_meta(ConfigTarget::Config, doc.meta.as_ref());
            doc.meta = Some(next_meta);
            let serialized = toml::to_string_pretty(&doc)
                .map_err(|e| ConfigStoreError::Validation(format!("serialize config.toml: {e}")))?;

            match self
                .save_raw_cas_inner(
                    ConfigTarget::Config,
                    serialized,
                    snap.etag.as_deref(),
                    Some(snap.sha256),
                )
                .await
            {
                Ok(res) => return Ok(res),
                Err(ConfigStoreError::PreconditionFailed(_)) if attempt + 1 < attempts => continue,
                Err(err) => return Err(err),
            }
        }
        Err(ConfigStoreError::PreconditionFailed(
            self.target_display(ConfigTarget::Config),
        ))
    }

    /// Reads `ui-users.toml` (creating default if absent), applies `mutate`, bumps `[meta]`, validates,
    /// and saves with S3 CAS retry.
    pub async fn update_ui_users<F>(
        &self,
        max_retries: usize,
        mut mutate: F,
    ) -> Result<ConfigWriteResult, ConfigStoreError>
    where
        F: FnMut(&mut UiUsersFileDoc) -> Result<(), ConfigStoreError>,
    {
        self.ensure_writable()?;
        let attempts = max_retries.saturating_add(1).max(1);
        for attempt in 0..attempts {
            let (mut doc, etag, prev_sha) = match self.load(ConfigTarget::UiUsers).await {
                Ok(snap) => {
                    let parsed = UiUsersFileDoc::parse(&snap.raw_toml)
                        .map_err(ConfigStoreError::Validation)?;
                    (parsed, snap.etag, snap.sha256)
                }
                Err(ConfigStoreError::NotFound(_)) => {
                    (UiUsersFileDoc::default(), None, [0u8; 32])
                }
                Err(err) => return Err(err),
            };
            mutate(&mut doc)?;

            let next_meta = self.compute_next_meta(ConfigTarget::UiUsers, doc.meta.as_ref());
            doc.meta = Some(next_meta);
            let serialized = doc
                .to_toml_pretty()
                .map_err(ConfigStoreError::Validation)?;

            match self
                .save_raw_cas_inner(
                    ConfigTarget::UiUsers,
                    serialized,
                    etag.as_deref(),
                    Some(prev_sha),
                )
                .await
            {
                Ok(res) => return Ok(res),
                Err(ConfigStoreError::PreconditionFailed(_)) if attempt + 1 < attempts => continue,
                Err(err) => return Err(err),
            }
        }
        Err(ConfigStoreError::PreconditionFailed(
            self.target_display(ConfigTarget::UiUsers),
        ))
    }

    fn compute_next_meta(&self, target: ConfigTarget, doc_meta: Option<&ConfigMeta>) -> ConfigMeta {
        let mut base_version = doc_meta.map(|m| m.version).unwrap_or(0);
        if let Some(ps) = self.peer_state() {
            let pm = ps.node_meta();
            base_version = base_version.max(target_version(&pm, target));
        }
        if let Some(repl) = self.peer_replicator.get().and_then(Weak::upgrade) {
            base_version = base_version.max(repl.max_known_peer_config_version(target));
        }
        let origin_node = self
            .peer_state()
            .map(|ps| hex::encode(ps.node_meta().node_id));

        ConfigMeta {
            version: base_version.saturating_add(1),
            updated_unix: unix_now_secs(),
            origin_node,
        }
    }

    /// Reconciles `.peer-state.redb` config/ui_users metadata on daemon startup when disk files
    /// already exist (e.g. edited offline while stopped).
    pub fn sync_startup_peer_meta(
        &self,
        target: ConfigTarget,
        snap: Option<&ConfigDocSnapshot>,
    ) -> Result<(), ConfigStoreError> {
        let Some(ps) = self.peer_state() else {
            return Ok(());
        };
        let Some(snap) = snap else {
            return Ok(());
        };
        let is_read_only = self.is_read_only();
        let cur_meta = ps.node_meta();
        let cur_sha = target_sha256(&cur_meta, target);
        let stale_ro_self_bump = is_read_only
            && snap.meta.version == 0
            && target_version(&cur_meta, target) > 0
            && target_origin_node(&cur_meta, target) == cur_meta.node_id;
        if !stale_ro_self_bump
            && cur_sha == snap.sha256
            && cur_sha != [0u8; 32]
            && target_recent_sha256s(&cur_meta, target).contains(&cur_sha)
        {
            return Ok(());
        }
        let now = unix_now_secs();
        ps.update_node_meta(|meta| {
            let cur_sha = target_sha256(meta, target);
            let stale_self = is_read_only
                && snap.meta.version == 0
                && target_version(meta, target) > 0
                && target_origin_node(meta, target) == meta.node_id;
            if !stale_self && cur_sha == snap.sha256 && cur_sha != [0u8; 32] {
                push_recent_sha256(target_recent_sha256s_mut(meta, target), cur_sha);
                return Ok(());
            }
            if cur_sha == [0u8; 32] || is_read_only {
                set_target_fields(
                    meta,
                    target,
                    snap.meta.version,
                    snap.meta.updated_unix,
                    origin_node_to_bytes(snap.meta.origin_node.as_deref()),
                    snap.sha256,
                );
            } else if snap.meta.version > target_version(meta, target) {
                let origin = match snap.meta.origin_node.as_deref() {
                    Some(s) => origin_node_to_bytes(Some(s)),
                    None => meta.node_id,
                };
                set_target_fields(
                    meta,
                    target,
                    snap.meta.version,
                    if snap.meta.updated_unix > 0 {
                        snap.meta.updated_unix
                    } else {
                        now
                    },
                    origin,
                    snap.sha256,
                );
            } else {
                let next_ver = target_version(meta, target).saturating_add(1);
                let origin = meta.node_id;
                set_target_fields(meta, target, next_ver, now, origin, snap.sha256);
            }
            let recent = target_recent_sha256s_mut(meta, target);
            push_recent_sha256(recent, cur_sha);
            push_recent_sha256(recent, snap.sha256);
            Ok(())
        })
        .map_err(|e| ConfigStoreError::Io(e.to_string()))?;
        Ok(())
    }

    /// Updates `.peer-state.redb` and fans out over QUIC if a manual `SIGHUP`/disk reload modified `target`.
    pub async fn record_manual_reload_and_push(
        &self,
        target: ConfigTarget,
        snap: &ConfigDocSnapshot,
    ) {
        if self.is_read_only() {
            return;
        }
        let Some(ps) = self.peer_state() else {
            return;
        };
        let prev_sha = target_sha256(&ps.node_meta(), target);
        if prev_sha == snap.sha256 && prev_sha != [0u8; 32] {
            return;
        }
        if self.sync_startup_peer_meta(target, Some(snap)).is_err() {
            return;
        }
        if let Some(repl) = self.peer_replicator.get().and_then(Weak::upgrade) {
            match repl.push_config_target_to_all(target, prev_sha).await {
                Ok(_) => telemetry::record_config_store_sync("quic", "ok"),
                Err(_) => telemetry::record_config_store_sync("quic", "deferred"),
            }
        }
    }

    /// Applies an inbound QUIC `PeerOp::ConfigPush` payload after trust-role and full TOML
    /// validation, enforcing ancestor-aware fast-forwarding, superseded-ancestor suppression,
    /// and deterministic LWW conflict resolution.
    ///
    /// Returns `(response, should_forward)`, where `should_forward` is `true` only when the
    /// local file was updated to the incoming bytes so the caller gossips to other eligible peers.
    pub async fn apply_remote_push(
        &self,
        sender_peer_name: &str,
        sender_node_id: [u8; 16],
        req: &ConfigPushRequest,
        raw_bytes: &[u8],
    ) -> (ConfigPushResponse, bool) {
        let target_opt = ConfigTarget::from_str_name(&req.target);

        let peers_snap = self.validator.peers_config.load();
        let can_accept = (**peers_snap)
            .as_ref()
            .is_some_and(|p| p.can_accept_config_push(sender_peer_name));
        drop(peers_snap);
        if !can_accept {
            let (cur_ver, cur_sha) = match (self.peer_state(), target_opt) {
                (Some(ps), Some(t)) => {
                    let m = ps.node_meta();
                    (target_version(&m, t), target_sha256(&m, t))
                }
                _ => (0, [0u8; 32]),
            };
            telemetry::record_config_store_sync("quic", "forbidden");
            return (
                rejected_push_resp(
                    "config_sync_forbidden",
                    format!(
                        "peer {sender_peer_name:?} is not authorized to push config to this node"
                    ),
                    cur_ver,
                    cur_sha,
                ),
                false,
            );
        }

        let Some(target) = target_opt else {
            return (
                rejected_push_resp(
                    "invalid_target",
                    format!("unknown config target {:?}", req.target),
                    0,
                    [0; 32],
                ),
                false,
            );
        };
        let Some(ps) = self.peer_state() else {
            return (
                rejected_push_resp(
                    "not_supported",
                    "ConfigPush requires local QUIC peer state".to_string(),
                    0,
                    [0; 32],
                ),
                false,
            );
        };
        let Some(local_path) = self.local_path(target).map(Path::to_path_buf) else {
            return (
                rejected_push_resp(
                    "not_supported",
                    "ConfigPush requires local path".to_string(),
                    0,
                    [0; 32],
                ),
                false,
            );
        };

        let cur_meta = ps.node_meta();
        let cur_ver = target_version(&cur_meta, target);
        let cur_sha = target_sha256(&cur_meta, target);

        if raw_bytes.len() > MAX_CONFIG_PUSH_TOML_BYTES {
            return (
                rejected_push_resp(
                    "payload_too_large",
                    format!(
                        "config payload {} bytes exceeds {} byte limit",
                        raw_bytes.len(),
                        MAX_CONFIG_PUSH_TOML_BYTES
                    ),
                    cur_ver,
                    cur_sha,
                ),
                false,
            );
        }

        let computed_sha = sha256_bytes(raw_bytes);
        if computed_sha != req.payload_sha256 {
            return (
                rejected_push_resp(
                    "checksum_mismatch",
                    "payload SHA-256 mismatch".to_string(),
                    cur_ver,
                    cur_sha,
                ),
                false,
            );
        }

        let payload_toml = match std::str::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(_) => {
                telemetry::record_config_store_sync("quic", "validation_rejected");
                return (
                    rejected_push_resp(
                        "invalid_config",
                        "config payload is not valid UTF-8".to_string(),
                        cur_ver,
                        cur_sha,
                    ),
                    false,
                );
            }
        };

        // Validate TOML and compile completely BEFORE touching disk or .peer-state.redb.
        let validator = self.validator.clone();
        let toml_for_val = payload_toml.to_string();
        let val_join = tokio::task::spawn_blocking(move || match target {
            ConfigTarget::Config => validator.validate_and_compile_auth(&toml_for_val).map(|_| ()),
            ConfigTarget::UiUsers => validator.validate_and_parse_ui_users(&toml_for_val).map(|_| ()),
        })
        .await;

        let val_res = match val_join {
            Ok(r) => r,
            Err(e) => {
                return (
                    rejected_push_resp(
                        "io_error",
                        format!("validation task panicked: {e}"),
                        cur_ver,
                        cur_sha,
                    ),
                    false,
                );
            }
        };

        if let Err(err) = val_res {
            telemetry::record_config_store_sync("quic", "validation_rejected");
            return (
                rejected_push_resp("invalid_config", err.to_string(), cur_ver, cur_sha),
                false,
            );
        }

        let incoming_tuple = ConfigVersionTuple {
            version: req.version,
            updated_unix: req.updated_unix,
            origin_node: req.origin_node,
        };
        let now_unix = unix_now_secs();
        let req_bytes = raw_bytes.to_vec();
        let payload_sha = req.payload_sha256;
        let prev_sha = req.prev_sha256;
        let base_sha = req.base_sha256;

        enum ApplyPlan {
            AlreadyCurrent {
                version: u64,
                sha: [u8; 32],
            },
            AlreadySuperseded {
                version: u64,
                sha: [u8; 32],
            },
            Applied {
                conflict: bool,
                version: u64,
                sha: [u8; 32],
                conflict_path: Option<PathBuf>,
            },
            RejectedConflictLocalWins {
                version: u64,
                sha: [u8; 32],
                conflict_path: Option<PathBuf>,
            },
        }

        let plan_res: Result<ApplyPlan, String> = async {
            let _guard = self.write_lock.lock().await;
            let meta_snap = ps.node_meta();
            let local_node_id = meta_snap.node_id;
            let peer_synced_sha = ps
                .get_peer_config_sync(sender_node_id)
                .map_err(|e| e.to_string())?
                .map(|s| target_peer_synced_sha(&s, target))
                .unwrap_or([0u8; 32]);
            let local_path_rw = local_path.clone();

            let disk_state =
                tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, String> {
                    match fs::read(&local_path_rw) {
                        Ok(b) => Ok(Some(b)),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                        Err(e) => Err(format!("read {}: {e}", local_path_rw.display())),
                    }
                })
                .await
                .map_err(|e| format!("read task panicked: {e}"))??;

            match disk_state {
                None => {
                    let write_path = local_path.clone();
                    let write_bytes = req_bytes.clone();
                    tokio::task::spawn_blocking(move || {
                        atomic_write_file(&write_path, &write_bytes, DEFAULT_FILE_MODE)
                    })
                    .await
                    .map_err(|e| format!("write task panicked: {e}"))??;

                    ps.update_node_meta(|m| {
                        set_target_fields(
                            m,
                            target,
                            req.version,
                            req.updated_unix,
                            req.origin_node,
                            payload_sha,
                        );
                        let recent = target_recent_sha256s_mut(m, target);
                        merge_recent_sha256s(recent, &req.recent_sha256s);
                        push_recent_sha256(recent, payload_sha);
                        Ok(())
                    })
                    .map_err(|e| e.to_string())?;
                    update_peer_config_sync(ps, sender_node_id, target, payload_sha, now_unix)?;

                    Ok(ApplyPlan::Applied {
                        conflict: false,
                        version: req.version,
                        sha: payload_sha,
                        conflict_path: None,
                    })
                }
                Some(local_bytes) => {
                    let local_sha = sha256_bytes(&local_bytes);
                    if local_sha == payload_sha {
                        let needs_meta_update = target_version(&meta_snap, target) < req.version
                            || !target_recent_sha256s(&meta_snap, target).contains(&payload_sha);
                        if needs_meta_update {
                            ps.update_node_meta(|m| {
                                if target_version(m, target) < req.version {
                                    set_target_fields(
                                        m,
                                        target,
                                        req.version,
                                        req.updated_unix,
                                        req.origin_node,
                                        payload_sha,
                                    );
                                }
                                push_recent_sha256(
                                    target_recent_sha256s_mut(m, target),
                                    payload_sha,
                                );
                                Ok(())
                            })
                            .map_err(|e| e.to_string())?;
                        }
                        update_peer_config_sync(
                            ps,
                            sender_node_id,
                            target,
                            payload_sha,
                            now_unix,
                        )?;
                        let updated_m = ps.node_meta();
                        Ok(ApplyPlan::AlreadyCurrent {
                            version: target_version(&updated_m, target),
                            sha: local_sha,
                        })
                    } else if !(self.is_read_only()
                        && (target_version(&meta_snap, target) == 0
                            || target_origin_node(&meta_snap, target) == local_node_id
                            || target_origin_node(&meta_snap, target) == [0u8; 16]))
                        && target_recent_sha256s(&meta_snap, target).contains(&payload_sha)
                    {
                        // Delayed hop carrying a SHA we already applied and moved past:
                        // record what the sender currently holds (NOT local_sha) and suppress conflict.
                        update_peer_config_sync(
                            ps,
                            sender_node_id,
                            target,
                            payload_sha,
                            now_unix,
                        )?;
                        Ok(ApplyPlan::AlreadySuperseded {
                            version: target_version(&meta_snap, target),
                            sha: local_sha,
                        })
                    } else {
                        // A pull-only follower cannot diverge locally, so adopting an authorized
                        // upstream push is always a clean fast-forward even on initial bootstrap.
                        let is_clean_fast_forward = self.is_read_only()
                            || local_sha == prev_sha
                            || (base_sha != [0u8; 32] && local_sha == base_sha)
                            || (peer_synced_sha != [0u8; 32] && local_sha == peer_synced_sha)
                            || req.recent_sha256s.contains(&local_sha);

                        let local_text = std::str::from_utf8(&local_bytes).unwrap_or("");
                        let local_doc_meta = extract_meta(target, local_text);
                        let local_tuple =
                            if target_version(&meta_snap, target) > local_doc_meta.version {
                                ConfigVersionTuple {
                                    version: target_version(&meta_snap, target),
                                    updated_unix: target_updated_unix(&meta_snap, target),
                                    origin_node: target_origin_node(&meta_snap, target),
                                }
                            } else {
                                let doc_origin =
                                    origin_node_to_bytes(local_doc_meta.origin_node.as_deref());
                                let fallback_origin = if doc_origin == [0u8; 16] {
                                    target_origin_node(&meta_snap, target)
                                } else {
                                    doc_origin
                                };
                                ConfigVersionTuple {
                                    version: local_doc_meta.version,
                                    updated_unix: local_doc_meta.updated_unix,
                                    origin_node: fallback_origin,
                                }
                            };

                        let incoming_wins = is_clean_fast_forward
                            || incoming_tuple > local_tuple
                            || (incoming_tuple == local_tuple && sender_node_id > local_node_id);

                        if incoming_wins {
                            let is_conflict = !is_clean_fast_forward;
                            let write_path = local_path.clone();
                            let write_bytes = req_bytes.clone();
                            let displaced_bytes = local_bytes;
                            let backup_path = tokio::task::spawn_blocking(move || {
                                let conflict_path = if is_conflict {
                                    Some(write_conflict_backup(
                                        &write_path,
                                        &displaced_bytes,
                                        now_unix,
                                    )?)
                                } else {
                                    None
                                };
                                atomic_write_file(&write_path, &write_bytes, DEFAULT_FILE_MODE)?;
                                Ok::<Option<PathBuf>, String>(conflict_path)
                            })
                            .await
                            .map_err(|e| format!("write task panicked: {e}"))??;

                            ps.update_node_meta(|m| {
                                set_target_fields(
                                    m,
                                    target,
                                    req.version,
                                    req.updated_unix,
                                    req.origin_node,
                                    payload_sha,
                                );
                                let recent = target_recent_sha256s_mut(m, target);
                                merge_recent_sha256s(recent, &req.recent_sha256s);
                                push_recent_sha256(recent, local_sha);
                                push_recent_sha256(recent, payload_sha);
                                if is_conflict {
                                    set_target_conflict(m, target, true);
                                }
                                Ok(())
                            })
                            .map_err(|e| e.to_string())?;
                            update_peer_config_sync(
                                ps,
                                sender_node_id,
                                target,
                                payload_sha,
                                now_unix,
                            )?;

                            Ok(ApplyPlan::Applied {
                                conflict: is_conflict,
                                version: req.version,
                                sha: payload_sha,
                                conflict_path: backup_path,
                            })
                        } else {
                            // Local wins concurrent edit conflict: preserve remote displaced copy and raise conflict flag.
                            // Do not record the losing SHA in recent_*_sha256s or peer_config_sync.
                            let write_path = local_path.clone();
                            let displaced_remote = req_bytes;
                            let backup_path = tokio::task::spawn_blocking(move || {
                                write_conflict_backup(&write_path, &displaced_remote, now_unix)
                            })
                            .await
                            .map_err(|e| format!("conflict task panicked: {e}"))??;

                            ps.update_node_meta(|m| {
                                set_target_conflict(m, target, true);
                                Ok(())
                            })
                            .map_err(|e| e.to_string())?;

                            Ok(ApplyPlan::RejectedConflictLocalWins {
                                version: local_tuple.version,
                                sha: local_sha,
                                conflict_path: Some(backup_path),
                            })
                        }
                    }
                }
            }
        }
        .await;

        let plan = match plan_res {
            Ok(p) => p,
            Err(err) => {
                let latest = ps.node_meta();
                return (
                    rejected_push_resp(
                        "io_error",
                        err,
                        target_version(&latest, target),
                        target_sha256(&latest, target),
                    ),
                    false,
                );
            }
        };

        match plan {
            ApplyPlan::AlreadyCurrent { version, sha } => (
                ConfigPushResponse {
                    ok: true,
                    applied: false,
                    conflict: false,
                    code: None,
                    error: None,
                    current_version: version,
                    current_sha256: sha,
                },
                false,
            ),
            ApplyPlan::AlreadySuperseded { version, sha } => {
                telemetry::record_config_store_sync("quic", "superseded");
                (
                    ConfigPushResponse {
                        ok: true,
                        applied: false,
                        conflict: false,
                        code: Some("already_superseded".to_string()),
                        error: None,
                        current_version: version,
                        current_sha256: sha,
                    },
                    false,
                )
            }
            ApplyPlan::Applied {
                conflict,
                version,
                sha,
                conflict_path,
            } => {
                if conflict {
                    tracing::warn!(
                        target = target.as_str(),
                        backup = ?conflict_path,
                        winner_version = version,
                        sender = %sender_peer_name,
                        "concurrent config edit conflict resolved by LWW; saved displaced file"
                    );
                }
                self.trigger_reloader(ReloadTrigger::Peer).await;
                telemetry::record_config_store_sync(
                    "quic",
                    if conflict { "conflict" } else { "ok" },
                );
                (
                    ConfigPushResponse {
                        ok: true,
                        applied: true,
                        conflict,
                        code: None,
                        error: None,
                        current_version: version,
                        current_sha256: sha,
                    },
                    true,
                )
            }
            ApplyPlan::RejectedConflictLocalWins {
                version,
                sha,
                conflict_path,
            } => {
                tracing::warn!(
                    target = target.as_str(),
                    backup = ?conflict_path,
                    local_version = version,
                    sender = %sender_peer_name,
                    "concurrent config edit conflict detected; local version retained"
                );
                telemetry::record_config_store_sync("quic", "conflict");
                (
                    ConfigPushResponse {
                        ok: false,
                        applied: false,
                        conflict: true,
                        code: Some("conflict_local_newer".to_string()),
                        error: Some(format!(
                            "remote {} v{} lost LWW tie-break against local v{}",
                            target.filename(),
                            req.version,
                            version
                        )),
                        current_version: version,
                        current_sha256: sha,
                    },
                    false,
                )
            }
        }
    }

    async fn trigger_reloader(&self, trigger: ReloadTrigger) {
        if let Some(reloader) = self.reloader.get().and_then(Weak::upgrade) {
            let rec = reloader.reload(trigger).await;
            if !rec.ok {
                tracing::warn!(
                    trigger = trigger.as_str(),
                    error = ?rec.config_result.detail,
                    "reload after config update reported errors"
                );
            }
        }
    }

    /// Performs one S3 `HEAD` ETag poll cycle across `config.toml` and `ui-users.toml`, triggering
    /// `reloader` only when an ETag or existence changes while retaining last valid RAM state on error.
    pub async fn poll_s3_once(
        &self,
        state: &mut S3PollState,
        reloader: &Arc<Reloader>,
    ) -> bool {
        if !self.is_s3() {
            return false;
        }
        let cfg_head = match self.head(ConfigTarget::Config).await {
            Ok(h) => h,
            Err(err) => {
                tracing::warn!(error = %err, "S3 ConfigStore ETag poll failed on config.toml; retaining cached config");
                telemetry::record_config_store_sync("s3", "error");
                return false;
            }
        };
        let ui_head = match self.head(ConfigTarget::UiUsers).await {
            Ok(h) => h,
            Err(err) => {
                tracing::warn!(error = %err, "S3 ConfigStore ETag poll failed on ui-users.toml; retaining cached config");
                telemetry::record_config_store_sync("s3", "error");
                return false;
            }
        };

        let cfg_changed = cfg_head.exists && cfg_head.etag != state.config_etag;
        let ui_changed =
            ui_head.exists != state.ui_users_exists || ui_head.etag != state.ui_users_etag;
        if !cfg_changed && !ui_changed {
            return false;
        }

        let rec = reloader.reload(ReloadTrigger::S3Poll).await;
        if rec.config_result.ok && cfg_head.exists {
            state.config_etag = cfg_head.etag;
        }
        let ui_ok = rec
            .extra_hooks_results
            .iter()
            .filter(|r| r.name == "ui_users")
            .all(|r| r.ok);
        if ui_ok {
            state.ui_users_exists = ui_head.exists;
            state.ui_users_etag = ui_head.etag;
        }
        telemetry::record_config_store_sync("s3", if rec.ok { "ok" } else { "error" });
        true
    }

    /// Spawns the background S3 ETag polling task if running in S3 mode with non-zero poll interval.
    pub fn spawn_s3_poll_loop(
        self: &Arc<Self>,
        initial: S3PollState,
        reloader: Arc<Reloader>,
        cancel: CancellationToken,
    ) -> Option<JoinHandle<()>> {
        if !self.is_s3() {
            return None;
        }
        let poll_interval = self.s3_poll_interval();
        if poll_interval.is_zero() {
            return None;
        }
        let store = Arc::clone(self);
        Some(tokio::spawn(async move {
            let mut state = initial;
            let start = tokio::time::Instant::now() + poll_interval;
            let mut interval = tokio::time::interval_at(start, poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let _ = store.poll_s3_once(&mut state, &reloader).await;
                    }
                }
            }
        }))
    }
}

fn snapshot_from_raw(
    target: ConfigTarget,
    raw_toml: String,
    etag: Option<String>,
) -> ConfigDocSnapshot {
    let sha256 = sha256_bytes(raw_toml.as_bytes());
    let meta = extract_meta(target, &raw_toml);
    ConfigDocSnapshot {
        target,
        raw_toml,
        sha256,
        etag,
        meta,
    }
}

fn extract_meta(target: ConfigTarget, raw_toml: &str) -> ConfigMeta {
    match target {
        ConfigTarget::Config => AuthConfigFile::parse(raw_toml)
            .ok()
            .and_then(|d| d.meta)
            .unwrap_or_default(),
        ConfigTarget::UiUsers => UiUsersFileDoc::parse(raw_toml)
            .ok()
            .and_then(|d| d.meta)
            .unwrap_or_default(),
    }
}

fn trim_secret_bytes(raw: &[u8]) -> Vec<u8> {
    let mut end = raw.len();
    while end > 0 && (raw[end - 1] == b'\n' || raw[end - 1] == b'\r') {
        end -= 1;
    }
    raw[..end].to_vec()
}

fn rejected_push_resp(
    code: &str,
    error: String,
    current_version: u64,
    current_sha256: [u8; 32],
) -> ConfigPushResponse {
    ConfigPushResponse {
        ok: false,
        applied: false,
        conflict: false,
        code: Some(code.to_string()),
        error: Some(error),
        current_version,
        current_sha256,
    }
}

fn target_version(meta: &NodeMeta, target: ConfigTarget) -> u64 {
    match target {
        ConfigTarget::Config => meta.config_version,
        ConfigTarget::UiUsers => meta.ui_users_version,
    }
}

fn target_updated_unix(meta: &NodeMeta, target: ConfigTarget) -> u64 {
    match target {
        ConfigTarget::Config => meta.config_updated_unix,
        ConfigTarget::UiUsers => meta.ui_users_updated_unix,
    }
}

fn target_origin_node(meta: &NodeMeta, target: ConfigTarget) -> [u8; 16] {
    match target {
        ConfigTarget::Config => meta.config_origin_node,
        ConfigTarget::UiUsers => meta.ui_users_origin_node,
    }
}

fn target_sha256(meta: &NodeMeta, target: ConfigTarget) -> [u8; 32] {
    match target {
        ConfigTarget::Config => meta.config_sha256,
        ConfigTarget::UiUsers => meta.ui_users_sha256,
    }
}

fn target_recent_sha256s(meta: &NodeMeta, target: ConfigTarget) -> &[[u8; 32]] {
    match target {
        ConfigTarget::Config => &meta.recent_config_sha256s,
        ConfigTarget::UiUsers => &meta.recent_ui_users_sha256s,
    }
}

fn target_recent_sha256s_mut(meta: &mut NodeMeta, target: ConfigTarget) -> &mut Vec<[u8; 32]> {
    match target {
        ConfigTarget::Config => &mut meta.recent_config_sha256s,
        ConfigTarget::UiUsers => &mut meta.recent_ui_users_sha256s,
    }
}

fn merge_recent_sha256s(dst: &mut Vec<[u8; 32]>, incoming: &[[u8; 32]]) {
    let skip = incoming.len().saturating_sub(RECENT_SHA256_CAP);
    for &sha in &incoming[skip..] {
        push_recent_sha256(dst, sha);
    }
}

fn target_peer_synced_sha(sync: &PeerConfigSync, target: ConfigTarget) -> [u8; 32] {
    match target {
        ConfigTarget::Config => sync.config_synced_sha256,
        ConfigTarget::UiUsers => sync.ui_users_synced_sha256,
    }
}

fn update_peer_config_sync(
    ps: &PeerStateStore,
    sender_node_id: [u8; 16],
    target: ConfigTarget,
    synced_sha: [u8; 32],
    now_unix: u64,
) -> Result<(), String> {
    let mut sync = ps
        .get_peer_config_sync(sender_node_id)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    match target {
        ConfigTarget::Config => sync.config_synced_sha256 = synced_sha,
        ConfigTarget::UiUsers => sync.ui_users_synced_sha256 = synced_sha,
    }
    sync.last_push_unix = now_unix;
    ps.set_peer_config_sync(sender_node_id, &sync)
        .map_err(|e| e.to_string())
}

fn set_target_fields(
    meta: &mut NodeMeta,
    target: ConfigTarget,
    version: u64,
    updated_unix: u64,
    origin_node: [u8; 16],
    sha256: [u8; 32],
) {
    match target {
        ConfigTarget::Config => {
            meta.config_version = version;
            meta.config_updated_unix = updated_unix;
            meta.config_origin_node = origin_node;
            meta.config_sha256 = sha256;
        }
        ConfigTarget::UiUsers => {
            meta.ui_users_version = version;
            meta.ui_users_updated_unix = updated_unix;
            meta.ui_users_origin_node = origin_node;
            meta.ui_users_sha256 = sha256;
        }
    }
}

fn set_target_conflict(meta: &mut NodeMeta, target: ConfigTarget, conflict: bool) {
    match target {
        ConfigTarget::Config => meta.config_conflict = conflict,
        ConfigTarget::UiUsers => meta.ui_users_conflict = conflict,
    }
}

fn update_peer_meta_local_write(
    ps: &PeerStateStore,
    target: ConfigTarget,
    parsed_meta: &ConfigMeta,
    prev_sha: [u8; 32],
    new_sha: [u8; 32],
) -> Result<(), ConfigStoreError> {
    let now = unix_now_secs();
    ps.update_node_meta(|meta| {
        let cur_ver = target_version(meta, target);
        let ver = if parsed_meta.version > cur_ver {
            parsed_meta.version
        } else if cur_ver == 0 && parsed_meta.version == 0 {
            1
        } else {
            cur_ver
        };
        let ts = if parsed_meta.updated_unix > 0 {
            parsed_meta.updated_unix
        } else {
            now
        };
        let origin = parsed_meta
            .origin_node
            .as_deref()
            .map(|s| origin_node_to_bytes(Some(s)))
            .filter(|b| *b != [0u8; 16])
            .unwrap_or(meta.node_id);
        set_target_fields(meta, target, ver, ts, origin, new_sha);
        let recent = target_recent_sha256s_mut(meta, target);
        push_recent_sha256(recent, prev_sha);
        push_recent_sha256(recent, new_sha);
        Ok(())
    })
    .map_err(|e| ConfigStoreError::Io(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicBool;

    use futures::future::BoxFuture;
    use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes as HyperBytes;
    use hyper_util::rt::TokioIo;
    use object_store::memory::InMemory;
    use object_store::{GetOptions, MultipartUpload, PutMultipartOptions};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    use super::*;
    use crate::auth::{AuthStore, RequiredPerm};
    use crate::config::{StorageConfig, UiConfig};
    use crate::http::handlers::AppState;
    use crate::http::spawn_plain_tcp_listener_with_policy;
    use crate::http::telemetry::{HttpTelemetry, ListenerKind, ListenerPolicy};
    use crate::reload::AsyncReloadHookFn;
    use crate::storage::multi_repo::StorageManager;
    use crate::ui::UiHandler;
    use crate::ui::auth::{SESSION_COOKIE_NAME, SessionCheck, UiAuthManager};
    use crate::ui::users::UiUsersStore;

    #[derive(Debug)]
    struct FailSwitchStore {
        inner: Arc<InMemory>,
        fail_all: AtomicBool,
        inject_cas_race_once: AtomicBool,
    }

    impl fmt::Display for FailSwitchStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("FailSwitchStore")
        }
    }

    impl ObjectStore for FailSwitchStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 ObjectPath,
            payload: PutPayload,
            opts: PutOptions,
        ) -> BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            if self.fail_all.load(Ordering::Acquire) {
                return Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "FailSwitchStore",
                        source: "simulated S3 outage".into(),
                    })
                });
            }
            if matches!(opts.mode, PutMode::Update(_))
                && self.inject_cas_race_once.swap(false, Ordering::AcqRel)
            {
                let inner = Arc::clone(&self.inner);
                let loc = location.clone();
                return Box::pin(async move {
                    // Simulate another frontend racing ahead and updating the ETag first!
                    let current = inner.get(&loc).await?.bytes().await?;
                    inner.put(&loc, PutPayload::from(current)).await?;
                    Err(object_store::Error::Precondition {
                        path: loc.to_string(),
                        source: "simulated concurrent ETag change".into(),
                    })
                });
            }
            self.inner.put_opts(location, payload, opts)
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 ObjectPath,
            opts: PutMultipartOptions,
        ) -> BoxFuture<'async_trait, object_store::Result<Box<dyn MultipartUpload>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            if self.fail_all.load(Ordering::Acquire) {
                return Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "FailSwitchStore",
                        source: "simulated S3 outage".into(),
                    })
                });
            }
            self.inner.put_multipart_opts(location, opts)
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 ObjectPath,
            options: GetOptions,
        ) -> BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            if self.fail_all.load(Ordering::Acquire) {
                return Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "FailSwitchStore",
                        source: "simulated S3 outage".into(),
                    })
                });
            }
            self.inner.get_opts(location, options)
        }

        fn delete<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 ObjectPath,
        ) -> BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.delete(location)
        }

        fn list(
            &self,
            prefix: Option<&ObjectPath>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 ObjectPath>,
        ) -> BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }

        fn copy<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 ObjectPath,
            to: &'life2 ObjectPath,
        ) -> BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy(from, to)
        }

        fn copy_if_not_exists<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 ObjectPath,
            to: &'life2 ObjectPath,
        ) -> BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_if_not_exists(from, to)
        }
    }

    async fn http_get(addr: SocketAddr, uri: &str) -> (StatusCode, Bytes) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header("host", addr.to_string())
            .body(Full::<HyperBytes>::new(HyperBytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, body)
    }

    fn make_ui_reload_hook(
        store: Arc<ConfigStore>,
        users: Arc<UiUsersStore>,
    ) -> AsyncReloadHookFn {
        Arc::new(move || {
            let store = Arc::clone(&store);
            let users = Arc::clone(&users);
            Box::pin(async move {
                match store.load(ConfigTarget::UiUsers).await {
                    Ok(snap) => {
                        let count = users.reload_from_str(&snap.raw_toml)?;
                        Ok(format!("loaded {count} UI users"))
                    }
                    Err(ConfigStoreError::NotFound(_)) => {
                        users.replace(UiUsersTable::default());
                        Ok("cleared".to_string())
                    }
                    Err(err) => Err(err.to_string()),
                }
            })
        })
    }

    #[tokio::test]
    async fn local_file_config_store_atomic_0640_meta_bump_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        std::fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");
        let ui_path = dir.path().join("ui-users.toml");

        let h1 = bcrypt::hash("pass-v1", 4).unwrap();
        let initial_cfg = format!(
            "[[users]]\nname = \"alice\"\npassword_hash = \"{h1}\"\n\n[groups.hosts]\n"
        );
        std::fs::write(&cfg_path, &initial_cfg).unwrap();

        let validator = ConfigValidator::new(base_path.clone(), 1024 * 1024, None);
        let cs = ConfigStore::local(cfg_path.clone(), ui_path.clone(), validator);

        let snap = cs.load(ConfigTarget::Config).await.unwrap();
        assert_eq!(snap.sha256, sha256_bytes(initial_cfg.as_bytes()));
        assert!(matches!(
            cs.load(ConfigTarget::UiUsers).await,
            Err(ConfigStoreError::NotFound(_))
        ));

        // Invalid TOML rejected pre-write without modifying disk.
        let err = cs
            .save_raw_cas(ConfigTarget::Config, "unknown_field = true\n".to_string(), None)
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigStoreError::Validation(_)));
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), initial_cfg);

        // Wire Reloader + AuthStore + UiUsersStore
        let compiled = cs.compile_auth_from_str(&snap.raw_toml).unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let storage_cfg = StorageConfig {
            base_path: base_path.clone(),
            min_free_bytes: 0,
            ..StorageConfig::default()
        };
        let storage = Arc::new(StorageManager::open(storage_cfg, CancellationToken::new()).unwrap());
        storage.sync_groups(&auth.snapshot(), false).await.unwrap();
        let reloader = Arc::new(Reloader::with_config_store(
            Arc::clone(&auth),
            Arc::clone(&storage),
            Arc::clone(&cs),
            None,
        ));
        let ui_users = Arc::new(UiUsersStore::default());
        reloader.register_async_hook(
            "ui_users",
            make_ui_reload_hook(Arc::clone(&cs), Arc::clone(&ui_users)),
        );
        cs.attach_reloader(&reloader);

        // Update config.toml and create ui-users.toml via ConfigStore::update_*
        let h2 = bcrypt::hash("pass-v2", 4).unwrap();
        let res_cfg = cs
            .update_auth_config(0, |doc| {
                doc.users[0].password_hash = h2.clone();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(res_cfg.snapshot.meta.version, 1);
        assert!(auth
            .verify_request("hosts", "alice", "pass-v2", RequiredPerm::ReadWrite)
            .await
            .is_ok());

        let uh1 = bcrypt::hash("ui-pw1", 4).unwrap();
        let res_ui = cs
            .update_ui_users(0, |doc| {
                doc.users.push(crate::ui::users::UiUserFileEntry {
                    username: "ops".to_string(),
                    password_hash: uh1.clone(),
                });
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(res_ui.snapshot.meta.version, 1);
        assert_eq!(ui_users.verify("ops", "ui-pw1").await.unwrap().as_deref(), Some("ops"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m_cfg = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            let m_ui = fs::metadata(&ui_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(m_cfg, 0o640);
            assert_eq!(m_ui, 0o640);
        }

        storage.shutdown().await;
    }

    #[tokio::test]
    async fn stateless_s3_multi_frontend_cas_polling_session_secret_and_zero_local_disk() {
        let shared = Arc::new(FailSwitchStore {
            inner: Arc::new(InMemory::new()),
            fail_all: AtomicBool::new(false),
            inject_cas_race_once: AtomicBool::new(false),
        });
        let store_arc: Arc<dyn ObjectStore> = Arc::clone(&shared) as Arc<dyn ObjectStore>;

        let nonexistent_dir_a = tempfile::tempdir().unwrap();
        let nonexistent_base_a = nonexistent_dir_a.path().join("never-created-a");
        let nonexistent_dir_b = tempfile::tempdir().unwrap();
        let nonexistent_base_b = nonexistent_dir_b.path().join("never-created-b");

        let s3_cfg = ConfigS3Config {
            endpoint: "http://127.0.0.1:9000".to_string(),
            bucket: "stateless-bkt".to_string(),
            prefix: "_megarest".to_string(),
            access_key: "ak-stateless".to_string(),
            secret_key: "sk-stateless".to_string(),
            region: "us-east-1".to_string(),
            use_ssl: false,
            path_style: true,
            ca_file: None,
            poll_interval: Duration::from_millis(25),
        };

        let h1 = bcrypt::hash("pass-v1", 4).unwrap();
        let initial_cfg = format!(
            "[default]\nbackend = \"s3\"\n\n[[users]]\nname = \"alice\"\npassword_hash = \"{h1}\"\n\n[groups.cloud]\n"
        );
        let ui_h1 = bcrypt::hash("ui-pw1", 4).unwrap();
        let initial_ui = format!(
            "[[users]]\nusername = \"ops1\"\npassword_hash = \"{ui_h1}\"\n"
        );
        store_arc
            .put(
                &ObjectPath::from("_megarest/config.toml"),
                PutPayload::from(Bytes::from(initial_cfg.clone())),
            )
            .await
            .unwrap();
        store_arc
            .put(
                &ObjectPath::from("_megarest/ui-users.toml"),
                PutPayload::from(Bytes::from(initial_ui)),
            )
            .await
            .unwrap();

        let val_a = ConfigValidator::new(nonexistent_base_a.clone(), 1024 * 1024, Some(s3_cfg.clone()));
        let cs_a = ConfigStore::s3_from_object_store(
            Arc::clone(&store_arc),
            s3_cfg.prefix.clone(),
            s3_cfg.bucket.clone(),
            s3_cfg.poll_interval,
            val_a,
        );
        let val_b = ConfigValidator::new(nonexistent_base_b.clone(), 1024 * 1024, Some(s3_cfg.clone()));
        let cs_b = ConfigStore::s3_from_object_store(
            Arc::clone(&store_arc),
            s3_cfg.prefix.clone(),
            s3_cfg.bucket.clone(),
            s3_cfg.poll_interval,
            val_b,
        );

        let snap_a0 = cs_a.load(ConfigTarget::Config).await.unwrap();
        let snap_b0 = cs_b.load(ConfigTarget::Config).await.unwrap();
        let ui_b0 = cs_b.load(ConfigTarget::UiUsers).await.unwrap();
        let initial_poll_b = S3PollState::from_initial(&snap_b0, Some(&ui_b0));

        // Compile auth with S3 credential inheritance and open stateless StorageManager with zero local disk.
        let compiled_a = cs_a.compile_auth_from_str(&snap_a0.raw_toml).unwrap();
        let compiled_b = cs_b.compile_auth_from_str(&snap_b0.raw_toml).unwrap();
        assert!(compiled_b.is_all_s3());
        match &compiled_b.groups["cloud"].backend {
            crate::auth::EffectiveBackend::S3(s3) => {
                assert_eq!(s3.bucket, "stateless-bkt");
                assert_eq!(s3.prefix, "cloud");
                assert_eq!(s3.access_key, "ak-stateless");
            }
            _ => panic!("expected cloud group to inherit S3 backend"),
        }

        let storage_cfg_a = StorageConfig {
            base_path: nonexistent_base_a.clone(),
            min_free_bytes: 10 * 1024 * 1024,
            s3_stats_refresh_interval: Duration::ZERO,
            ..StorageConfig::default()
        };
        let storage_cfg_b = StorageConfig {
            base_path: nonexistent_base_b.clone(),
            min_free_bytes: 10 * 1024 * 1024,
            s3_stats_refresh_interval: Duration::ZERO,
            ..StorageConfig::default()
        };
        let storage_a =
            Arc::new(StorageManager::open_stateless_s3(storage_cfg_a, CancellationToken::new()).unwrap());
        let storage_b =
            Arc::new(StorageManager::open_stateless_s3(storage_cfg_b, CancellationToken::new()).unwrap());
        assert!(storage_b.is_stateless_s3());
        assert!(!nonexistent_base_a.exists());
        assert!(!nonexistent_base_b.exists());

        // Racing shared ui-session.secret bootstrap converges on one shared secret across frontends.
        let (sec_a_res, sec_b_res) = tokio::join!(
            cs_a.ensure_shared_ui_session_secret(),
            cs_b.ensure_shared_ui_session_secret()
        );
        let sec_a = sec_a_res.unwrap().unwrap();
        let sec_b = sec_b_res.unwrap().unwrap();
        assert_eq!(sec_a, sec_b);

        let auth_a_mgr = UiAuthManager::new(Some(&sec_a), Duration::from_secs(3600));
        let auth_b_mgr = UiAuthManager::new(Some(&sec_b), Duration::from_secs(3600));
        let ui_users_b = Arc::new(UiUsersStore::new(UiUsersTable::parse(&ui_b0.raw_toml).unwrap()));

        // Admin cookie issued by Frontend A authenticates on Frontend B!
        let now_i64 = unix_now_secs() as i64;
        let token = auth_a_mgr.sign_session("ops1", now_i64);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={token}")).unwrap(),
        );
        assert!(matches!(
            auth_b_mgr.verify_session_cookie(&hdrs, now_i64, &ui_users_b.snapshot()),
            SessionCheck::Authenticated(u) if u.username == "ops1"
        ));

        // Portal derived secret uses distinct domain separation prefix so admin/portal keys cannot collide.
        let portal_secret = derive_portal_session_secret(&sec_a);
        let portal_mgr = UiAuthManager::new(Some(&portal_secret), Duration::from_secs(3600));
        let portal_token = portal_mgr.sign_session("ops1", now_i64);
        let mut portal_hdrs = HeaderMap::new();
        portal_hdrs.insert(
            http::header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={portal_token}")).unwrap(),
        );
        assert!(matches!(
            auth_b_mgr.verify_session_cookie(&portal_hdrs, now_i64, &ui_users_b.snapshot()),
            SessionCheck::Unauthenticated { clear_cookie: true }
        ));

        // Wire AuthStore + Reloader + HTTP server on Frontend B
        let auth_b = Arc::new(AuthStore::new(compiled_b, Duration::from_secs(60)));
        let _auth_a = Arc::new(AuthStore::new(compiled_a, Duration::from_secs(60)));
        let reloader_b = Arc::new(Reloader::with_config_store(
            Arc::clone(&auth_b),
            Arc::clone(&storage_b),
            Arc::clone(&cs_b),
            None,
        ));
        reloader_b.register_async_hook(
            "ui_users",
            make_ui_reload_hook(Arc::clone(&cs_b), Arc::clone(&ui_users_b)),
        );
        cs_b.attach_reloader(&reloader_b);

        // Conditional CAS check: Frontend A writes with current ETag, stale ETag fails 412/PreconditionFailed!
        let h2 = bcrypt::hash("pass-v2", 4).unwrap();
        let stale_etag = snap_a0.etag.clone().unwrap();
        let res_good = cs_a
            .update_auth_config(0, |doc| {
                doc.users[0].password_hash = h2.clone();
                Ok(())
            })
            .await
            .unwrap();
        assert_ne!(res_good.snapshot.etag.as_deref(), Some(stale_etag.as_str()));

        let stale_err = cs_a
            .save_raw_cas(ConfigTarget::Config, res_good.snapshot.raw_toml.clone(), Some(&stale_etag))
            .await
            .unwrap_err();
        assert!(matches!(stale_err, ConfigStoreError::PreconditionFailed(_)));

        // CAS retry test: inject a concurrent S3 ETag advance on first PutMode::Update -> retry succeeds cleanly!
        let h3 = bcrypt::hash("pass-v3", 4).unwrap();
        shared.inject_cas_race_once.store(true, Ordering::Release);
        let res_retry = cs_a
            .update_auth_config(2, |doc| {
                doc.users[0].password_hash = h3.clone();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(res_retry.snapshot.meta.version, 2);
        assert!(!shared.inject_cas_race_once.load(Ordering::Acquire));

        // Start Frontend B live S3 ETag poll loop + HTTP server for /healthz + /metrics + UI /status!
        let poll_cancel = CancellationToken::new();
        let poll_handle = cs_b
            .spawn_s3_poll_loop(initial_poll_b, Arc::clone(&reloader_b), poll_cancel.clone())
            .unwrap();

        // Wait for live poll loop on Frontend B to pick up Frontend A's pass-v3 edit!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while auth_b
            .verify_request("cloud", "alice", "pass-v3", RequiredPerm::ReadWrite)
            .await
            .is_err()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for S3 ETag poll hot-reload on Frontend B"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(auth_b
            .verify_request("cloud", "alice", "pass-v1", RequiredPerm::ReadWrite)
            .await
            .is_err());

        // Also update ui-users.toml from Frontend A and wait for live ETag poll on Frontend B!
        let ui_h2 = bcrypt::hash("ui-pw2", 4).unwrap();
        cs_a.update_ui_users(1, |doc| {
            doc.users.push(crate::ui::users::UiUserFileEntry {
                username: "ops2".to_string(),
                password_hash: ui_h2.clone(),
            });
            Ok(())
        })
        .await
        .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while ui_users_b
            .verify("ops2", "ui-pw2")
            .await
            .unwrap()
            .as_deref()
            != Some("ops2")
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for ui-users.toml S3 ETag poll reload on Frontend B"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Start HTTP server on Frontend B with UI enabled to test /healthz and /status?format=json.
        let ui_handler_b = Arc::new(UiHandler::new(
            Arc::clone(&ui_users_b),
            Some(&sec_b),
            Duration::from_secs(3600),
        ));
        let (shut_tx, shut_rx) = watch::channel(false);
        let app_b = Arc::new(
            AppState::new(
                Arc::clone(&storage_b),
                Arc::clone(&auth_b),
                Arc::clone(&reloader_b),
                Arc::new(HttpTelemetry::default()),
                Arc::new(UiConfig {
                    enabled: true,
                    on_main: true,
                    ..UiConfig::default()
                }),
                Vec::new(),
                shut_rx.clone(),
                None,
            )
            .with_ui_router(ui_handler_b),
        );
        let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr_b = tl.local_addr().unwrap();
        let http_handle = spawn_plain_tcp_listener_with_policy(
            tl,
            app_b,
            shut_rx,
            ListenerPolicy::main_storage(ListenerKind::Http, true),
        );

        let (st, _) = http_get(http_addr_b, "/healthz").await;
        assert_eq!(st, StatusCode::OK);

        // Simulated transient S3 outage -> /healthz returns 503 AND poll retains last valid RAM auth + UI users!
        shared.fail_all.store(true, Ordering::Release);
        let (st_outage, _) = http_get(http_addr_b, "/healthz").await;
        assert_eq!(st_outage, StatusCode::SERVICE_UNAVAILABLE);
        let mut temp_poll = S3PollState::default();
        assert!(!cs_b.poll_s3_once(&mut temp_poll, &reloader_b).await);
        assert!(auth_b
            .verify_request("cloud", "alice", "pass-v3", RequiredPerm::ReadWrite)
            .await
            .is_ok());
        assert_eq!(
            ui_users_b.verify("ops2", "ui-pw2").await.unwrap().as_deref(),
            Some("ops2")
        );

        // S3 recovers -> /healthz returns 200 OK again!
        shared.fail_all.store(false, Ordering::Release);
        let (st_recov, _) = http_get(http_addr_b, "/healthz").await;
        assert_eq!(st_recov, StatusCode::OK);

        // Check stateless S3 UI /status?format=json succeeds without probing local disk.
        let stream = TcpStream::connect(http_addr_b).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let ui_req = Request::builder()
            .method(Method::GET)
            .uri("/status?format=json")
            .header("host", http_addr_b.to_string())
            .header(
                http::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={}", auth_b_mgr.sign_session("ops1", unix_now_secs() as i64)),
            )
            .body(Full::<HyperBytes>::new(HyperBytes::new()))
            .unwrap();
        let ui_resp = sender.send_request(ui_req).await.unwrap();
        assert_eq!(ui_resp.status(), StatusCode::OK);
        let ui_json: serde_json::Value =
            serde_json::from_slice(&ui_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(ui_json["healthy"], true);

        // Reload adding a `backend = "local"` group in stateless S3 mode MUST fail closed without creating disk dirs!
        let bad_local_cfg = format!(
            "[default]\nbackend = \"s3\"\n\n[[users]]\nname = \"alice\"\npassword_hash = \"{h3}\"\n\n[groups.cloud]\n\n[groups.localgrp]\nbackend = \"local\"\n"
        );
        store_arc
            .put_opts(
                &ObjectPath::from("_megarest/config.toml"),
                PutPayload::from(Bytes::from(bad_local_cfg)),
                PutOptions::from(PutMode::Overwrite),
            )
            .await
            .unwrap();
        let bad_rec = reloader_b.reload(ReloadTrigger::S3Poll).await;
        assert!(!bad_rec.ok);
        assert!(!bad_rec.config_result.ok);
        assert!(!nonexistent_base_a.exists());
        assert!(!nonexistent_base_b.exists());
        assert!(auth_b
            .verify_request("cloud", "alice", "pass-v3", RequiredPerm::ReadWrite)
            .await
            .is_ok());

        let (st_m, metrics_bytes) = http_get(http_addr_b, "/metrics").await;
        assert_eq!(st_m, StatusCode::OK);
        let metrics_text = std::str::from_utf8(&metrics_bytes).unwrap();
        assert!(metrics_text.contains("megarest_config_store_sync_total"));

        let _ = shut_tx.send(true);
        poll_cancel.cancel();
        let _ = poll_handle.await;
        let _ = http_handle.await;
        storage_a.shutdown().await;
        storage_b.shutdown().await;
    }

    #[tokio::test]
    async fn quic_read_only_gating_trust_roles_ancestor_ff_superseded_and_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        std::fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");
        let ui_path = dir.path().join("ui-users.toml");

        let h1 = bcrypt::hash("pw-v1", 4).unwrap();
        let v1_toml = format!(
            "[meta]\nversion = 1\nupdated_unix = 100\norigin_node = \"{}\"\n\n[[users]]\nname = \"alice\"\npassword_hash = \"{h1}\"\n\n[groups.hosts]\n",
            hex::encode([0xAAu8; 16])
        );
        let v1_sha = sha256_bytes(v1_toml.as_bytes());
        std::fs::write(&cfg_path, &v1_toml).unwrap();

        let pin_a = "11".repeat(32);
        let pin_b = "22".repeat(32);
        let pin_p = "33".repeat(32);
        let peers_pull_only = PeersConfig::from_toml_str(&format!(
            "node_name = \"node-c\"\n\
             [[peers]]\nname = \"node-a\"\ncert_sha256 = \"{pin_a}\"\nsync_config = \"pull\"\n\
             [[peers]]\nname = \"node-b\"\ncert_sha256 = \"{pin_b}\"\nsync_config = \"pull\"\n\
             [[peers]]\nname = \"node-p\"\ncert_sha256 = \"{pin_p}\"\nsync_config = \"push\"\n"
        ))
        .unwrap();
        let peers_read_only = PeersConfig::from_toml_str(&format!(
            "node_name = \"node-c\"\n\
             [[peers]]\nname = \"node-a\"\ncert_sha256 = \"{pin_a}\"\nsync_config = \"pull\"\n"
        ))
        .unwrap();

        let peers_swap = Arc::new(ArcSwap::from_pointee(Some(peers_read_only)));
        let ps = Arc::new(PeerStateStore::init_on_base_path(&base_path).unwrap());
        let validator = ConfigValidator::new(base_path.clone(), 1024 * 1024, None)
            .with_peers_config(Some("node-c".to_string()), Arc::clone(&peers_swap));
        let cs = ConfigStore::local_with_peer(
            cfg_path.clone(),
            ui_path.clone(),
            Arc::clone(&ps),
            validator,
        );

        let snap_v1 = cs.load(ConfigTarget::Config).await.unwrap();
        cs.sync_startup_peer_meta(ConfigTarget::Config, Some(&snap_v1))
            .unwrap();
        assert!(ps.node_meta().recent_config_sha256s.contains(&v1_sha));

        // Follower with only `sync_config = "pull"` rejects all local write entry points.
        assert!(cs.is_read_only());
        assert!(matches!(
            cs.update_auth_config(0, |_| Ok(())).await,
            Err(ConfigStoreError::ReadOnly(_))
        ));
        assert!(matches!(
            cs.update_ui_users(0, |_| Ok(())).await,
            Err(ConfigStoreError::ReadOnly(_))
        ));
        assert!(matches!(
            cs.save_raw_cas(ConfigTarget::Config, v1_toml.clone(), None)
                .await,
            Err(ConfigStoreError::ReadOnly(_))
        ));

        // Local ConfigStore without peer state is never read-only.
        let cs_local = ConfigStore::local(
            cfg_path.clone(),
            ui_path.clone(),
            ConfigValidator::new(base_path.clone(), 1024 * 1024, None)
                .with_peers_config(Some("node-c".to_string()), Arc::clone(&peers_swap)),
        );
        assert!(!cs_local.is_read_only());

        // While pull-only (read-only), adopting an unrelated upstream config on bootstrap
        // succeeds as a clean fast-forward with zero conflict flag.
        let node_a_id = [0xAAu8; 16];
        let node_b_id = [0xBBu8; 16];
        let node_p_id = [0xCCu8; 16];
        let h_boot = bcrypt::hash("pw-boot", 4).unwrap();
        let boot_toml = format!(
            "[meta]\nversion = 2\nupdated_unix = 150\norigin_node = \"{}\"\n\n[[users]]\nname = \"alice\"\npassword_hash = \"{h_boot}\"\n\n[groups.hosts]\n",
            hex::encode(node_a_id)
        );
        let boot_sha = sha256_bytes(boot_toml.as_bytes());
        let req_boot = ConfigPushRequest {
            target: "config".to_string(),
            version: 2,
            updated_unix: 150,
            origin_node: node_a_id,
            sender_node_id: node_a_id,
            prev_sha256: [0x77; 32],
            base_sha256: [0u8; 32],
            recent_sha256s: vec![boot_sha],
            payload_sha256: boot_sha,
            payload_toml: boot_toml.clone(),
        };
        let (resp_boot, _) = cs
            .apply_remote_push("node-a", node_a_id, &req_boot, boot_toml.as_bytes())
            .await;
        assert!(resp_boot.ok);
        assert!(resp_boot.applied);
        assert!(!resp_boot.conflict);
        assert!(!ps.node_meta().config_conflict);
        // Restore v1 on disk/meta so the subsequent multi-hop tests start cleanly from v1.
        std::fs::write(&cfg_path, &v1_toml).unwrap();
        ps.update_node_meta(|m| {
            m.config_version = 1;
            m.config_updated_unix = 100;
            m.config_origin_node = [0u8; 16];
            m.config_sha256 = v1_sha;
            m.config_conflict = false;
            m.recent_config_sha256s = vec![v1_sha];
            Ok(())
        })
        .unwrap();
        update_peer_config_sync(&ps, node_a_id, ConfigTarget::Config, [0u8; 32], 0).unwrap();

        // Switch peers.toml to include a `push` peer (`node-p`) so we can test trust rejection too.
        peers_swap.store(Arc::new(Some(peers_pull_only)));
        assert!(!cs.is_read_only());

        let h2 = bcrypt::hash("pw-v2", 4).unwrap();
        let v2_toml = format!(
            "[meta]\nversion = 2\nupdated_unix = 200\norigin_node = \"{}\"\n\n[[users]]\nname = \"alice\"\npassword_hash = \"{h2}\"\n\n[groups.hosts]\n",
            hex::encode(node_a_id)
        );
        let v2_sha = sha256_bytes(v2_toml.as_bytes());
        let h3 = bcrypt::hash("pw-v3", 4).unwrap();
        let v3_toml = format!(
            "[meta]\nversion = 3\nupdated_unix = 300\norigin_node = \"{}\"\n\n[[users]]\nname = \"alice\"\npassword_hash = \"{h3}\"\n\n[groups.hosts]\n",
            hex::encode(node_b_id)
        );
        let v3_sha = sha256_bytes(v3_toml.as_bytes());

        // 1. Push from `sync_config = "push"` peer (or unknown peer) is rejected with config_sync_forbidden.
        let req_v2 = ConfigPushRequest {
            target: "config".to_string(),
            version: 2,
            updated_unix: 200,
            origin_node: node_a_id,
            sender_node_id: node_p_id,
            prev_sha256: v1_sha,
            base_sha256: v1_sha,
            recent_sha256s: vec![v1_sha, v2_sha],
            payload_sha256: v2_sha,
            payload_toml: v2_toml.clone(),
        };
        let (resp_forb, fwd_forb) = cs
            .apply_remote_push("node-p", node_p_id, &req_v2, v2_toml.as_bytes())
            .await;
        assert!(!resp_forb.ok);
        assert_eq!(resp_forb.code.as_deref(), Some("config_sync_forbidden"));
        assert!(!fwd_forb);

        // 2. Multi-hop clean fast-forward via recent_sha256s: node-c jumps v1 -> v3 via node-b.
        let req_v3 = ConfigPushRequest {
            target: "config".to_string(),
            version: 3,
            updated_unix: 300,
            origin_node: node_b_id,
            sender_node_id: node_b_id,
            prev_sha256: v2_sha, // does NOT match local v1_sha!
            base_sha256: [0u8; 32],
            recent_sha256s: vec![v1_sha, v2_sha, v3_sha],
            payload_sha256: v3_sha,
            payload_toml: v3_toml.clone(),
        };
        let (resp_v3, fwd_v3) = cs
            .apply_remote_push("node-b", node_b_id, &req_v3, v3_toml.as_bytes())
            .await;
        assert!(resp_v3.ok);
        assert!(resp_v3.applied);
        assert!(!resp_v3.conflict);
        assert!(fwd_v3);
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), v3_toml);
        assert_eq!(
            ps.get_peer_config_sync(node_b_id)
                .unwrap()
                .unwrap()
                .config_synced_sha256,
            v3_sha
        );

        // 3. Delayed hop A -> C delivering v2 is suppressed as already_superseded with ZERO conflict!
        let (resp_sup, fwd_sup) = cs
            .apply_remote_push("node-a", node_a_id, &req_v2, v2_toml.as_bytes())
            .await;
        assert!(resp_sup.ok);
        assert!(!resp_sup.applied);
        assert!(!resp_sup.conflict);
        assert_eq!(resp_sup.code.as_deref(), Some("already_superseded"));
        assert!(!fwd_sup);
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), v3_toml);
        assert!(!ps.node_meta().config_conflict);
        // Records what sender A currently holds (v2_sha), NOT local v3_sha.
        assert_eq!(
            ps.get_peer_config_sync(node_a_id)
                .unwrap()
                .unwrap()
                .config_synced_sha256,
            v2_sha
        );

        // 4. Genuine concurrent edit losing LWW keeps local v3, flags conflict, does not pollute recent_sha256s.
        let h_lose = bcrypt::hash("pw-lose", 4).unwrap();
        let lose_toml = format!(
            "[meta]\nversion = 2\nupdated_unix = 250\norigin_node = \"{}\"\n\n[[users]]\nname = \"mallory\"\npassword_hash = \"{h_lose}\"\n\n[groups.hosts]\n",
            hex::encode(node_a_id)
        );
        let lose_sha = sha256_bytes(lose_toml.as_bytes());
        let req_lose = ConfigPushRequest {
            target: "config".to_string(),
            version: 2,
            updated_unix: 250,
            origin_node: node_a_id,
            sender_node_id: node_a_id,
            prev_sha256: [0x99; 32],
            base_sha256: [0u8; 32],
            recent_sha256s: vec![lose_sha],
            payload_sha256: lose_sha,
            payload_toml: lose_toml.clone(),
        };
        let (resp_lose, fwd_lose) = cs
            .apply_remote_push("node-a", node_a_id, &req_lose, lose_toml.as_bytes())
            .await;
        assert!(!resp_lose.ok);
        assert!(!resp_lose.applied);
        assert!(resp_lose.conflict);
        assert_eq!(resp_lose.code.as_deref(), Some("conflict_local_newer"));
        assert!(!fwd_lose);
        assert!(ps.node_meta().config_conflict);
        assert!(!ps.node_meta().recent_config_sha256s.contains(&lose_sha));
        assert_eq!(
            ps.get_peer_config_sync(node_a_id)
                .unwrap()
                .unwrap()
                .config_synced_sha256,
            v2_sha
        );
    }
}
