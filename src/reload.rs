//! Unified configuration/certificate reload coordinator (`Startup`, `SIGHUP`, and UI).

use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::Serialize;

use crate::auth::AuthStore;
use crate::config_store::{
    ConfigBackendKind, ConfigDocSnapshot, ConfigStore, ConfigTarget, ConfigValidator,
};
use crate::http::DynamicCertResolver;
use crate::http::ranges::format_rfc3339_ns;
use crate::storage::multi_repo::StorageManager;
use crate::x509::{self, TlsCertInfo};

const MAX_RELOAD_HISTORY: usize = 64;

pub type ReloadHookFn = Arc<dyn Fn() -> Result<String, String> + Send + Sync>;
pub type AsyncReloadHookFuture = Pin<Box<dyn Future<Output = Result<String, String>> + Send>>;
pub type AsyncReloadHookFn = Arc<dyn Fn() -> AsyncReloadHookFuture + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadTrigger {
    Startup,
    Sighup,
    Ui,
    Peer,
    S3Poll,
}

impl ReloadTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Sighup => "sighup",
            Self::Ui => "ui",
            Self::Peer => "peer",
            Self::S3Poll => "s3_poll",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReloadItemResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReloadRecord {
    pub seq: u64,
    pub trigger: ReloadTrigger,
    pub timestamp_ns: u64,
    pub timestamp_rfc3339: String,
    pub duration_ms: u64,
    pub config_result: ReloadItemResult,
    pub extra_hooks_results: Vec<ReloadItemResult>,
    pub tls_result: Option<ReloadItemResult>,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReloadState {
    pub startup_at_ns: u64,
    pub startup_at_rfc3339: String,
    pub last_reload_at_ns: u64,
    pub last_reload_at_rfc3339: String,
    pub last_trigger: ReloadTrigger,
    pub last_reload_ok: bool,
    pub last_reload_error: Option<String>,
    pub auth_config_file: String,
    pub groups_count: usize,
    pub global_users_count: usize,
    pub tls_configured: bool,
    pub tls_cert: Option<TlsCertInfo>,
    pub tls_cert_error: Option<String>,
    pub history: VecDeque<ReloadRecord>,
}

#[derive(Clone)]
enum HookKind {
    Sync(ReloadHookFn),
    Async(AsyncReloadHookFn),
}

struct NamedHook {
    name: String,
    hook: HookKind,
}

pub struct Reloader {
    auth: Arc<AuthStore>,
    storage: Arc<StorageManager>,
    config_store: Arc<ConfigStore>,
    tls: Option<(Arc<DynamicCertResolver>, PathBuf, PathBuf)>,
    pre_config_hooks: parking_lot::Mutex<Vec<NamedHook>>,
    extra_hooks: parking_lot::Mutex<Vec<NamedHook>>,
    reload_lock: tokio::sync::Mutex<()>,
    state: RwLock<ReloadState>,
    next_seq: AtomicU64,
}

impl Reloader {
    pub fn new(
        auth: Arc<AuthStore>,
        storage: Arc<StorageManager>,
        auth_config_file: PathBuf,
        default_pack_target_size: u64,
        tls: Option<(Arc<DynamicCertResolver>, PathBuf, PathBuf)>,
    ) -> Self {
        let config_store = ConfigStore::local(
            auth_config_file,
            PathBuf::from("/etc/megarest/ui-users.toml"),
            ConfigValidator::new(
                storage.local().base_path().to_path_buf(),
                default_pack_target_size,
                None,
            )
            .with_bcachefs_defaults(
                storage.storage_cfg().bcachefs_default_schedule,
                storage.storage_cfg().bcachefs_default_retention.clone(),
            ),
        );
        Self::with_config_store(auth, storage, config_store, tls)
    }

    pub fn with_config_store(
        auth: Arc<AuthStore>,
        storage: Arc<StorageManager>,
        config_store: Arc<ConfigStore>,
        tls: Option<(Arc<DynamicCertResolver>, PathBuf, PathBuf)>,
    ) -> Self {
        let now_ns = now_unix_ns();
        let now_rfc = format_rfc3339_ns(now_ns as i64);
        let snap = auth.snapshot();
        let groups_count = snap.groups.len();
        let global_users_count = snap.global_users.len();
        let cfg_display = config_store.target_display(ConfigTarget::Config);

        let (tls_configured, tls_cert, tls_cert_error, tls_result) = match &tls {
            Some((resolver, _, _)) => {
                let ck = resolver.current_cert();
                match x509::from_certified_key(&ck) {
                    Ok(info) => (
                        true,
                        Some(info),
                        None,
                        Some(ReloadItemResult {
                            name: "tls".to_string(),
                            ok: true,
                            detail: "initial TLS certificate loaded".to_string(),
                        }),
                    ),
                    Err(e) => (
                        true,
                        None,
                        Some(e.clone()),
                        Some(ReloadItemResult {
                            name: "tls".to_string(),
                            ok: true,
                            detail: format!(
                                "initial TLS certificate loaded (X.509 parse warning: {e})"
                            ),
                        }),
                    ),
                }
            }
            None => (false, None, None, None),
        };

        let initial_record = ReloadRecord {
            seq: 1,
            trigger: ReloadTrigger::Startup,
            timestamp_ns: now_ns,
            timestamp_rfc3339: now_rfc.clone(),
            duration_ms: 0,
            config_result: ReloadItemResult {
                name: "config".to_string(),
                ok: true,
                detail: format!("loaded {groups_count} groups, {global_users_count} global users"),
            },
            extra_hooks_results: Vec::new(),
            tls_result,
            ok: true,
        };
        let mut history = VecDeque::with_capacity(MAX_RELOAD_HISTORY);
        history.push_back(initial_record);

        Self {
            auth,
            storage,
            config_store,
            tls,
            pre_config_hooks: parking_lot::Mutex::new(Vec::new()),
            extra_hooks: parking_lot::Mutex::new(Vec::new()),
            reload_lock: tokio::sync::Mutex::new(()),
            state: RwLock::new(ReloadState {
                startup_at_ns: now_ns,
                startup_at_rfc3339: now_rfc.clone(),
                last_reload_at_ns: now_ns,
                last_reload_at_rfc3339: now_rfc,
                last_trigger: ReloadTrigger::Startup,
                last_reload_ok: true,
                last_reload_error: None,
                auth_config_file: cfg_display,
                groups_count,
                global_users_count,
                tls_configured,
                tls_cert,
                tls_cert_error,
                history,
            }),
            next_seq: AtomicU64::new(2),
        }
    }

    #[inline]
    pub fn config_store(&self) -> &Arc<ConfigStore> {
        &self.config_store
    }

    /// Registers an additional asynchronous reload callback run BEFORE `config.toml` reload
    /// on `Startup`, `SIGHUP`, and UI triggers (e.g. `peers.toml`).
    pub fn register_pre_config_hook(&self, name: impl Into<String>, hook: AsyncReloadHookFn) {
        self.pre_config_hooks.lock().push(NamedHook {
            name: name.into(),
            hook: HookKind::Async(hook),
        });
    }

    /// Registers an additional synchronous reload callback.
    pub fn register_hook(&self, name: impl Into<String>, hook: ReloadHookFn) {
        self.extra_hooks.lock().push(NamedHook {
            name: name.into(),
            hook: HookKind::Sync(hook),
        });
    }

    /// Registers an additional asynchronous reload callback (e.g. `ConfigStore`-backed `ui-users.toml`).
    pub fn register_async_hook(&self, name: impl Into<String>, hook: AsyncReloadHookFn) {
        self.extra_hooks.lock().push(NamedHook {
            name: name.into(),
            hook: HookKind::Async(hook),
        });
    }

    pub fn state_snapshot(&self) -> ReloadState {
        self.state.read().clone()
    }

    /// Runs a serialized reload across pre-config hooks, `config.toml`, S3/local group backends,
    /// extra hooks, and TLS PEM files. Failing components leave previous valid state intact.
    ///
    /// Outbound peer config pushes execute strictly after releasing `reload_lock` to avoid
    /// lock-order inversion with `PeerReplicationEngine::config_sync_lock`.
    pub async fn reload(&self, trigger: ReloadTrigger) -> ReloadRecord {
        let reload_guard = self.reload_lock.lock().await;
        let t0 = Instant::now();
        let timestamp_ns = now_unix_ns();
        let timestamp_rfc3339 = format_rfc3339_ns(timestamp_ns as i64);
        let mut errors = Vec::new();
        let mut extra_hooks_results = Vec::new();

        if matches!(
            trigger,
            ReloadTrigger::Sighup | ReloadTrigger::Ui | ReloadTrigger::Startup
        ) {
            let pre_hooks: Vec<(String, HookKind)> = self
                .pre_config_hooks
                .lock()
                .iter()
                .map(|h| (h.name.clone(), h.hook.clone()))
                .collect();
            for (name, hook) in pre_hooks {
                let hook_res = match hook {
                    HookKind::Sync(cb) => cb(),
                    HookKind::Async(cb) => cb().await,
                };
                match hook_res {
                    Ok(detail) => {
                        tracing::info!(
                            hook = %name,
                            trigger = trigger.as_str(),
                            detail = %detail,
                            "pre-config reload hook complete"
                        );
                        extra_hooks_results.push(ReloadItemResult {
                            name,
                            ok: true,
                            detail,
                        });
                    }
                    Err(err) => {
                        tracing::error!(
                            hook = %name,
                            error = %err,
                            trigger = trigger.as_str(),
                            "pre-config reload hook failed; keeping previous state"
                        );
                        errors.push(format!("{name}: {err}"));
                        extra_hooks_results.push(ReloadItemResult {
                            name,
                            ok: false,
                            detail: err,
                        });
                    }
                }
            }
        }

        let (groups_count, global_users_count, config_result, config_snap_to_push) =
            match self.reload_auth_and_groups(trigger).await {
                Ok((g_cnt, u_cnt, cfg_snap_opt)) => {
                    tracing::info!(
                        groups = g_cnt,
                        global_users = u_cnt,
                        trigger = trigger.as_str(),
                        "config.toml reload complete"
                    );
                    (
                        g_cnt,
                        u_cnt,
                        ReloadItemResult {
                            name: "config".to_string(),
                            ok: true,
                            detail: format!("loaded {g_cnt} groups, {u_cnt} global users"),
                        },
                        cfg_snap_opt,
                    )
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        trigger = trigger.as_str(),
                        "config.toml reload failed; keeping previous valid state"
                    );
                    errors.push(format!("config: {err}"));
                    let prev = self.auth.snapshot();
                    (
                        prev.groups.len(),
                        prev.global_users.len(),
                        ReloadItemResult {
                            name: "config".to_string(),
                            ok: false,
                            detail: err,
                        },
                        None,
                    )
                }
            };

        let hooks: Vec<(String, HookKind)> = self
            .extra_hooks
            .lock()
            .iter()
            .map(|h| (h.name.clone(), h.hook.clone()))
            .collect();
        extra_hooks_results.reserve(hooks.len());
        let mut ui_users_hook_ok = false;
        for (name, hook) in hooks {
            let hook_res = match hook {
                HookKind::Sync(cb) => cb(),
                HookKind::Async(cb) => cb().await,
            };
            match hook_res {
                Ok(detail) => {
                    if name == "ui_users" {
                        ui_users_hook_ok = true;
                    }
                    tracing::info!(
                        hook = %name,
                        trigger = trigger.as_str(),
                        detail = %detail,
                        "reload hook complete"
                    );
                    extra_hooks_results.push(ReloadItemResult {
                        name,
                        ok: true,
                        detail,
                    });
                }
                Err(err) => {
                    tracing::error!(
                        hook = %name,
                        error = %err,
                        trigger = trigger.as_str(),
                        "reload hook failed; keeping previous state"
                    );
                    errors.push(format!("{name}: {err}"));
                    extra_hooks_results.push(ReloadItemResult {
                        name,
                        ok: false,
                        detail: err,
                    });
                }
            }
        }

        let ui_users_snap_to_push = if ui_users_hook_ok
            && matches!(trigger, ReloadTrigger::Sighup | ReloadTrigger::Ui)
            && self.config_store.backend_kind() == ConfigBackendKind::Quic
            && !self.config_store.is_read_only()
        {
            self.config_store.load(ConfigTarget::UiUsers).await.ok()
        } else {
            None
        };

        let mut new_tls_cert: Option<Option<TlsCertInfo>> = None;
        let mut new_tls_cert_err: Option<Option<String>> = None;
        let tls_result = if let Some((ref resolver, ref cert_p, ref key_p)) = self.tls {
            match resolver.reload_from_pem_files(cert_p, key_p) {
                Ok(()) => {
                    tracing::info!(trigger = trigger.as_str(), "TLS certificate reload complete");
                    let ck = resolver.current_cert();
                    match x509::from_certified_key(&ck) {
                        Ok(info) => {
                            new_tls_cert = Some(Some(info));
                            new_tls_cert_err = Some(None);
                            Some(ReloadItemResult {
                                name: "tls".to_string(),
                                ok: true,
                                detail: "reloaded TLS certificate and private key".to_string(),
                            })
                        }
                        Err(parse_err) => {
                            new_tls_cert = Some(None);
                            new_tls_cert_err = Some(Some(parse_err.clone()));
                            Some(ReloadItemResult {
                                name: "tls".to_string(),
                                ok: true,
                                detail: format!(
                                    "reloaded TLS certificate (X.509 parse warning: {parse_err})"
                                ),
                            })
                        }
                    }
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        trigger = trigger.as_str(),
                        "TLS certificate reload failed; keeping previous certificate"
                    );
                    errors.push(format!("tls: {err}"));
                    Some(ReloadItemResult {
                        name: "tls".to_string(),
                        ok: false,
                        detail: err,
                    })
                }
            }
        } else {
            None
        };

        let ok = errors.is_empty();
        let last_reload_error = if ok { None } else { Some(errors.join("; ")) };
        let duration_ms = t0.elapsed().as_millis() as u64;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);

        let record = ReloadRecord {
            seq,
            trigger,
            timestamp_ns,
            timestamp_rfc3339: timestamp_rfc3339.clone(),
            duration_ms,
            config_result,
            extra_hooks_results,
            tls_result,
            ok,
        };

        {
            let mut st = self.state.write();
            st.last_reload_at_ns = timestamp_ns;
            st.last_reload_at_rfc3339 = timestamp_rfc3339;
            st.last_trigger = trigger;
            st.last_reload_ok = ok;
            st.last_reload_error = last_reload_error;
            st.groups_count = groups_count;
            st.global_users_count = global_users_count;
            if let Some(c) = new_tls_cert {
                st.tls_cert = c;
            }
            if let Some(e) = new_tls_cert_err {
                st.tls_cert_error = e;
            }
            if st.history.len() >= MAX_RELOAD_HISTORY {
                st.history.pop_front();
            }
            st.history.push_back(record.clone());
        }

        // Release reload_lock BEFORE outbound peer config pushes so inbound Peer reloads
        // cannot deadlock with PeerReplicationEngine::config_sync_lock.
        drop(reload_guard);

        if let Some(cfg_snap) = config_snap_to_push {
            self.config_store
                .record_manual_reload_and_push(ConfigTarget::Config, &cfg_snap)
                .await;
        }
        if let Some(ui_snap) = ui_users_snap_to_push {
            self.config_store
                .record_manual_reload_and_push(ConfigTarget::UiUsers, &ui_snap)
                .await;
        }

        record
    }

    async fn reload_auth_and_groups(
        &self,
        trigger: ReloadTrigger,
    ) -> Result<(usize, usize, Option<ConfigDocSnapshot>), String> {
        let snap = self
            .config_store
            .load(ConfigTarget::Config)
            .await
            .map_err(|e| e.to_string())?;
        let cs = Arc::clone(&self.config_store);
        let raw_toml = snap.raw_toml.clone();
        let compiled = tokio::task::spawn_blocking(move || {
            cs.compile_auth_from_str(&raw_toml)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("reload config task panicked: {e}"))??;

        let g_cnt = compiled.groups.len();
        let u_cnt = compiled.global_users.len();
        self.storage
            .sync_groups(&compiled, true)
            .await
            .map_err(|e| format!("sync storage groups failed: {e}"))?;
        let _new_gen = self.auth.reload(compiled);

        let snap_to_push = if matches!(trigger, ReloadTrigger::Sighup | ReloadTrigger::Ui)
            && self.config_store.backend_kind() == ConfigBackendKind::Quic
            && !self.config_store.is_read_only()
        {
            Some(snap)
        } else {
            None
        };
        Ok((g_cnt, u_cnt, snap_to_push))
    }
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::auth::{AuthConfigFile, CompiledAuth, RequiredPerm};
    use crate::config::StorageConfig;

    #[tokio::test]
    async fn reloader_preserves_valid_config_on_bad_reload_and_invalidates_auth_cache() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        std::fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");

        let hash_v1 = bcrypt::hash("pass-v1", 4).unwrap();
        std::fs::write(
            &cfg_path,
            format!(
                "[[users]]\nname = \"alice\"\npassword_hash = \"{hash_v1}\"\n\n[groups.hosts]\n"
            ),
        )
        .unwrap();

        let doc = AuthConfigFile::load(&cfg_path).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, &base_path, 1024 * 1024).unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let storage_cfg = StorageConfig {
            base_path: base_path.clone(),
            min_free_bytes: 0,
            ..StorageConfig::default()
        };
        let storage = Arc::new(StorageManager::open(storage_cfg, CancellationToken::new()).unwrap());
        storage.sync_groups(&auth.snapshot(), false).await.unwrap();

        let reloader = Reloader::new(
            Arc::clone(&auth),
            Arc::clone(&storage),
            cfg_path.clone(),
            1024 * 1024,
            None,
        );

        let hook_hits = Arc::new(AtomicUsize::new(0));
        let hc = Arc::clone(&hook_hits);
        reloader.register_hook(
            "ui_users",
            Arc::new(move || {
                let n = hc.fetch_add(1, Ordering::Relaxed) + 1;
                Ok(format!("hook ok #{n}"))
            }),
        );

        // Warm auth cache with pass-v1
        assert!(auth
            .verify_request("hosts", "alice", "pass-v1", RequiredPerm::ReadWrite)
            .await
            .is_ok());

        // Write invalid TOML -> reload fails closed & keeps alice/pass-v1 working!
        std::fs::write(&cfg_path, "unknown_field = true\n").unwrap();
        let rec_fail = reloader.reload(ReloadTrigger::Sighup).await;
        assert!(!rec_fail.ok);
        assert!(!rec_fail.config_result.ok);
        assert!(auth
            .verify_request("hosts", "alice", "pass-v1", RequiredPerm::ReadWrite)
            .await
            .is_ok());

        // Write valid config with pass-v2 -> cache MUST be invalidated and pass-v1 rejected!
        let hash_v2 = bcrypt::hash("pass-v2", 4).unwrap();
        std::fs::write(
            &cfg_path,
            format!(
                "[[users]]\nname = \"alice\"\npassword_hash = \"{hash_v2}\"\n\n[groups.hosts]\n"
            ),
        )
        .unwrap();
        let rec_ok = reloader.reload(ReloadTrigger::Ui).await;
        assert!(rec_ok.ok);
        assert!(rec_ok.config_result.ok);
        assert_eq!(hook_hits.load(Ordering::Relaxed), 2);
        assert!(auth
            .verify_request("hosts", "alice", "pass-v1", RequiredPerm::ReadWrite)
            .await
            .is_err());
        assert!(auth
            .verify_request("hosts", "alice", "pass-v2", RequiredPerm::ReadWrite)
            .await
            .is_ok());

        storage.shutdown().await;
    }

    #[tokio::test]
    async fn pre_config_hook_ordering_trigger_gating_and_failure_resilience() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        std::fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");

        let hash_v1 = bcrypt::hash("pass-v1", 4).unwrap();
        std::fs::write(
            &cfg_path,
            format!(
                "[[users]]\nname = \"alice\"\npassword_hash = \"{hash_v1}\"\n\n[groups.hosts]\n"
            ),
        )
        .unwrap();

        let doc = AuthConfigFile::load(&cfg_path).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, &base_path, 1024 * 1024).unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let storage_cfg = StorageConfig {
            base_path: base_path.clone(),
            min_free_bytes: 0,
            ..StorageConfig::default()
        };
        let storage = Arc::new(StorageManager::open(storage_cfg, CancellationToken::new()).unwrap());
        storage.sync_groups(&auth.snapshot(), false).await.unwrap();

        let reloader = Reloader::new(
            Arc::clone(&auth),
            Arc::clone(&storage),
            cfg_path.clone(),
            1024 * 1024,
            None,
        );

        let events = Arc::new(parking_lot::Mutex::new(Vec::<&'static str>::new()));
        let fail_pre = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let ev_pre = Arc::clone(&events);
        let fp = Arc::clone(&fail_pre);
        reloader.register_pre_config_hook(
            "peers",
            Arc::new(move || {
                let ev_pre = Arc::clone(&ev_pre);
                let fp = Arc::clone(&fp);
                Box::pin(async move {
                    ev_pre.lock().push("pre");
                    if fp.swap(false, Ordering::AcqRel) {
                        Err("simulated invalid peers.toml".to_string())
                    } else {
                        Ok("peers ok".to_string())
                    }
                })
            }),
        );

        let ev_post = Arc::clone(&events);
        reloader.register_hook(
            "post_check",
            Arc::new(move || {
                ev_post.lock().push("post");
                Ok("post ok".to_string())
            }),
        );

        // Failing pre-config hook records ok=false, keeps config reload succeeding.
        let rec_fail = reloader.reload(ReloadTrigger::Sighup).await;
        assert!(!rec_fail.ok);
        assert!(rec_fail.config_result.ok);
        assert_eq!(rec_fail.extra_hooks_results.len(), 2);
        assert_eq!(rec_fail.extra_hooks_results[0].name, "peers");
        assert!(!rec_fail.extra_hooks_results[0].ok);
        assert_eq!(rec_fail.extra_hooks_results[1].name, "post_check");
        assert!(rec_fail.extra_hooks_results[1].ok);
        assert_eq!(*events.lock(), vec!["pre", "post"]);

        // Ui and Startup triggers also run pre-config hooks before post hooks.
        events.lock().clear();
        let rec_ui = reloader.reload(ReloadTrigger::Ui).await;
        assert!(rec_ui.ok);
        assert_eq!(*events.lock(), vec!["pre", "post"]);

        events.lock().clear();
        let rec_startup = reloader.reload(ReloadTrigger::Startup).await;
        assert!(rec_startup.ok);
        assert_eq!(*events.lock(), vec!["pre", "post"]);

        // Peer and S3Poll triggers skip pre-config hooks.
        events.lock().clear();
        let rec_peer = reloader.reload(ReloadTrigger::Peer).await;
        assert!(rec_peer.ok);
        assert_eq!(*events.lock(), vec!["post"]);

        events.lock().clear();
        let rec_s3 = reloader.reload(ReloadTrigger::S3Poll).await;
        assert!(rec_s3.ok);
        assert_eq!(*events.lock(), vec!["post"]);

        // reload_lock is released after reload completes.
        assert!(reloader.reload_lock.try_lock().is_ok());

        storage.shutdown().await;
    }
}
