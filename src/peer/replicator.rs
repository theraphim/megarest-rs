//! Active-backup async replication puller, synchronous delete/create/config/soft-delete
//! coordination, lock visibility mirroring, empty-disk bootstrap, anti-entropy reconciliation,
//! break-glass epoch fencing, and transparent self-healing.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::{Mutex as SyncMutex, RwLock};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthStore, EffectiveBackend};
use crate::config::PeerConfig;
use crate::config_store::{
    ConfigStore, ConfigTarget, ConfigVersionTuple, origin_node_to_bytes,
};
use crate::hash::{Sha256Hasher, sha256_bytes};
use crate::reload::Reloader;
use crate::storage::multi_repo::{RepoGuard, StorageManager};
use crate::storage::peer_state::{ClusterMeta, PeerRepoCursor, PeerStateStore, RepoSyncState};
use crate::storage::redb_index::{SeqEntryOp, WriteSource};
use crate::storage::{
    BlobEntry, ObjectId, ObjectKind, ObjectRepo, StorageError, parse_hex_sha256, unix_now_secs,
    validate_repo_or_group_name,
};
use crate::telemetry;

use super::transport::{
    PeerConnectionState, PeerError, PeerRpcHandler, PeerTargetMeta, PeerTransport, RpcBoxFuture,
};
use super::wire::{
    BasicErrorResponse, ConfigPushRequest, ConfigPushResponse, FetchBlobRequest,
    FetchBlobResponseHeader, ListKindHashesRequest, ListKindHashesResponse, ListReposRequest,
    ListReposResponse, ListSeqSinceRequest, ListSeqSinceResponse, MAX_CONFIG_PUSH_TOML_BYTES,
    PeerCreateRepoRequest, PeerCreateRepoResponse, PeerDeleteRequest, PeerDeleteResponse,
    PeerLockDeleteRequest, PeerLockDeleteResponse, PeerLockGetRequest, PeerLockGetResponseHeader,
    PeerLockListRequest, PeerLockListResponse, PeerLockPutRequest, PeerLockPutResponse, PeerOp,
    PeerPutConfigRequest, PeerPutConfigResponse, PeerSoftDeleteRepoRequest,
    PeerSoftDeleteRepoResponse, RepoHeadInfo, STREAM_CHUNK_BYTES, SeqNotifyAck,
    SeqNotifyMessage, WireBlobHash, WireError, WireSeqEntry, read_typed_frame,
    stream_copy_with_sha256, write_frame_header,
};

const DELTA_PAGE_SIZE: usize = 512;
const KIND_HASH_PAGE_SIZE: usize = 1000;
const FALLBACK_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const NOTIFY_COALESCE_DELAY: Duration = Duration::from_millis(15);
const LOCK_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const REMOTE_LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(200);

const BOOTSTRAP_KIND_ORDER: [ObjectKind; 5] = [
    ObjectKind::Config,
    ObjectKind::Keys,
    ObjectKind::Data,
    ObjectKind::Index,
    ObjectKind::Snapshots,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoReplicationMetrics {
    pub group: String,
    pub repo: String,
    pub peer_pulled_seq: u64,
    pub peer_acked_seq: u64,
    pub peer_known_max_local_seq: u64,
    pub lag_seqs: u64,
    pub unsynced_bytes: u64,
    pub state: RepoSyncState,
}

impl RepoReplicationMetrics {
    fn from_cursor(key: &ObjectRepo, cursor: &PeerRepoCursor) -> Self {
        Self {
            group: key.group.clone(),
            repo: key.repo.clone(),
            peer_pulled_seq: cursor.peer_pulled_seq,
            peer_acked_seq: cursor.peer_acked_seq,
            peer_known_max_local_seq: cursor.peer_pulled_seq,
            lag_seqs: 0,
            unsynced_bytes: 0,
            state: cursor.state,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReplicationMetricsSnapshot {
    pub repos: Vec<RepoReplicationMetrics>,
}

/// Snapshot of atomic `FetchBlob` pipeline counters and stage timings (cumulative µs).
#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PeerPipelineStats {
    pub out_in_flight: u64,
    pub out_blobs: u64,
    pub out_bytes: u64,
    pub out_chunks: u64,
    pub out_open_index_us: u64,
    pub out_disk_read_us: u64,
    pub out_quic_write_us: u64,
    pub out_finish_us: u64,
    pub in_in_flight: u64,
    pub in_blobs: u64,
    pub in_bytes: u64,
    pub in_read_chunks: u64,
    pub in_rpc_header_us: u64,
    pub in_quic_read_us: u64,
    pub in_stage_write_us: u64,
    pub in_commit_us: u64,
}

#[derive(Default)]
struct PeerPipelineCounters {
    out_in_flight: AtomicU64,
    out_blobs: AtomicU64,
    out_bytes: AtomicU64,
    out_chunks: AtomicU64,
    out_open_index_us: AtomicU64,
    out_disk_read_us: AtomicU64,
    out_quic_write_us: AtomicU64,
    out_finish_us: AtomicU64,
    in_in_flight: AtomicU64,
    in_blobs: AtomicU64,
    in_bytes: AtomicU64,
    in_read_chunks: AtomicU64,
    in_rpc_header_us: AtomicU64,
    in_quic_read_us: AtomicU64,
    in_stage_write_us: AtomicU64,
    in_commit_us: AtomicU64,
}

impl PeerPipelineCounters {
    fn snapshot(&self) -> PeerPipelineStats {
        PeerPipelineStats {
            out_in_flight: self.out_in_flight.load(Ordering::Relaxed),
            out_blobs: self.out_blobs.load(Ordering::Relaxed),
            out_bytes: self.out_bytes.load(Ordering::Relaxed),
            out_chunks: self.out_chunks.load(Ordering::Relaxed),
            out_open_index_us: self.out_open_index_us.load(Ordering::Relaxed),
            out_disk_read_us: self.out_disk_read_us.load(Ordering::Relaxed),
            out_quic_write_us: self.out_quic_write_us.load(Ordering::Relaxed),
            out_finish_us: self.out_finish_us.load(Ordering::Relaxed),
            in_in_flight: self.in_in_flight.load(Ordering::Relaxed),
            in_blobs: self.in_blobs.load(Ordering::Relaxed),
            in_bytes: self.in_bytes.load(Ordering::Relaxed),
            in_read_chunks: self.in_read_chunks.load(Ordering::Relaxed),
            in_rpc_header_us: self.in_rpc_header_us.load(Ordering::Relaxed),
            in_quic_read_us: self.in_quic_read_us.load(Ordering::Relaxed),
            in_stage_write_us: self.in_stage_write_us.load(Ordering::Relaxed),
            in_commit_us: self.in_commit_us.load(Ordering::Relaxed),
        }
    }
}

#[inline]
fn add_us(target: &AtomicU64, d: Duration) {
    let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
    target.fetch_add(us, Ordering::Relaxed);
}

struct InFlightGuard<'a>(&'a AtomicU64);

impl<'a> InFlightGuard<'a> {
    fn enter(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReconcileReport {
    pub repos_checked: usize,
    pub repos_bootstrapped: usize,
    pub blobs_fetched: u64,
    pub bytes_fetched: u64,
    pub extra_blobs_deleted: u64,
    pub extra_repos_trashed: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyHealReport {
    pub blobs_verified: u64,
    pub corrupt_found: u64,
    pub blobs_healed: u64,
    pub heal_failures: Vec<String>,
}

#[derive(Debug)]
pub enum SyncOpError {
    Offline503(String),
    Timeout503(String),
    Conflict409(String),
    Storage(StorageError),
}

impl std::fmt::Display for SyncOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Offline503(m) => write!(f, "peer offline: {m}"),
            Self::Timeout503(m) => write!(f, "peer sync timeout: {m}"),
            Self::Conflict409(m) => write!(f, "conflict: {m}"),
            Self::Storage(e) => write!(f, "{e}"),
        }
    }
}

impl From<StorageError> for SyncOpError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::Conflict(_) | StorageError::RepoBusy(_) => {
                Self::Conflict409(err.to_string())
            }
            other => Self::Storage(other),
        }
    }
}

enum FetchOutcome {
    Written(u64),
    AlreadyPresent,
    NotFoundOnPeer,
}

struct ActiveSyncGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveSyncGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ActiveSyncGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Token-bucket byte rate limiter (`rate_bps == 0` disables throttling).
pub struct TokenBucket {
    rate_bps: u64,
    burst: f64,
    state: SyncMutex<TokenBucketState>,
}

impl TokenBucket {
    pub fn new(rate_bps: u64) -> Self {
        let burst = (rate_bps as f64).max(STREAM_CHUNK_BYTES as f64);
        Self {
            rate_bps,
            burst,
            state: SyncMutex::new(TokenBucketState {
                tokens: burst,
                last_refill: Instant::now(),
            }),
        }
    }

    /// Waits until `bytes` tokens are available or `cancel` fires; returns `false` if cancelled.
    pub async fn acquire(&self, bytes: u64, cancel: &CancellationToken) -> bool {
        if cancel.is_cancelled() {
            return false;
        }
        if self.rate_bps == 0 || bytes == 0 {
            return true;
        }
        let want = (bytes as f64).min(self.burst);
        loop {
            if cancel.is_cancelled() {
                return false;
            }
            let wait = {
                let mut st = self.state.lock();
                let now = Instant::now();
                let elapsed = now.duration_since(st.last_refill).as_secs_f64();
                if elapsed > 0.0 {
                    st.tokens = (st.tokens + elapsed * self.rate_bps as f64).min(self.burst);
                    st.last_refill = now;
                }
                if st.tokens >= want {
                    st.tokens -= want;
                    return true;
                }
                let deficit = want - st.tokens;
                Duration::from_secs_f64((deficit / self.rate_bps as f64).max(0.001))
            };
            tokio::select! {
                _ = cancel.cancelled() => return false,
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

/// Coordinates async pull replication, synchronous delete/create/config/soft-delete RPCs,
/// best-effort lock mirroring, bootstrap/anti-entropy reconciliation, and self-healing.
pub struct PeerReplicationEngine {
    storage: Arc<StorageManager>,
    auth: Arc<AuthStore>,
    peer_state: Arc<PeerStateStore>,
    peer_cfg: PeerConfig,
    transport: OnceLock<Weak<PeerTransport>>,
    config_store: OnceLock<Weak<ConfigStore>>,
    reloader: OnceLock<Weak<Reloader>>,
    config_sync_lock: AsyncMutex<()>,
    bandwidth: Arc<TokenBucket>,
    fetch_sem: Arc<Semaphore>,
    sync_delete_locks: SyncMutex<HashMap<ObjectRepo, Arc<AsyncMutex<()>>>>,
    repo_pull_locks: SyncMutex<HashMap<ObjectRepo, Arc<AsyncMutex<()>>>>,
    dirty_repos: SyncMutex<HashSet<ObjectRepo>>,
    pull_notify: Arc<Notify>,
    pending_notify: SyncMutex<HashMap<ObjectRepo, u64>>,
    outbound_notify_wake: Arc<Notify>,
    ack_notify: Arc<Notify>,
    repo_metrics: RwLock<HashMap<ObjectRepo, RepoReplicationMetrics>>,
    active_sync_repos: Arc<AtomicUsize>,
    pipeline: Arc<PeerPipelineCounters>,
    cancel: CancellationToken,
    tasks: AsyncMutex<Vec<JoinHandle<()>>>,
}

impl PeerReplicationEngine {
    pub fn new(
        storage: Arc<StorageManager>,
        auth: Arc<AuthStore>,
        peer_state: Arc<PeerStateStore>,
        peer_cfg: PeerConfig,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        let mut initial_metrics = HashMap::new();
        if let Ok(cursors) = peer_state.list_cursors() {
            for (group, repo, cursor) in cursors {
                let key = ObjectRepo { group, repo };
                initial_metrics.insert(
                    key.clone(),
                    RepoReplicationMetrics::from_cursor(&key, &cursor),
                );
            }
        }
        Arc::new(Self {
            storage,
            auth,
            peer_state,
            bandwidth: Arc::new(TokenBucket::new(peer_cfg.max_bandwidth_bytes_per_sec)),
            fetch_sem: Arc::new(Semaphore::new(peer_cfg.concurrency.max(1))),
            peer_cfg,
            transport: OnceLock::new(),
            config_store: OnceLock::new(),
            reloader: OnceLock::new(),
            config_sync_lock: AsyncMutex::new(()),
            sync_delete_locks: SyncMutex::new(HashMap::new()),
            repo_pull_locks: SyncMutex::new(HashMap::new()),
            dirty_repos: SyncMutex::new(HashSet::new()),
            pull_notify: Arc::new(Notify::new()),
            pending_notify: SyncMutex::new(HashMap::new()),
            outbound_notify_wake: Arc::new(Notify::new()),
            ack_notify: Arc::new(Notify::new()),
            repo_metrics: RwLock::new(initial_metrics),
            active_sync_repos: Arc::new(AtomicUsize::new(0)),
            pipeline: Arc::new(PeerPipelineCounters::default()),
            cancel,
            tasks: AsyncMutex::new(Vec::new()),
        })
    }

    /// Binds the started [`PeerTransport`] (must be called immediately after `PeerTransport::start`).
    pub fn attach_transport(&self, transport: &Arc<PeerTransport>) {
        let _ = self.transport.set(Arc::downgrade(transport));
    }

    pub fn transport(&self) -> Option<Arc<PeerTransport>> {
        self.transport.get().and_then(Weak::upgrade)
    }

    pub fn peer_state(&self) -> &Arc<PeerStateStore> {
        &self.peer_state
    }

    /// Binds [`ConfigStore`] and [`Reloader`] via `Weak` pointers (preventing `Arc` cycles).
    pub fn attach_config_sync(&self, config_store: &Arc<ConfigStore>, reloader: &Arc<Reloader>) {
        let _ = self.config_store.set(Arc::downgrade(config_store));
        let _ = self.reloader.set(Arc::downgrade(reloader));
    }

    pub fn peer_known_config_version(&self, target: ConfigTarget) -> u64 {
        self.transport()
            .and_then(|pt| pt.peer_target_meta(target.is_ui_users()))
            .map(|m| m.version)
            .unwrap_or(0)
    }

    pub async fn push_config_target(
        &self,
        target: ConfigTarget,
    ) -> Result<ConfigPushResponse, String> {
        let meta = self.peer_state.meta();
        let prev_sha = match target {
            ConfigTarget::Config => meta.config_synced_sha256,
            ConfigTarget::UiUsers => meta.ui_users_synced_sha256,
        };
        self.push_config_target_with_prev(target, prev_sha).await
    }

    pub async fn push_config_target_with_prev(
        &self,
        target: ConfigTarget,
        prev_sha256: [u8; 32],
    ) -> Result<ConfigPushResponse, String> {
        let _guard = self.config_sync_lock.lock().await;
        self.push_config_target_locked(target, prev_sha256).await
    }

    async fn push_config_target_locked(
        &self,
        target: ConfigTarget,
        prev_sha256: [u8; 32],
    ) -> Result<ConfigPushResponse, String> {
        let Some(cs) = self.config_store.get().and_then(Weak::upgrade) else {
            return Err("ConfigStore not attached".to_string());
        };
        let pt = self
            .connected_transport()
            .map_err(|e| e.to_string())?;
        let snap = cs
            .load(target)
            .await
            .map_err(|e| format!("load {}: {e}", target.filename()))?;
        if snap.raw_toml.len() > MAX_CONFIG_PUSH_TOML_BYTES {
            return Err(format!(
                "{} size {} exceeds {} byte QUIC ConfigPush limit",
                target.filename(),
                snap.raw_toml.len(),
                MAX_CONFIG_PUSH_TOML_BYTES
            ));
        }

        let meta = self.peer_state.meta();
        let (ver, updated_unix, origin_node, synced_sha) = match target {
            ConfigTarget::Config => (
                meta.config_version,
                meta.config_updated_unix,
                meta.config_origin_node,
                meta.config_synced_sha256,
            ),
            ConfigTarget::UiUsers => (
                meta.ui_users_version,
                meta.ui_users_updated_unix,
                meta.ui_users_origin_node,
                meta.ui_users_synced_sha256,
            ),
        };
        let effective_ver = ver.max(snap.meta.version);
        let effective_updated = if updated_unix > 0 {
            updated_unix
        } else {
            snap.meta.updated_unix
        };
        let effective_origin = if origin_node != [0u8; 16] {
            origin_node
        } else {
            let doc_origin = origin_node_to_bytes(snap.meta.origin_node.as_deref());
            if doc_origin != [0u8; 16] {
                doc_origin
            } else {
                meta.node_id
            }
        };
        let base_sha256 = if synced_sha != [0u8; 32] {
            synced_sha
        } else {
            prev_sha256
        };

        let req = ConfigPushRequest {
            target: target.as_str().to_string(),
            version: effective_ver,
            updated_unix: effective_updated,
            origin_node: effective_origin,
            sender_node_id: meta.node_id,
            prev_sha256,
            base_sha256,
            payload_sha256: snap.sha256,
            payload_toml: snap.raw_toml,
        };
        let resp = self
            .rpc_config_push(&pt, &req)
            .await
            .map_err(|e| format!("ConfigPush RPC failed: {e}"))?;

        if resp.ok {
            let _ = self.peer_state.update_meta(|m| {
                match target {
                    ConfigTarget::Config => {
                        m.config_synced_sha256 = snap.sha256;
                        if resp.conflict {
                            m.config_conflict = true;
                        }
                    }
                    ConfigTarget::UiUsers => {
                        m.ui_users_synced_sha256 = snap.sha256;
                        if resp.conflict {
                            m.ui_users_conflict = true;
                        }
                    }
                }
                Ok(())
            });
            pt.update_peer_target_meta(
                target.is_ui_users(),
                PeerTargetMeta {
                    version: resp.current_version,
                    updated_unix: effective_updated,
                    origin_node: effective_origin,
                    sha256: resp.current_sha256,
                },
            );
        } else if resp.conflict {
            let _ = self.peer_state.update_meta(|m| {
                if target.is_ui_users() {
                    m.ui_users_conflict = true;
                } else {
                    m.config_conflict = true;
                }
                Ok(())
            });
        }

        if resp.ok {
            Ok(resp)
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| "peer rejected ConfigPush".to_string()))
        }
    }

    async fn reconcile_configs_on_connect(&self) {
        let Some(cs) = self.config_store.get().and_then(Weak::upgrade) else {
            return;
        };
        let Ok(pt) = self.connected_transport() else {
            return;
        };
        let _guard = self.config_sync_lock.lock().await;
        let peer_node_id = pt.peer_node_id().unwrap_or([0u8; 16]);

        for target in [ConfigTarget::Config, ConfigTarget::UiUsers] {
            // Ensure local peer_state metadata reflects current file on disk if edited while stopped.
            let snap_opt = cs.load(target).await.ok();
            let _ = cs.sync_startup_peer_meta(target, snap_opt.as_ref());

            let local_meta = self.peer_state.meta();
            let (local_ver, local_ts, local_origin, local_sha, local_synced) = match target {
                ConfigTarget::Config => (
                    local_meta.config_version,
                    local_meta.config_updated_unix,
                    local_meta.config_origin_node,
                    local_meta.config_sha256,
                    local_meta.config_synced_sha256,
                ),
                ConfigTarget::UiUsers => (
                    local_meta.ui_users_version,
                    local_meta.ui_users_updated_unix,
                    local_meta.ui_users_origin_node,
                    local_meta.ui_users_sha256,
                    local_meta.ui_users_synced_sha256,
                ),
            };
            if local_sha == [0u8; 32] {
                continue;
            }

            let Some(peer_meta) = pt.peer_target_meta(target.is_ui_users()) else {
                continue;
            };
            if peer_meta.sha256 == local_sha {
                if local_synced != local_sha {
                    let _ = self.peer_state.update_meta(|m| {
                        match target {
                            ConfigTarget::Config => m.config_synced_sha256 = local_sha,
                            ConfigTarget::UiUsers => m.ui_users_synced_sha256 = local_sha,
                        }
                        Ok(())
                    });
                }
                continue;
            }

            let push_needed = if peer_meta.sha256 == [0u8; 32] {
                true
            } else if local_ver == 0 && peer_meta.version == 0 {
                // Both sides have unversioned (v0) files; do not overwrite peer until an explicit
                // versioned edit (>= 1) establishes intent.
                false
            } else {
                let local_tuple = ConfigVersionTuple {
                    version: local_ver,
                    updated_unix: local_ts,
                    origin_node: local_origin,
                };
                let peer_tuple = ConfigVersionTuple {
                    version: peer_meta.version,
                    updated_unix: peer_meta.updated_unix,
                    origin_node: peer_meta.origin_node,
                };
                local_tuple > peer_tuple
                    || (local_tuple == peer_tuple && local_meta.node_id > peer_node_id)
            };

            if push_needed
                && let Err(err) = self.push_config_target_locked(target, local_synced).await
            {
                tracing::warn!(
                    target = target.as_str(),
                    error = %err,
                    "reconcile ConfigPush failed on peer connect"
                );
            }
        }
    }

    /// Spawns background connection-event, coalesced pull, outbound `SeqNotify`,
    /// and periodic anti-entropy reconciliation tasks.
    pub async fn spawn_background_tasks(self: &Arc<Self>) {
        let mut handles = Vec::new();

        if let Some(pt) = self.transport() {
            let rx = pt.subscribe_connection_events();
            let me_conn = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                me_conn.connection_event_loop(rx).await;
            }));
        }

        let me_pull = Arc::clone(self);
        handles.push(tokio::spawn(async move {
            me_pull.pull_worker_loop().await;
        }));

        let me_notify = Arc::clone(self);
        handles.push(tokio::spawn(async move {
            me_notify.outbound_notify_loop().await;
        }));

        if !self.peer_cfg.reconcile_interval.is_zero() {
            let me_rec = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                me_rec.reconcile_loop().await;
            }));
        }

        *self.tasks.lock().await = handles;
    }

    /// Signals immediate cancellation to all replication background loops and in-flight batches.
    pub fn cancel(&self) {
        self.cancel.cancel();
        self.pull_notify.notify_waiters();
        self.outbound_notify_wake.notify_waiters();
        self.ack_notify.notify_waiters();
    }

    pub async fn shutdown(&self) {
        self.cancel();

        let handles = {
            let mut g = self.tasks.lock().await;
            std::mem::take(&mut *g)
        };
        for h in handles {
            let _ = h.await;
        }
    }

    /// Returns a lock-free snapshot of per-repo replication lag/unsynced metrics for `/metrics`.
    pub fn metrics_snapshot(&self) -> ReplicationMetricsSnapshot {
        let mut repos: Vec<RepoReplicationMetrics> =
            self.repo_metrics.read().values().cloned().collect();
        repos.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.repo.cmp(&b.repo)));
        ReplicationMetricsSnapshot { repos }
    }

    /// Returns a lock-free snapshot of `FetchBlob` pipeline counters and stage timings.
    pub fn pipeline_stats_snapshot(&self) -> PeerPipelineStats {
        self.pipeline.snapshot()
    }

    /// Enqueues a coalesced outbound `SeqNotify` after a local non-lock write commits.
    pub fn notify_local_write(&self, repo_key: ObjectRepo, max_local_seq: u64) {
        {
            let mut pending = self.pending_notify.lock();
            let entry = pending.entry(repo_key).or_insert(0);
            *entry = (*entry).max(max_local_seq);
        }
        self.outbound_notify_wake.notify_one();
    }

    /// Marks a replicated repo dirty for immediate background delta pull.
    pub fn schedule_pull(&self, repo_key: ObjectRepo) {
        self.dirty_repos.lock().insert(repo_key);
        self.pull_notify.notify_one();
    }

    fn sync_delete_lock(&self, key: &ObjectRepo) -> Arc<AsyncMutex<()>> {
        let mut map = self.sync_delete_locks.lock();
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    fn repo_pull_lock(&self, key: &ObjectRepo) -> Arc<AsyncMutex<()>> {
        let mut map = self.repo_pull_locks.lock();
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    fn replicated_group_names(&self) -> Vec<String> {
        self.auth
            .snapshot()
            .groups
            .values()
            .filter(|g| {
                g.is_hosted()
                    && g.has_any_replication()
                    && matches!(g.backend, EffectiveBackend::Local { .. })
            })
            .map(|g| g.name.clone())
            .collect()
    }

    fn replicated_local_pack_size(
        &self,
        group: &str,
        repo: &str,
    ) -> Result<u64, (&'static str, String)> {
        if let Err(e) = validate_repo_or_group_name(group) {
            return Err(("invalid_input", e));
        }
        if let Err(e) = validate_repo_or_group_name(repo) {
            return Err(("invalid_input", e));
        }
        let snap = self.auth.snapshot();
        let Some(gcfg) = snap.groups.get(group) else {
            return Err(("not_replicated", format!("group {group:?} not found")));
        };
        if !gcfg.is_hosted() {
            return Err((
                "not_replicated",
                format!("group {group:?} is not hosted on this node"),
            ));
        }
        if !gcfg.has_any_replication() {
            return Err((
                "not_replicated",
                format!("group {group:?} does not have replication enabled"),
            ));
        }
        match gcfg.backend {
            EffectiveBackend::Local { pack_target_size } => Ok(pack_target_size),
            EffectiveBackend::S3(_) => Err((
                "not_replicated",
                format!("group {group:?} uses S3 backend, not local replication"),
            )),
            EffectiveBackend::NotHosted { .. } => Err((
                "not_replicated",
                format!("group {group:?} is not hosted on this node"),
            )),
        }
    }

    fn update_repo_metric<F>(&self, key: &ObjectRepo, f: F)
    where
        F: FnOnce(&mut RepoReplicationMetrics),
    {
        let mut map = self.repo_metrics.write();
        let entry = map
            .entry(key.clone())
            .or_insert_with(|| RepoReplicationMetrics {
                group: key.group.clone(),
                repo: key.repo.clone(),
                peer_pulled_seq: 0,
                peer_acked_seq: 0,
                peer_known_max_local_seq: 0,
                lag_seqs: 0,
                unsynced_bytes: 0,
                state: RepoSyncState::Synced,
            });
        f(entry);
    }

    fn remove_repo_tracking(&self, key: &ObjectRepo) {
        self.repo_metrics.write().remove(key);
        self.dirty_repos.lock().remove(key);
        self.pending_notify.lock().remove(key);
        let _ = self.peer_state.delete_cursor(&key.group, &key.repo);
    }

    fn connected_transport(&self) -> Result<Arc<PeerTransport>, SyncOpError> {
        let Some(pt) = self.transport() else {
            return Err(SyncOpError::Offline503(
                "peer transport is not started".to_string(),
            ));
        };
        let st = pt.status();
        match st.state {
            PeerConnectionState::Connected => Ok(pt),
            PeerConnectionState::NeedsRebootstrap => Err(SyncOpError::Offline503(
                "peer cluster epoch mismatch (rebootstrap required)".to_string(),
            )),
            PeerConnectionState::Disconnected => Err(SyncOpError::Offline503(
                "peer node is currently unreachable".to_string(),
            )),
        }
    }

    fn peer_acked_seq_for(&self, key: &ObjectRepo) -> u64 {
        self.repo_metrics
            .read()
            .get(key)
            .map(|m| m.peer_acked_seq)
            .unwrap_or(0)
    }

    fn record_peer_ack(&self, key: &ObjectRepo, seq: u64) {
        if seq > 0 {
            self.update_repo_metric(key, |m| {
                m.peer_acked_seq = m.peer_acked_seq.max(seq);
            });
            self.ack_notify.notify_waiters();
        }
    }

    fn record_transport_active_sync(&self) -> Option<ActiveSyncGuard> {
        self.transport()
            .map(|pt| ActiveSyncGuard::enter(pt.active_sync_repos_counter()))
    }

    // -------------------------------------------------------------------------
    // Background loops
    // -------------------------------------------------------------------------

    async fn connection_event_loop(
        self: Arc<Self>,
        mut rx: tokio::sync::watch::Receiver<(u64, PeerConnectionState)>,
    ) {
        let mut last_gen = 0u64;

        let cur = *rx.borrow();
        if cur.1 == PeerConnectionState::Connected && cur.0 > 0 {
            last_gen = cur.0;
            let _ = race_cancel(&self.cancel, self.on_peer_connected()).await;
        }

        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                res = rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let (gen_id, st) = *rx.borrow_and_update();
                    if st == PeerConnectionState::Connected && gen_id != last_gen {
                        last_gen = gen_id;
                        let _ = race_cancel(&self.cancel, self.on_peer_connected()).await;
                    }
                }
            }
        }
    }

    async fn on_peer_connected(&self) {
        if self.cancel.is_cancelled() {
            return;
        }
        self.reconcile_configs_on_connect().await;
        if self.cancel.is_cancelled() {
            return;
        }
        if let Err(err) = self.discover_and_schedule_all().await {
            tracing::debug!(error = %err, "initial peer repo discovery failed");
        }
        if self.cancel.is_cancelled() {
            return;
        }
        let local_groups = self.replicated_group_names();
        if let Ok(repos) = self
            .storage
            .local()
            .list_local_repos_in_groups(&local_groups)
            .await
        {
            for rk in repos {
                if self.cancel.is_cancelled() {
                    break;
                }
                let Ok(pack_target_size) = self.replicated_local_pack_size(&rk.group, &rk.repo)
                else {
                    continue;
                };
                if let Ok(guard) = self.storage.local().open_repo(&rk, pack_target_size).await {
                    let local_max = guard.max_local_seq().unwrap_or(0);
                    drop(guard);
                    if local_max > 0 {
                        self.notify_local_write(rk, local_max);
                    }
                }
            }
        }
    }

    async fn pull_worker_loop(self: Arc<Self>) {
        let mut sweep_interval = tokio::time::interval(FALLBACK_SWEEP_INTERVAL);
        sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = self.pull_notify.notified() => {}
                _ = sweep_interval.tick() => {
                    if self.transport().is_some_and(|pt| pt.is_connected()) {
                        let _ = race_cancel(&self.cancel, self.discover_and_schedule_all()).await;
                    }
                }
            }

            if self.cancel.is_cancelled() {
                break;
            }
            if !self.transport().is_some_and(|pt| pt.is_connected()) {
                continue;
            }

            loop {
                let batch: Vec<ObjectRepo> = {
                    let mut g = self.dirty_repos.lock();
                    g.drain().collect()
                };
                if batch.is_empty() || self.cancel.is_cancelled() {
                    break;
                }
                if !self.transport().is_some_and(|pt| pt.is_connected()) {
                    let mut g = self.dirty_repos.lock();
                    for rk in batch {
                        g.insert(rk);
                    }
                    break;
                }

                let mut js = JoinSet::new();
                let sem = Arc::new(Semaphore::new(self.peer_cfg.concurrency.max(1)));
                for rk in batch {
                    if self.cancel.is_cancelled() {
                        js.abort_all();
                        while js.join_next().await.is_some() {}
                        break;
                    }
                    let permit = tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => {
                            js.abort_all();
                            while js.join_next().await.is_some() {}
                            break;
                        }
                        res = sem.clone().acquire_owned() => match res {
                            Ok(p) => p,
                            Err(_) => break,
                        },
                    };
                    let me = Arc::clone(&self);
                    js.spawn(async move {
                        let _permit = permit;
                        let _active_local = ActiveSyncGuard::enter(&me.active_sync_repos);
                        let _active_pt = me.record_transport_active_sync();
                        if let Err(err) = me.pull_repo_delta(&rk).await {
                            tracing::debug!(repo = %rk, error = %err, "background delta pull deferred");
                        }
                    });
                }
                loop {
                    tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => {
                            js.abort_all();
                            while js.join_next().await.is_some() {}
                            break;
                        }
                        res = js.join_next() => {
                            if res.is_none() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    async fn outbound_notify_loop(self: Arc<Self>) {
        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = self.outbound_notify_wake.notified() => {}
            }
            if self.cancel.is_cancelled() {
                break;
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = tokio::time::sleep(NOTIFY_COALESCE_DELAY) => {}
            }

            let items: Vec<(ObjectRepo, u64)> = {
                let mut g = self.pending_notify.lock();
                g.drain().collect()
            };
            if items.is_empty() {
                continue;
            }
            let Some(pt) = self.transport() else {
                continue;
            };
            if !pt.is_connected() {
                continue;
            }
            for (rk, seq) in items {
                if self.cancel.is_cancelled() {
                    break;
                }
                let ack = self
                    .peer_state
                    .get_cursor(&rk.group, &rk.repo)
                    .ok()
                    .flatten()
                    .map(|c| c.peer_pulled_seq);
                if let Ok(Ok(resp)) =
                    race_cancel(&self.cancel, self.send_seq_notify(&pt, &rk, seq, ack)).await
                {
                    self.record_peer_ack(&rk, resp.peer_pulled_seq);
                }
            }
        }
    }

    async fn reconcile_loop(self: Arc<Self>) {
        let interval_dur = self.peer_cfg.reconcile_interval;
        if interval_dur.is_zero() {
            return;
        }
        let start = tokio::time::Instant::now() + interval_dur;
        let mut interval = tokio::time::interval_at(start, interval_dur);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = interval.tick() => {
                    if self.transport().is_some_and(|pt| pt.is_connected()) {
                        let _ = race_cancel(&self.cancel, self.reconcile_all_now()).await;
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Discovery, Async Pull & Consistent-Prefix Barrier
    // -------------------------------------------------------------------------

    async fn discover_and_schedule_all(&self) -> Result<(), PeerError> {
        let pt = self
            .transport()
            .filter(|p| p.is_connected())
            .ok_or(PeerError::NotConnected)?;
        let groups = self.replicated_group_names();
        if groups.is_empty() {
            return Ok(());
        }
        let resp = race_cancel(&self.cancel, self.rpc_list_repos(&pt, groups)).await??;
        if !resp.ok {
            return Err(PeerError::Handshake(
                resp.error.unwrap_or_else(|| "ListRepos failed".to_string()),
            ));
        }

        let mut to_schedule = Vec::new();
        for info in resp.repos {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            let rk = ObjectRepo {
                group: info.group.clone(),
                repo: info.repo.clone(),
            };
            if self.replicated_local_pack_size(&rk.group, &rk.repo).is_err() {
                continue;
            }
            let local_exists = self.storage.local().repo_exists_on_disk(&rk);
            let cursor = self
                .peer_state
                .get_cursor(&rk.group, &rk.repo)
                .ok()
                .flatten();

            let pulled = cursor.as_ref().map(|c| c.peer_pulled_seq).unwrap_or(0);
            let state = cursor
                .as_ref()
                .map(|c| c.state)
                .unwrap_or(RepoSyncState::Bootstrapping);
            self.update_repo_metric(&rk, |m| {
                m.peer_known_max_local_seq = info.max_local_seq;
                m.peer_pulled_seq = pulled;
                m.lag_seqs = info.max_local_seq.saturating_sub(pulled);
                m.state = state;
            });

            if !local_exists
                || cursor.is_none()
                || state == RepoSyncState::Bootstrapping
                || info.max_local_seq > pulled
            {
                to_schedule.push(rk);
            }
        }

        if !to_schedule.is_empty() {
            let mut g = self.dirty_repos.lock();
            for rk in to_schedule {
                g.insert(rk);
            }
            self.pull_notify.notify_one();
        }
        Ok(())
    }

    /// Synchronously pulls all pending delta batches for `repo_key` (or bootstraps if needed).
    pub async fn pull_repo_delta(&self, repo_key: &ObjectRepo) -> Result<u64, PeerError> {
        let lock = self.repo_pull_lock(repo_key);
        let _pull_guard = lock.lock().await;
        self.pull_repo_delta_locked(repo_key).await
    }

    async fn pull_repo_delta_locked(&self, repo_key: &ObjectRepo) -> Result<u64, PeerError> {
        let pt = self
            .transport()
            .filter(|p| p.is_connected())
            .ok_or(PeerError::NotConnected)?;
        let Ok(pack_target_size) = self.replicated_local_pack_size(&repo_key.group, &repo_key.repo)
        else {
            return Ok(0);
        };

        let existing_cursor = self
            .peer_state
            .get_cursor(&repo_key.group, &repo_key.repo)
            .map_err(|e| PeerError::Handshake(e.to_string()))?;

        let local_exists = self.storage.local().repo_exists_on_disk(repo_key);
        let cursor = match existing_cursor {
            Some(c) if local_exists && c.state != RepoSyncState::Bootstrapping => c,
            _ => {
                let _rep = self.bootstrap_repo_locked(repo_key, false).await?;
                return Ok(self
                    .peer_state
                    .get_cursor(&repo_key.group, &repo_key.repo)
                    .ok()
                    .flatten()
                    .map(|c| c.peer_pulled_seq)
                    .unwrap_or(0));
            }
        };

        let guard = match self.storage.local().open_repo(repo_key, pack_target_size).await {
            Ok(g) => Arc::new(g),
            Err(StorageError::NotFound(_)) => {
                let _ = self.bootstrap_repo_locked(repo_key, false).await?;
                return Ok(self
                    .peer_state
                    .get_cursor(&repo_key.group, &repo_key.repo)
                    .ok()
                    .flatten()
                    .map(|c| c.peer_pulled_seq)
                    .unwrap_or(0));
            }
            Err(e) => return Err(PeerError::Handshake(e.to_string())),
        };

        self.pull_repo_delta_with_cursor(&pt, repo_key, guard, cursor)
            .await
    }

    async fn pull_repo_delta_with_cursor(
        &self,
        pt: &Arc<PeerTransport>,
        repo_key: &ObjectRepo,
        guard: Arc<RepoGuard>,
        mut cursor: PeerRepoCursor,
    ) -> Result<u64, PeerError> {

        loop {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            let resp = race_cancel(
                &self.cancel,
                self.rpc_list_seq_since(pt, repo_key, cursor.peer_pulled_seq, DELTA_PAGE_SIZE),
            )
            .await??;
            if !resp.ok {
                if resp.code.as_deref() == Some("repo_not_found") {
                    return Ok(cursor.peer_pulled_seq);
                }
                return Err(PeerError::Handshake(
                    resp.error
                        .unwrap_or_else(|| "ListSeqSince failed".to_string()),
                ));
            }

            let batch_bytes: u64 = resp.entries.iter().map(|e| e.payload_len).sum();
            let prev_pulled = cursor.peer_pulled_seq;
            self.update_repo_metric(repo_key, |m| {
                m.peer_pulled_seq = prev_pulled;
                m.peer_known_max_local_seq = resp.peer_max_local_seq;
                m.lag_seqs = resp.peer_max_local_seq.saturating_sub(prev_pulled);
                m.unsynced_bytes = batch_bytes;
                m.state = if resp.entries.is_empty() && !resp.has_more {
                    RepoSyncState::Synced
                } else {
                    RepoSyncState::CatchingUp
                };
            });

            if resp.entries.is_empty() {
                if !resp.has_more {
                    let target = resp.peer_max_local_seq.max(cursor.peer_pulled_seq);
                    if target > cursor.peer_pulled_seq || cursor.state != RepoSyncState::Synced {
                        cursor.peer_pulled_seq = target;
                        cursor.state = RepoSyncState::Synced;
                        cursor.last_sync_unix = unix_now_secs();
                        let _ = self
                            .peer_state
                            .set_cursor(&repo_key.group, &repo_key.repo, &cursor);
                    }
                    self.update_repo_metric(repo_key, |m| {
                        m.peer_pulled_seq = cursor.peer_pulled_seq;
                        m.peer_known_max_local_seq =
                            resp.peer_max_local_seq.max(cursor.peer_pulled_seq);
                        m.lag_seqs = 0;
                        m.unsynced_bytes = 0;
                        m.state = RepoSyncState::Synced;
                    });
                    if target > prev_pulled {
                        let local_max = guard.max_local_seq().unwrap_or(0);
                        let _ = race_cancel(
                            &self.cancel,
                            self.send_seq_notify(
                                pt,
                                repo_key,
                                local_max,
                                Some(cursor.peer_pulled_seq),
                            ),
                        )
                        .await;
                    }
                    break;
                }
                continue;
            }

            let mut phase1: Vec<ObjectId> = Vec::new();
            let mut phase2: Vec<ObjectId> = Vec::new();
            let mut max_entry_seq = cursor.peer_pulled_seq;

            for entry in &resp.entries {
                max_entry_seq = max_entry_seq.max(entry.seq);
                let obj_id = parse_wire_seq_object_id(entry)?;
                match obj_id.kind {
                    ObjectKind::Data | ObjectKind::Keys => phase1.push(obj_id),
                    ObjectKind::Config | ObjectKind::Index | ObjectKind::Snapshots => {
                        phase2.push(obj_id)
                    }
                    ObjectKind::Locks => {}
                }
            }

            // Consistent-prefix barrier: phase1 (Data + Keys) MUST finish committing before phase2!
            let _ = self
                .fetch_object_batch(pt, &guard, repo_key, phase1)
                .await?;
            let _ = self
                .fetch_object_batch(pt, &guard, repo_key, phase2)
                .await?;

            guard
                .flush()
                .await
                .map_err(|e| PeerError::Handshake(e.to_string()))?;

            let new_seq = if resp.has_more {
                max_entry_seq
            } else {
                resp.peer_max_local_seq.max(max_entry_seq)
            };
            cursor.peer_pulled_seq = cursor.peer_pulled_seq.max(new_seq);
            cursor.state = if resp.has_more {
                RepoSyncState::CatchingUp
            } else {
                RepoSyncState::Synced
            };
            cursor.last_sync_unix = unix_now_secs();
            self.peer_state
                .set_cursor(&repo_key.group, &repo_key.repo, &cursor)
                .map_err(|e| PeerError::Handshake(e.to_string()))?;

            let known_max = resp.peer_max_local_seq.max(cursor.peer_pulled_seq);
            self.update_repo_metric(repo_key, |m| {
                m.peer_pulled_seq = cursor.peer_pulled_seq;
                m.peer_known_max_local_seq = known_max;
                m.lag_seqs = known_max.saturating_sub(cursor.peer_pulled_seq);
                m.unsynced_bytes = 0;
                m.state = cursor.state;
            });

            let local_max = guard.max_local_seq().unwrap_or(0);
            if let Ok(Ok(ack)) = race_cancel(
                &self.cancel,
                self.send_seq_notify(pt, repo_key, local_max, Some(cursor.peer_pulled_seq)),
            )
            .await
            {
                self.record_peer_ack(repo_key, ack.peer_pulled_seq);
            }

            if !resp.has_more {
                break;
            }
        }

        Ok(cursor.peer_pulled_seq)
    }

    async fn fetch_object_batch(
        &self,
        pt: &Arc<PeerTransport>,
        guard: &Arc<RepoGuard>,
        repo_key: &ObjectRepo,
        ids: Vec<ObjectId>,
    ) -> Result<(u64, u64), PeerError> {
        if ids.is_empty() {
            return Ok((0, 0));
        }

        let mut js: JoinSet<Result<(u64, u64), PeerError>> = JoinSet::new();
        for id in ids {
            if self.cancel.is_cancelled() {
                js.abort_all();
                while js.join_next().await.is_some() {}
                return Err(PeerError::NotConnected);
            }
            let permit = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    js.abort_all();
                    while js.join_next().await.is_some() {}
                    return Err(PeerError::NotConnected);
                }
                res = self.fetch_sem.clone().acquire_owned() => res
                    .map_err(|_| PeerError::NotConnected)?,
            };
            let pt_c = Arc::clone(pt);
            let guard_c = Arc::clone(guard);
            let rk_c = repo_key.clone();
            let storage_c = Arc::clone(&self.storage);
            let bw_c = Arc::clone(&self.bandwidth);
            let pipeline_c = Arc::clone(&self.pipeline);
            let cancel_c = self.cancel.clone();
            js.spawn(async move {
                let _permit = permit;
                match fetch_and_commit_blob_with_permit(
                    &pt_c, &storage_c, &bw_c, &pipeline_c, &cancel_c, &guard_c, &rk_c, id, false,
                )
                .await?
                {
                    FetchOutcome::Written(bytes) => Ok((1, bytes)),
                    FetchOutcome::AlreadyPresent | FetchOutcome::NotFoundOnPeer => Ok((0, 0)),
                }
            });
        }

        let mut total_blobs = 0u64;
        let mut total_bytes = 0u64;
        loop {
            let res = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    js.abort_all();
                    while js.join_next().await.is_some() {}
                    return Err(PeerError::NotConnected);
                }
                res = js.join_next() => match res {
                    Some(r) => r,
                    None => break,
                },
            };
            match res {
                Ok(Ok((b, bytes))) => {
                    total_blobs += b;
                    total_bytes += bytes;
                }
                Ok(Err(e)) => {
                    js.abort_all();
                    while js.join_next().await.is_some() {}
                    return Err(e);
                }
                Err(join_err) => {
                    js.abort_all();
                    while js.join_next().await.is_some() {}
                    return Err(PeerError::Handshake(format!(
                        "replication fetch task failed: {join_err}"
                    )));
                }
            }
        }
        Ok((total_blobs, total_bytes))
    }

    /// Performs dependency-ordered full-set bootstrap/reconciliation for `repo_key`.
    pub async fn bootstrap_repo(
        &self,
        repo_key: &ObjectRepo,
        delete_extras_from_peer: bool,
    ) -> Result<ReconcileReport, PeerError> {
        let lock = self.repo_pull_lock(repo_key);
        let _pull_guard = lock.lock().await;
        self.bootstrap_repo_locked(repo_key, delete_extras_from_peer)
            .await
    }

    async fn bootstrap_repo_locked(
        &self,
        repo_key: &ObjectRepo,
        delete_extras_from_peer: bool,
    ) -> Result<ReconcileReport, PeerError> {
        let pt = self
            .transport()
            .filter(|p| p.is_connected())
            .ok_or(PeerError::NotConnected)?;
        let pack_target_size = self
            .replicated_local_pack_size(&repo_key.group, &repo_key.repo)
            .map_err(|(_, msg)| PeerError::Handshake(msg))?;

        match self
            .storage
            .local()
            .create_repo(repo_key, pack_target_size)
            .await
        {
            Ok(()) | Err(StorageError::RepoAlreadyExists(_)) => {}
            Err(e) => return Err(PeerError::Handshake(e.to_string())),
        }

        let prev_cursor = self
            .peer_state
            .get_cursor(&repo_key.group, &repo_key.repo)
            .ok()
            .flatten()
            .unwrap_or_default();
        let bootstrapping_cursor = PeerRepoCursor {
            peer_pulled_seq: prev_cursor.peer_pulled_seq,
            peer_acked_seq: prev_cursor.peer_acked_seq,
            last_full_reconcile_unix: prev_cursor.last_full_reconcile_unix,
            last_sync_unix: unix_now_secs(),
            state: RepoSyncState::Bootstrapping,
        };
        self.peer_state
            .set_cursor(&repo_key.group, &repo_key.repo, &bootstrapping_cursor)
            .map_err(|e| PeerError::Handshake(e.to_string()))?;
        self.update_repo_metric(repo_key, |m| {
            m.state = RepoSyncState::Bootstrapping;
        });

        let guard = Arc::new(
            self.storage
                .local()
                .open_repo(repo_key, pack_target_size)
                .await
                .map_err(|e| PeerError::Handshake(e.to_string()))?,
        );

        let mut report = ReconcileReport {
            repos_checked: 1,
            repos_bootstrapped: 1,
            ..Default::default()
        };

        let mut baseline_seq: Option<u64> = None;

        for kind in BOOTSTRAP_KIND_ORDER {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            // Barrier right before Index & Snapshots: pull any Data/Keys uploaded since Data scan started.
            if matches!(kind, ObjectKind::Index)
                && let Some(start_seq) = baseline_seq
            {
                self.pull_data_keys_barrier_since(&pt, &guard, repo_key, start_seq)
                    .await?;
            }

            let mut after_hex: Option<String> = None;
            let mut remote_hashes: HashSet<String> = HashSet::new();
            let mut remote_has_config = false;

            loop {
                if self.cancel.is_cancelled() {
                    return Err(PeerError::NotConnected);
                }
                let resp = race_cancel(
                    &self.cancel,
                    self.rpc_list_kind_hashes(
                        &pt,
                        repo_key,
                        kind,
                        after_hex.as_deref(),
                        KIND_HASH_PAGE_SIZE,
                    ),
                )
                .await??;
                if !resp.ok {
                    if resp.code.as_deref() == Some("repo_not_found") {
                        return Ok(report);
                    }
                    return Err(PeerError::Handshake(
                        resp.error
                            .unwrap_or_else(|| "ListKindHashes failed".to_string()),
                    ));
                }
                if baseline_seq.is_none() {
                    baseline_seq = Some(resp.peer_max_local_seq);
                }

                let mut to_fetch = Vec::new();
                let mut last_hex = None;
                for item in resp.entries {
                    last_hex = Some(item.sha256_hex.clone());
                    if kind == ObjectKind::Config {
                        remote_has_config = true;
                        to_fetch.push(ObjectId::config());
                    } else {
                        remote_hashes.insert(item.sha256_hex.clone());
                        let digest = parse_hex_sha256(&item.sha256_hex).map_err(|e| {
                            PeerError::Handshake(format!("peer sent bad sha256: {e}"))
                        })?;
                        let obj_id = ObjectId {
                            kind,
                            id: Some(digest),
                        };
                        if guard.head_blob(&obj_id).is_err() {
                            to_fetch.push(obj_id);
                        }
                    }
                }

                let (b, bytes) = self
                    .fetch_object_batch(&pt, &guard, repo_key, to_fetch)
                    .await?;
                report.blobs_fetched += b;
                report.bytes_fetched += bytes;

                if !resp.has_more {
                    break;
                }
                after_hex = last_hex;
            }

            if delete_extras_from_peer {
                if kind == ObjectKind::Config {
                    if !remote_has_config && guard.head_blob(&ObjectId::config()).is_ok() {
                        let _ = guard.delete_blob(&ObjectId::config()).await;
                        report.extra_blobs_deleted += 1;
                    }
                } else if let Ok(local_entries) = guard.list_blobs(kind) {
                    for entry in local_entries {
                        if self.cancel.is_cancelled() {
                            return Err(PeerError::NotConnected);
                        }
                        if !remote_hashes.contains(&entry.name)
                            && let Ok(digest) = parse_hex_sha256(&entry.name)
                        {
                            let obj_id = ObjectId {
                                kind,
                                id: Some(digest),
                            };
                            if guard.delete_blob(&obj_id).await.is_ok() {
                                report.extra_blobs_deleted += 1;
                            }
                        }
                    }
                }
            }
        }

        guard
            .flush()
            .await
            .map_err(|e| PeerError::Handshake(e.to_string()))?;

        let now = unix_now_secs();
        let start_seq = baseline_seq.unwrap_or(0);
        let next_cursor = PeerRepoCursor {
            peer_pulled_seq: start_seq,
            peer_acked_seq: prev_cursor.peer_acked_seq,
            last_full_reconcile_unix: now,
            last_sync_unix: now,
            state: RepoSyncState::CatchingUp,
        };
        self.peer_state
            .set_cursor(&repo_key.group, &repo_key.repo, &next_cursor)
            .map_err(|e| PeerError::Handshake(e.to_string()))?;

        let final_seq = self
            .pull_repo_delta_with_cursor(&pt, repo_key, guard, next_cursor.clone())
            .await?;
        let mut synced_cursor = self
            .peer_state
            .get_cursor(&repo_key.group, &repo_key.repo)
            .ok()
            .flatten()
            .unwrap_or(next_cursor);
        synced_cursor.peer_pulled_seq = synced_cursor.peer_pulled_seq.max(final_seq);
        synced_cursor.last_full_reconcile_unix = now;
        synced_cursor.state = RepoSyncState::Synced;
        let _ = self
            .peer_state
            .set_cursor(&repo_key.group, &repo_key.repo, &synced_cursor);
        self.update_repo_metric(repo_key, |m| {
            m.peer_pulled_seq = synced_cursor.peer_pulled_seq;
            m.state = RepoSyncState::Synced;
        });

        Ok(report)
    }

    async fn pull_data_keys_barrier_since(
        &self,
        pt: &Arc<PeerTransport>,
        guard: &Arc<RepoGuard>,
        repo_key: &ObjectRepo,
        after_seq: u64,
    ) -> Result<(), PeerError> {
        let mut cursor = after_seq;
        loop {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            let resp = race_cancel(
                &self.cancel,
                self.rpc_list_seq_since(pt, repo_key, cursor, DELTA_PAGE_SIZE),
            )
            .await??;
            if !resp.ok || resp.entries.is_empty() {
                break;
            }
            let mut barrier_ids = Vec::new();
            let mut max_s = cursor;
            for entry in &resp.entries {
                max_s = max_s.max(entry.seq);
                let obj_id = parse_wire_seq_object_id(entry)?;
                if matches!(obj_id.kind, ObjectKind::Data | ObjectKind::Keys) {
                    barrier_ids.push(obj_id);
                }
            }
            let _ = self
                .fetch_object_batch(pt, guard, repo_key, barrier_ids)
                .await?;
            if !resp.has_more || max_s <= cursor {
                break;
            }
            cursor = max_s;
        }
        Ok(())
    }

    /// Runs an on-demand additive anti-entropy pass across all replicated repositories.
    pub async fn reconcile_all_now(&self) -> Result<ReconcileReport, String> {
        if self.cancel.is_cancelled() {
            return Err("replication engine shutting down".to_string());
        }
        let pt = self
            .transport()
            .filter(|p| p.is_connected())
            .ok_or_else(|| "peer is not connected".to_string())?;
        let groups = self.replicated_group_names();
        if groups.is_empty() {
            return Ok(ReconcileReport::default());
        }
        let repos_resp = race_cancel(&self.cancel, self.rpc_list_repos(&pt, groups))
            .await
            .map_err(|e| format!("ListRepos failed: {e}"))?
            .map_err(|e| format!("ListRepos failed: {e}"))?;
        if !repos_resp.ok {
            return Err(repos_resp
                .error
                .unwrap_or_else(|| "ListRepos failed".to_string()));
        }

        let mut total = ReconcileReport::default();
        for info in repos_resp.repos {
            if self.cancel.is_cancelled() {
                return Err("replication engine shutting down".to_string());
            }
            let rk = ObjectRepo {
                group: info.group,
                repo: info.repo,
            };
            if self.replicated_local_pack_size(&rk.group, &rk.repo).is_err() {
                continue;
            }
            let sub = self
                .bootstrap_repo(&rk, false)
                .await
                .map_err(|e| format!("reconcile {rk}: {e}"))?;
            total.repos_checked += sub.repos_checked;
            total.repos_bootstrapped += sub.repos_bootstrapped;
            total.blobs_fetched += sub.blobs_fetched;
            total.bytes_fetched += sub.bytes_fetched;
        }
        Ok(total)
    }

    // -------------------------------------------------------------------------
    // Break-Glass Fencing & Rebootstrap
    // -------------------------------------------------------------------------

    /// Bumps `cluster_epoch` and sets `standalone_mode = true`, fencing off an unreachable peer.
    pub async fn enable_break_glass_standalone(&self) -> Result<ClusterMeta, StorageError> {
        let meta = self.peer_state.bump_epoch_standalone()?;
        if let Some(pt) = self.transport() {
            pt.force_disconnect_for_epoch_change(b"break-glass standalone enabled")
                .await;
        }
        Ok(meta)
    }

    pub fn exit_standalone_mode(&self) -> Result<ClusterMeta, StorageError> {
        self.peer_state.update_meta(|m| {
            m.standalone_mode = false;
            Ok(())
        })
    }

    /// Adopts the peer's higher `cluster_epoch`, clears standalone mode, reconnects,
    /// trashes deleted repos, and reconciles cleanly from the authoritative peer.
    pub async fn rebootstrap_from_peer(
        &self,
        target_epoch: Option<u64>,
    ) -> Result<ReconcileReport, String> {
        let Some(pt) = self.transport() else {
            return Err("peer transport is not running".to_string());
        };
        let new_epoch = target_epoch
            .or_else(|| pt.status().peer_cluster_epoch)
            .ok_or_else(|| {
                "unknown peer cluster epoch: provide explicit epoch or wait for peer handshake"
                    .to_string()
            })?;

        self.peer_state
            .update_meta(|m| {
                m.cluster_epoch = new_epoch;
                m.standalone_mode = false;
                Ok(())
            })
            .map_err(|e| format!("update cluster_meta: {e}"))?;
        self.peer_state
            .reset_all_cursors_for_rebootstrap()
            .map_err(|e| format!("reset cursors: {e}"))?;
        self.repo_metrics.write().clear();

        pt.reset_rebootstrap_state().await;
        let wait_dur = self.peer_cfg.sync_timeout.max(Duration::from_secs(5));
        if !pt.wait_connected(wait_dur).await {
            return Err("timed out waiting for peer reconnect after epoch update".to_string());
        }

        if self.cancel.is_cancelled() {
            return Err("replication engine shutting down".to_string());
        }
        let groups = self.replicated_group_names();
        let peer_repos_resp = race_cancel(&self.cancel, self.rpc_list_repos(&pt, groups.clone()))
            .await
            .map_err(|e| format!("ListRepos failed: {e}"))?
            .map_err(|e| format!("ListRepos failed: {e}"))?;
        if !peer_repos_resp.ok {
            return Err(peer_repos_resp
                .error
                .unwrap_or_else(|| "ListRepos failed".to_string()));
        }

        let peer_repo_set: HashSet<ObjectRepo> = peer_repos_resp
            .repos
            .iter()
            .filter(|r| self.replicated_local_pack_size(&r.group, &r.repo).is_ok())
            .map(|r| ObjectRepo {
                group: r.group.clone(),
                repo: r.repo.clone(),
            })
            .collect();

        let mut total = ReconcileReport::default();

        // Trash any local replicated repository that no longer exists on the authoritative peer.
        let local_repos = self
            .storage
            .local()
            .list_local_repos_in_groups(&groups)
            .await
            .map_err(|e| format!("list local repos: {e}"))?;
        for local_rk in local_repos {
            if self.cancel.is_cancelled() {
                return Err("replication engine shutting down".to_string());
            }
            if !peer_repo_set.contains(&local_rk) {
                let del_lock = self.sync_delete_lock(&local_rk);
                let _del_g = del_lock.lock().await;
                let pull_lock = self.repo_pull_lock(&local_rk);
                let _pull_g = pull_lock.lock().await;
                if self.storage.local().delete_repo(&local_rk).await.is_ok() {
                    self.remove_repo_tracking(&local_rk);
                    total.extra_repos_trashed += 1;
                }
            }
        }

        for rk in peer_repo_set {
            if self.cancel.is_cancelled() {
                return Err("replication engine shutting down".to_string());
            }
            let sub = self
                .bootstrap_repo(&rk, true)
                .await
                .map_err(|e| format!("rebootstrap {rk}: {e}"))?;
            total.repos_checked += sub.repos_checked;
            total.repos_bootstrapped += sub.repos_bootstrapped;
            total.blobs_fetched += sub.blobs_fetched;
            total.bytes_fetched += sub.bytes_fetched;
            total.extra_blobs_deleted += sub.extra_blobs_deleted;
        }

        Ok(total)
    }

    // -------------------------------------------------------------------------
    // Synchronous Peer-First Operations (`sync_delete_lock` Hierarchy)
    // -------------------------------------------------------------------------

    /// Executes synchronous peer-first non-lock blob `DELETE`.
    pub async fn sync_delete_blob(
        &self,
        repo_key: &ObjectRepo,
        pack_target_size: u64,
        obj_id: &ObjectId,
    ) -> Result<u64, SyncOpError> {
        if obj_id.kind == ObjectKind::Locks {
            return Err(SyncOpError::Storage(StorageError::InvalidInput(
                "locks must use mirror_lock_delete".to_string(),
            )));
        }

        let lock = self.sync_delete_lock(repo_key);
        let mut sync_guard = lock.lock().await;

        if self.peer_state.meta().standalone_mode {
            let guard = self.storage.local().open_repo(repo_key, pack_target_size).await?;
            let deleted = guard.delete_blob(obj_id).await?;
            let _ = guard.flush().await;
            self.storage.invalidate_free_bytes_cache();
            telemetry::record_peer_sync_op("delete", "standalone");
            return Ok(deleted);
        }

        let pt = match self.connected_transport() {
            Ok(pt) => pt,
            Err(e) => {
                telemetry::record_peer_sync_op("delete", "offline_503");
                return Err(e);
            }
        };

        let deadline = tokio::time::Instant::now() + self.peer_cfg.sync_timeout;

        loop {
            if !pt.is_connected() {
                telemetry::record_peer_sync_op("delete", "offline_503");
                return Err(SyncOpError::Offline503(
                    "peer disconnected during sync delete".to_string(),
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                telemetry::record_peer_sync_op("delete", "timeout");
                return Err(SyncOpError::Timeout503(format!(
                    "peer delete timed out after {:?}",
                    self.peer_cfg.sync_timeout
                )));
            }

            // 1. Bidirectional catch-up: pull peer's local writes before PeerDelete.
            let expected_peer_max_seq = match self.pull_repo_delta(repo_key).await {
                Ok(seq) => seq,
                Err(PeerError::NotConnected | PeerError::NeedsRebootstrap) => {
                    telemetry::record_peer_sync_op("delete", "offline_503");
                    return Err(SyncOpError::Offline503(
                        "peer connection lost during catch-up".to_string(),
                    ));
                }
                Err(e) => {
                    telemetry::record_peer_sync_op("delete", "offline_503");
                    return Err(SyncOpError::Offline503(e.to_string()));
                }
            };

            // 2. Ensure peer has acknowledged all of our local writes so it can't resurrect/miss deletes.
            let guard = self
                .storage
                .local()
                .open_repo(repo_key, pack_target_size)
                .await?;
            let local_max = guard.max_local_seq()?;
            drop(guard);

            while self.peer_acked_seq_for(repo_key) < local_max {
                if !pt.is_connected() {
                    telemetry::record_peer_sync_op("delete", "offline_503");
                    return Err(SyncOpError::Offline503(
                        "peer disconnected while awaiting replication ack".to_string(),
                    ));
                }
                if tokio::time::Instant::now() >= deadline {
                    telemetry::record_peer_sync_op("delete", "timeout");
                    return Err(SyncOpError::Timeout503(
                        "timed out waiting for peer to catch up local writes".to_string(),
                    ));
                }

                if let Ok(ack) = self
                    .send_seq_notify(
                        &pt,
                        repo_key,
                        local_max,
                        Some(expected_peer_max_seq),
                    )
                    .await
                {
                    self.record_peer_ack(repo_key, ack.peer_pulled_seq);
                    if self.peer_acked_seq_for(repo_key) >= local_max {
                        break;
                    }
                }

                let wait_slice = tokio::time::Instant::now() + Duration::from_millis(250);
                let wake_at = wait_slice.min(deadline);
                tokio::select! {
                    _ = self.cancel.cancelled() => {
                        return Err(SyncOpError::Offline503("shutting down".to_string()));
                    }
                    _ = self.ack_notify.notified() => {}
                    _ = tokio::time::sleep_until(wake_at) => {}
                }
            }

            // 3. Peer-first durable delete.
            let req = PeerDeleteRequest {
                group: repo_key.group.clone(),
                repo: repo_key.repo.clone(),
                kind: obj_id.kind as u8,
                sha256_hex: obj_id.id.map(hex::encode),
                expected_peer_max_seq,
            };

            let resp = match self.rpc_peer_delete(&pt, &req).await {
                Ok(r) => r,
                Err(PeerError::NotConnected | PeerError::NeedsRebootstrap) => {
                    telemetry::record_peer_sync_op("delete", "offline_503");
                    return Err(SyncOpError::Offline503(
                        "peer disconnected before delete ack".to_string(),
                    ));
                }
                Err(e) => {
                    telemetry::record_peer_sync_op("delete", "offline_503");
                    return Err(SyncOpError::Offline503(e.to_string()));
                }
            };

            if resp.ok {
                let guard = self
                    .storage
                    .local()
                    .open_repo(repo_key, pack_target_size)
                    .await?;
                let deleted = guard.delete_blob(obj_id).await?;
                let _ = guard.flush().await;
                self.storage.invalidate_free_bytes_cache();
                telemetry::record_peer_sync_op("delete", "ok");
                return Ok(deleted);
            }

            match resp.code.as_deref() {
                Some("seq_advanced") => continue,
                Some("busy") => {
                    // Release sync_delete_lock before asymmetric backoff to avoid dual-node deadlock.
                    drop(sync_guard);
                    let my_id = self.peer_state.meta().node_id;
                    let peer_id_bigger = pt
                        .status()
                        .peer_node_id_hex
                        .and_then(|h| hex::decode(h).ok())
                        .is_some_and(|b| b.as_slice() > my_id.as_slice());
                    let backoff = if peer_id_bigger {
                        Duration::from_millis(50)
                    } else {
                        Duration::from_millis(10)
                    };
                    tokio::time::sleep(backoff).await;
                    sync_guard = lock.lock().await;
                }
                Some("repo_not_found") => {
                    let guard = self
                        .storage
                        .local()
                        .open_repo(repo_key, pack_target_size)
                        .await?;
                    if guard.head_blob(obj_id).is_err() {
                        return Err(SyncOpError::Storage(StorageError::NotFound(format!(
                            "blob {obj_id:?}"
                        ))));
                    }
                    telemetry::record_peer_sync_op("delete", "offline_503");
                    return Err(SyncOpError::Offline503(
                        "peer repository missing during delete".to_string(),
                    ));
                }
                _ => {
                    telemetry::record_peer_sync_op("delete", "error");
                    return Err(SyncOpError::Offline503(
                        resp.error.unwrap_or_else(|| "peer delete failed".into()),
                    ));
                }
            }
        }
    }

    /// Executes synchronous peer-first repository creation (`POST /{repo}/?create=true`).
    pub async fn sync_create_repo(
        &self,
        repo_key: &ObjectRepo,
        pack_target_size: u64,
    ) -> Result<(), SyncOpError> {
        if self.peer_state.meta().standalone_mode {
            self.storage
                .local()
                .create_repo(repo_key, pack_target_size)
                .await?;
            let _ = self.peer_state.set_cursor(
                &repo_key.group,
                &repo_key.repo,
                &PeerRepoCursor::default(),
            );
            telemetry::record_peer_sync_op("create_repo", "standalone");
            return Ok(());
        }

        let pt = match self.connected_transport() {
            Ok(pt) => pt,
            Err(e) => {
                telemetry::record_peer_sync_op("create_repo", "offline_503");
                return Err(e);
            }
        };

        let req = PeerCreateRepoRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
        };
        let resp = self
            .rpc_peer_create_repo(&pt, &req)
            .await
            .map_err(|e| {
                telemetry::record_peer_sync_op("create_repo", "offline_503");
                SyncOpError::Offline503(e.to_string())
            })?;

        if !resp.ok {
            if resp.code.as_deref() == Some("already_exists") {
                telemetry::record_peer_sync_op("create_repo", "conflict");
                return Err(SyncOpError::Storage(StorageError::RepoAlreadyExists(
                    repo_key.to_string(),
                )));
            }
            telemetry::record_peer_sync_op("create_repo", "offline_503");
            return Err(SyncOpError::Offline503(
                resp.error.unwrap_or_else(|| "PeerCreateRepo failed".into()),
            ));
        }

        self.storage
            .local()
            .create_repo(repo_key, pack_target_size)
            .await?;
        let cursor = PeerRepoCursor {
            last_sync_unix: unix_now_secs(),
            ..Default::default()
        };
        let _ = self
            .peer_state
            .set_cursor(&repo_key.group, &repo_key.repo, &cursor);
        self.update_repo_metric(repo_key, |m| {
            m.state = RepoSyncState::Synced;
        });
        telemetry::record_peer_sync_op("create_repo", "ok");
        Ok(())
    }

    /// Executes synchronous peer-first `/config` write (`POST /{repo}/config`).
    pub async fn sync_put_config(
        &self,
        repo_key: &ObjectRepo,
        pack_target_size: u64,
        data: &[u8],
    ) -> Result<(), SyncOpError> {
        let sha = sha256_bytes(data);

        if self.peer_state.meta().standalone_mode {
            let guard = self.storage.local().open_repo(repo_key, pack_target_size).await?;
            guard.put_blob_bytes(ObjectId::config(), data).await?;
            let _ = guard.flush().await;
            let local_max = guard.max_local_seq().unwrap_or(0);
            self.storage.invalidate_free_bytes_cache();
            self.notify_local_write(repo_key.clone(), local_max);
            telemetry::record_peer_sync_op("put_config", "standalone");
            return Ok(());
        }

        let pt = match self.connected_transport() {
            Ok(pt) => pt,
            Err(e) => {
                telemetry::record_peer_sync_op("put_config", "offline_503");
                return Err(e);
            }
        };

        let req = PeerPutConfigRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
            payload_len: data.len() as u64,
            sha256_hex: hex::encode(sha),
        };
        let resp = self
            .rpc_peer_put_config(&pt, &req, data)
            .await
            .map_err(|e| {
                telemetry::record_peer_sync_op("put_config", "offline_503");
                SyncOpError::Offline503(e.to_string())
            })?;
        if !resp.ok {
            if resp.code.as_deref() == Some("repo_not_found") {
                return Err(SyncOpError::Storage(StorageError::NotFound(format!(
                    "repository {repo_key} does not exist"
                ))));
            }
            telemetry::record_peer_sync_op("put_config", "error");
            return Err(SyncOpError::Offline503(
                resp.error.unwrap_or_else(|| "PeerPutConfig failed".into()),
            ));
        }

        let guard = self.storage.local().open_repo(repo_key, pack_target_size).await?;
        guard.put_blob_bytes(ObjectId::config(), data).await?;
        let _ = guard.flush().await;
        let local_max = guard.max_local_seq().unwrap_or(0);
        self.storage.invalidate_free_bytes_cache();
        self.notify_local_write(repo_key.clone(), local_max);
        telemetry::record_peer_sync_op("put_config", "ok");
        Ok(())
    }

    /// Executes synchronous peer-first repository soft-delete (`DELETE /{repo}/`).
    pub async fn sync_soft_delete_repo(&self, repo_key: &ObjectRepo) -> Result<(), SyncOpError> {
        let del_lock = self.sync_delete_lock(repo_key);
        let _del_g = del_lock.lock().await;
        let pull_lock = self.repo_pull_lock(repo_key);
        let _pull_g = pull_lock.lock().await;

        if self.peer_state.meta().standalone_mode {
            let _ = self.storage.local().delete_repo(repo_key).await?;
            self.remove_repo_tracking(repo_key);
            self.storage.invalidate_free_bytes_cache();
            telemetry::record_peer_sync_op("soft_delete_repo", "standalone");
            return Ok(());
        }

        let pt = match self.connected_transport() {
            Ok(pt) => pt,
            Err(e) => {
                telemetry::record_peer_sync_op("soft_delete_repo", "offline_503");
                return Err(e);
            }
        };

        let req = PeerSoftDeleteRepoRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
        };
        let resp = self
            .rpc_peer_soft_delete_repo(&pt, &req)
            .await
            .map_err(|e| {
                telemetry::record_peer_sync_op("soft_delete_repo", "offline_503");
                SyncOpError::Offline503(e.to_string())
            })?;

        if !resp.ok {
            if resp.code.as_deref() == Some("busy") {
                telemetry::record_peer_sync_op("soft_delete_repo", "conflict");
                return Err(SyncOpError::Conflict409(
                    resp.error
                        .unwrap_or_else(|| "repository busy on peer".to_string()),
                ));
            }
            telemetry::record_peer_sync_op("soft_delete_repo", "offline_503");
            return Err(SyncOpError::Offline503(
                resp.error
                    .unwrap_or_else(|| "PeerSoftDeleteRepo failed".into()),
            ));
        }

        let local_res = self.storage.local().delete_repo(repo_key).await;
        match local_res {
            Ok(_) => {
                self.remove_repo_tracking(repo_key);
                self.storage.invalidate_free_bytes_cache();
                telemetry::record_peer_sync_op("soft_delete_repo", "ok");
                Ok(())
            }
            Err(StorageError::NotFound(msg)) => {
                self.remove_repo_tracking(repo_key);
                if resp.not_found {
                    Err(SyncOpError::Storage(StorageError::NotFound(msg)))
                } else {
                    telemetry::record_peer_sync_op("soft_delete_repo", "ok");
                    Ok(())
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    // -------------------------------------------------------------------------
    // Online `locks/*` Visibility (Best-Effort / 2s Timeout)
    // -------------------------------------------------------------------------

    pub async fn mirror_lock_put(&self, repo_key: &ObjectRepo, digest: [u8; 32], data: &[u8]) {
        let Some(pt) = self.transport() else {
            return;
        };
        if !pt.is_connected() {
            return;
        }
        let req = PeerLockPutRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
            sha256_hex: hex::encode(digest),
            payload_len: data.len() as u64,
        };
        let fut = async {
            let (mut send, mut recv) = pt.open_bi().await?;
            write_frame_header(&mut send, PeerOp::PeerLockPut, &req).await?;
            send.write_all(data).await.map_err(WireError::from)?;
            send.finish().map_err(|_| PeerError::NotConnected)?;
            let _resp: PeerLockPutResponse = read_typed_frame(&mut recv, PeerOp::PeerLockPut).await?;
            Ok::<(), PeerError>(())
        };
        let _ = tokio::time::timeout(LOCK_RPC_TIMEOUT, fut).await;
    }

    /// Best-effort lock delete on peer; returns `true` iff the peer deleted a lock.
    pub async fn mirror_lock_delete(&self, repo_key: &ObjectRepo, digest: [u8; 32]) -> bool {
        let Some(pt) = self.transport() else {
            return false;
        };
        if !pt.is_connected() {
            return false;
        }
        let req = PeerLockDeleteRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
            sha256_hex: hex::encode(digest),
        };
        let fut = async {
            let (mut send, mut recv) = pt.open_bi().await?;
            write_frame_header(&mut send, PeerOp::PeerLockDelete, &req).await?;
            send.finish().map_err(|_| PeerError::NotConnected)?;
            let resp: PeerLockDeleteResponse =
                read_typed_frame(&mut recv, PeerOp::PeerLockDelete).await?;
            Ok::<bool, PeerError>(resp.ok && resp.deleted)
        };
        tokio::time::timeout(LOCK_RPC_TIMEOUT, fut)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(false)
    }

    /// Returns sorted union of local `locks` entries and peer `locks` entries when connected.
    pub async fn union_lock_list(
        &self,
        repo_key: &ObjectRepo,
        local_entries: Vec<BlobEntry>,
    ) -> Vec<BlobEntry> {
        let Some(pt) = self.transport() else {
            return local_entries;
        };
        if !pt.is_connected() {
            return local_entries;
        }
        let req = PeerLockListRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
        };
        let fut = async {
            let (mut send, mut recv) = pt.open_bi().await?;
            write_frame_header(&mut send, PeerOp::PeerLockList, &req).await?;
            send.finish().map_err(|_| PeerError::NotConnected)?;
            let resp: PeerLockListResponse =
                read_typed_frame(&mut recv, PeerOp::PeerLockList).await?;
            Ok::<PeerLockListResponse, PeerError>(resp)
        };
        let Ok(Ok(resp)) = tokio::time::timeout(LOCK_RPC_TIMEOUT, fut).await else {
            return local_entries;
        };
        if !resp.ok {
            return local_entries;
        }

        let mut merged: HashMap<String, u64> =
            local_entries.into_iter().map(|e| (e.name, e.size)).collect();
        for remote in resp.entries {
            merged
                .entry(remote.sha256_hex)
                .or_insert(remote.payload_len);
        }
        let mut out: Vec<BlobEntry> = merged
            .into_iter()
            .map(|(name, size)| BlobEntry { name, size })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Fallback lock fetch from peer when a lock listed in union view is absent locally.
    pub async fn fallback_lock_get(&self, repo_key: &ObjectRepo, digest: [u8; 32]) -> Option<Bytes> {
        let pt = self.transport()?;
        if !pt.is_connected() {
            return None;
        }
        let req = PeerLockGetRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
            sha256_hex: hex::encode(digest),
        };
        let fut = async {
            let (mut send, mut recv) = pt.open_bi().await?;
            write_frame_header(&mut send, PeerOp::PeerLockGet, &req).await?;
            send.finish().map_err(|_| PeerError::NotConnected)?;
            let hdr: PeerLockGetResponseHeader =
                read_typed_frame(&mut recv, PeerOp::PeerLockGet).await?;
            if !hdr.ok || hdr.not_found {
                return Ok::<Option<Bytes>, PeerError>(None);
            }
            if hdr.payload_len > 16 * 1024 * 1024 {
                return Ok(None);
            }
            let mut buf = Vec::with_capacity(hdr.payload_len as usize);
            stream_copy_with_sha256(&mut recv, &mut buf, hdr.payload_len, Some(&digest)).await?;
            Ok(Some(Bytes::from(buf)))
        };
        tokio::time::timeout(LOCK_RPC_TIMEOUT, fut)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()
    }

    // -------------------------------------------------------------------------
    // Transparent Read-Time & Verify Self-Healing
    // -------------------------------------------------------------------------

    /// Fetches a corrupt/missing pack blob from the connected peer, verifies SHA-256,
    /// atomically heals the local pack & index, and increments `megarest_peer_healed_blobs_total`.
    pub async fn heal_blob_from_peer(
        &self,
        repo_key: &ObjectRepo,
        pack_target_size: u64,
        obj_id: &ObjectId,
    ) -> Result<(), String> {
        let pt = self
            .connected_transport()
            .map_err(|e| format!("cannot self-heal while disconnected: {e}"))?;
        let guard = Arc::new(
            self.storage
                .local()
                .open_repo(repo_key, pack_target_size)
                .await
                .map_err(|e| format!("open repo for heal: {e}"))?,
        );
        let permit = self
            .fetch_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "replicator shutting down".to_string())?;
        let outcome = fetch_and_commit_blob_with_permit(
            &pt,
            &self.storage,
            &self.bandwidth,
            &self.pipeline,
            &self.cancel,
            &guard,
            repo_key,
            *obj_id,
            true,
        )
        .await
        .map_err(|e| format!("peer self-heal failed: {e}"))?;
        drop(permit);

        match outcome {
            FetchOutcome::Written(_) => {
                telemetry::record_peer_healed_blob();
                tracing::warn!(
                    repo = %repo_key,
                    kind = %obj_id.kind,
                    id = ?obj_id.id.map(hex::encode),
                    "healed corrupt local blob transparently from peer"
                );
                Ok(())
            }
            FetchOutcome::AlreadyPresent => Ok(()),
            FetchOutcome::NotFoundOnPeer => {
                Err("corrupt blob is not present on peer".to_string())
            }
        }
    }

    /// Runs `LocalRepo::verify` and automatically attempts peer self-healing for any corrupt blobs.
    pub async fn verify_and_heal_repo(
        &self,
        repo_key: &ObjectRepo,
        pack_target_size: u64,
        cancel: CancellationToken,
    ) -> Result<VerifyHealReport, StorageError> {
        let guard = self.storage.local().open_repo(repo_key, pack_target_size).await?;
        let (vrep, corrupt_ids) = guard.verify_with_corrupt_ids(cancel, None).await?;
        drop(guard);

        let mut report = VerifyHealReport {
            blobs_verified: vrep.blobs_verified,
            corrupt_found: corrupt_ids.len() as u64,
            blobs_healed: 0,
            heal_failures: Vec::new(),
        };

        for id in corrupt_ids {
            match self.heal_blob_from_peer(repo_key, pack_target_size, &id).await {
                Ok(()) => report.blobs_healed += 1,
                Err(msg) => report.heal_failures.push(format!("{id:?}: {msg}")),
            }
        }

        Ok(report)
    }

    // -------------------------------------------------------------------------
    // Outbound Client RPC Helpers
    // -------------------------------------------------------------------------

    async fn rpc_list_repos(
        &self,
        pt: &PeerTransport,
        groups: Vec<String>,
    ) -> Result<ListReposResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        let req = ListReposRequest { groups };
        write_frame_header(&mut send, PeerOp::ListRepos, &req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::ListRepos).await?)
    }

    async fn rpc_list_seq_since(
        &self,
        pt: &PeerTransport,
        repo_key: &ObjectRepo,
        after_seq: u64,
        limit: usize,
    ) -> Result<ListSeqSinceResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        let req = ListSeqSinceRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
            after_seq,
            limit,
        };
        write_frame_header(&mut send, PeerOp::ListSeqSince, &req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::ListSeqSince).await?)
    }

    async fn rpc_list_kind_hashes(
        &self,
        pt: &PeerTransport,
        repo_key: &ObjectRepo,
        kind: ObjectKind,
        after_hex: Option<&str>,
        limit: usize,
    ) -> Result<ListKindHashesResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        let req = ListKindHashesRequest {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
            kind: kind as u8,
            after_hex: after_hex.map(ToOwned::to_owned),
            limit,
        };
        write_frame_header(&mut send, PeerOp::ListKindHashes, &req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::ListKindHashes).await?)
    }

    async fn send_seq_notify(
        &self,
        pt: &PeerTransport,
        repo_key: &ObjectRepo,
        max_local_seq: u64,
        ack_peer_pulled_seq: Option<u64>,
    ) -> Result<SeqNotifyAck, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        let msg = SeqNotifyMessage {
            group: repo_key.group.clone(),
            repo: repo_key.repo.clone(),
            max_local_seq,
            ack_peer_pulled_seq,
        };
        write_frame_header(&mut send, PeerOp::SeqNotify, &msg).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::SeqNotify).await?)
    }

    async fn rpc_peer_delete(
        &self,
        pt: &PeerTransport,
        req: &PeerDeleteRequest,
    ) -> Result<PeerDeleteResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        write_frame_header(&mut send, PeerOp::PeerDelete, req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::PeerDelete).await?)
    }

    async fn rpc_peer_create_repo(
        &self,
        pt: &PeerTransport,
        req: &PeerCreateRepoRequest,
    ) -> Result<PeerCreateRepoResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        write_frame_header(&mut send, PeerOp::PeerCreateRepo, req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::PeerCreateRepo).await?)
    }

    async fn rpc_peer_put_config(
        &self,
        pt: &PeerTransport,
        req: &PeerPutConfigRequest,
        data: &[u8],
    ) -> Result<PeerPutConfigResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        write_frame_header(&mut send, PeerOp::PeerPutConfig, req).await?;
        send.write_all(data).await.map_err(WireError::from)?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::PeerPutConfig).await?)
    }

    async fn rpc_peer_soft_delete_repo(
        &self,
        pt: &PeerTransport,
        req: &PeerSoftDeleteRepoRequest,
    ) -> Result<PeerSoftDeleteRepoResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        write_frame_header(&mut send, PeerOp::PeerSoftDeleteRepo, req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::PeerSoftDeleteRepo).await?)
    }

    async fn rpc_config_push(
        &self,
        pt: &PeerTransport,
        req: &ConfigPushRequest,
    ) -> Result<ConfigPushResponse, PeerError> {
        let (mut send, mut recv) = pt.open_bi().await?;
        write_frame_header(&mut send, PeerOp::ConfigPush, req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::ConfigPush).await?)
    }

    // -------------------------------------------------------------------------
    // Server-Side Inbound RPC Handlers
    // -------------------------------------------------------------------------

    async fn handle_list_repos(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: ListReposRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::ListRepos,
                    &ListReposResponse {
                        ok: false,
                        error: Some(format!("bad ListRepos request: {e}")),
                        repos: Vec::new(),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let all_replicated = self.replicated_group_names();
        let target_groups: Vec<String> = if req.groups.is_empty() {
            all_replicated
        } else {
            let allow: HashSet<&str> = all_replicated.iter().map(String::as_str).collect();
            req.groups
                .into_iter()
                .filter(|g| allow.contains(g.as_str()))
                .collect()
        };

        let repos = match self
            .storage
            .local()
            .list_local_repos_in_groups(&target_groups)
            .await
        {
            Ok(list) => list,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::ListRepos,
                    &ListReposResponse {
                        ok: false,
                        error: Some(e.to_string()),
                        repos: Vec::new(),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let mut infos = Vec::with_capacity(repos.len());
        for rk in repos {
            let Ok(pack_target_size) = self.replicated_local_pack_size(&rk.group, &rk.repo) else {
                continue;
            };
            let Ok(guard) = self.storage.local().open_repo(&rk, pack_target_size).await else {
                continue;
            };
            let max_local_seq = guard.max_local_seq().unwrap_or(0);
            let has_config = guard.head_blob(&ObjectId::config()).is_ok();
            let logical_bytes = guard.stats_snapshot().logical_bytes;
            infos.push(RepoHeadInfo {
                group: rk.group,
                repo: rk.repo,
                max_local_seq,
                has_config,
                logical_bytes,
            });
        }

        let _ = write_frame_header(
            &mut send,
            PeerOp::ListRepos,
            &ListReposResponse {
                ok: true,
                error: None,
                repos: infos,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_list_seq_since(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: ListSeqSinceRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_list_seq_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        let pack_target_size = match self.replicated_local_pack_size(&req.group, &req.repo) {
            Ok(s) => s,
            Err((code, msg)) => {
                let _ = send_list_seq_err(&mut send, code, msg).await;
                return;
            }
        };
        let repo_key = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        self.record_peer_ack(&repo_key, req.after_seq);

        let guard = match self.storage.local().open_repo(&repo_key, pack_target_size).await {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_list_seq_err(&mut send, "repo_not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_list_seq_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        let limit = req.limit.clamp(1, 2000);
        let (peer_max_local_seq, entries, has_more) = match guard.list_local_seq_since(req.after_seq, limit)
        {
            Ok(v) => v,
            Err(e) => {
                let _ = send_list_seq_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        let wire_entries: Vec<WireSeqEntry> = entries
            .into_iter()
            .filter(|e| e.op == SeqEntryOp::Put)
            .map(|e| WireSeqEntry {
                seq: e.seq,
                kind: e.kind as u8,
                sha256_hex: e.sha256.map(hex::encode),
                payload_len: e.payload_len,
            })
            .collect();

        let _ = write_frame_header(
            &mut send,
            PeerOp::ListSeqSince,
            &ListSeqSinceResponse {
                ok: true,
                code: None,
                error: None,
                peer_max_local_seq,
                has_more,
                entries: wire_entries,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_list_kind_hashes(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: ListKindHashesRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_list_hashes_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        let pack_target_size = match self.replicated_local_pack_size(&req.group, &req.repo) {
            Ok(s) => s,
            Err((code, msg)) => {
                let _ = send_list_hashes_err(&mut send, code, msg).await;
                return;
            }
        };
        let Some(kind) = ObjectKind::from_u8(req.kind) else {
            let _ = send_list_hashes_err(&mut send, "invalid_input", "unknown object kind".into())
                .await;
            return;
        };
        if kind == ObjectKind::Locks {
            let _ = send_list_hashes_err(
                &mut send,
                "invalid_input",
                "locks use PeerLockList".into(),
            )
            .await;
            return;
        }
        let repo_key = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let guard = match self.storage.local().open_repo(&repo_key, pack_target_size).await {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_list_hashes_err(&mut send, "repo_not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_list_hashes_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        let limit = req.limit.clamp(1, 2000);
        let (peer_max_local_seq, list, has_more) =
            match guard.list_kind_hashes(kind, req.after_hex.as_deref(), limit) {
                Ok(v) => v,
                Err(e) => {
                    let _ = send_list_hashes_err(&mut send, "storage_error", e.to_string()).await;
                    return;
                }
            };

        let entries = list
            .into_iter()
            .map(|(sha256_hex, payload_len)| WireBlobHash {
                sha256_hex,
                payload_len,
            })
            .collect();

        let _ = write_frame_header(
            &mut send,
            PeerOp::ListKindHashes,
            &ListKindHashesResponse {
                ok: true,
                code: None,
                error: None,
                peer_max_local_seq,
                has_more,
                entries,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_fetch_blob(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        if self.cancel.is_cancelled() {
            let _ = send.reset(1u32.into());
            return;
        }
        let req: FetchBlobRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_fetch_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        let pack_target_size = match self.replicated_local_pack_size(&req.group, &req.repo) {
            Ok(s) => s,
            Err((code, msg)) => {
                let _ = send_fetch_err(&mut send, code, msg).await;
                return;
            }
        };
        let obj_id = match parse_wire_object_id(req.kind, req.sha256_hex.as_deref()) {
            Ok(id) if id.kind != ObjectKind::Locks => id,
            Ok(_) => {
                let _ = send_fetch_err(
                    &mut send,
                    "invalid_input",
                    "locks use PeerLockGet".into(),
                )
                .await;
                return;
            }
            Err(msg) => {
                let _ = send_fetch_err(&mut send, "invalid_input", msg).await;
                return;
            }
        };

        let repo_key = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let _in_flight = InFlightGuard::enter(&self.pipeline.out_in_flight);
        let t_open = Instant::now();
        let guard = self.storage.local().open_repo(&repo_key, pack_target_size).await;
        add_us(&self.pipeline.out_open_index_us, t_open.elapsed());
        let guard = match guard {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_fetch_err(&mut send, "repo_not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_fetch_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        if obj_id.kind == ObjectKind::Config {
            let t_read = Instant::now();
            let size = match guard.head_blob(&obj_id) {
                Ok(s) => s,
                Err(StorageError::NotFound(m)) => {
                    let _ = send_fetch_err(&mut send, "not_found", m).await;
                    return;
                }
                Err(e) => {
                    let _ = send_fetch_err(&mut send, "storage_error", e.to_string()).await;
                    return;
                }
            };
            let bytes = match guard.read_blob_range(&obj_id, 0, size).await {
                Ok(b) => b,
                Err(StorageError::NotFound(m)) => {
                    let _ = send_fetch_err(&mut send, "not_found", m).await;
                    return;
                }
                Err(e) => {
                    let _ = send_fetch_err(&mut send, "corrupt", e.to_string()).await;
                    return;
                }
            };
            add_us(&self.pipeline.out_disk_read_us, t_read.elapsed());
            let sha = sha256_bytes(&bytes);
            let payload_len = bytes.len() as u64;
            let t_write = Instant::now();
            let wrote_ok = write_frame_header(
                &mut send,
                PeerOp::FetchBlob,
                &FetchBlobResponseHeader {
                    ok: true,
                    code: None,
                    error: None,
                    payload_len,
                    sha256_hex: Some(hex::encode(sha)),
                },
            )
            .await
            .is_ok()
                && matches!(
                    race_cancel(&self.cancel, send.write_chunk(bytes)).await,
                    Ok(Ok(()))
                );
            add_us(&self.pipeline.out_quic_write_us, t_write.elapsed());
            if wrote_ok {
                self.pipeline.out_chunks.fetch_add(1, Ordering::Relaxed);
                let t_fin = Instant::now();
                let fin_ok = send.finish().is_ok();
                add_us(&self.pipeline.out_finish_us, t_fin.elapsed());
                if fin_ok {
                    self.pipeline.out_blobs.fetch_add(1, Ordering::Relaxed);
                    self.pipeline.out_bytes.fetch_add(payload_len, Ordering::Relaxed);
                    telemetry::record_peer_replicated("out", 1, payload_len);
                } else {
                    let _ = send.reset(1u32.into());
                }
            } else {
                let _ = send.reset(1u32.into());
                let _ = send.finish();
            }
            return;
        }

        let t_read = Instant::now();
        let stream_res = guard.stream_blob_uncached(&obj_id).await;
        add_us(&self.pipeline.out_disk_read_us, t_read.elapsed());
        let (payload_len, first_chunk, rx_opt) = match stream_res {
            Ok(v) => v,
            Err(StorageError::NotFound(m)) => {
                let _ = send_fetch_err(&mut send, "not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_fetch_err(&mut send, "corrupt", e.to_string()).await;
                return;
            }
        };

        let t_write_hdr = Instant::now();
        let hdr_res = write_frame_header(
            &mut send,
            PeerOp::FetchBlob,
            &FetchBlobResponseHeader {
                ok: true,
                code: None,
                error: None,
                payload_len,
                sha256_hex: obj_id.id.map(hex::encode),
            },
        )
        .await;
        add_us(&self.pipeline.out_quic_write_us, t_write_hdr.elapsed());
        if hdr_res.is_err() {
            return;
        }

        if !first_chunk.is_empty() {
            if !self
                .bandwidth
                .acquire(first_chunk.len() as u64, &self.cancel)
                .await
            {
                let _ = send.reset(1u32.into());
                return;
            }
            let t_w = Instant::now();
            let write_res = race_cancel(&self.cancel, send.write_chunk(first_chunk)).await;
            add_us(&self.pipeline.out_quic_write_us, t_w.elapsed());
            if matches!(write_res, Ok(Ok(()))) {
                self.pipeline.out_chunks.fetch_add(1, Ordering::Relaxed);
            } else {
                let _ = send.reset(1u32.into());
                return;
            }
        }

        if let Some(mut rx) = rx_opt {
            loop {
                let t_rx = Instant::now();
                let chunk_opt = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => {
                        let _ = send.reset(1u32.into());
                        return;
                    }
                    res = rx.recv() => res,
                };
                add_us(&self.pipeline.out_disk_read_us, t_rx.elapsed());
                let Some(chunk_res) = chunk_opt else {
                    break;
                };
                let Ok(chunk) = chunk_res else {
                    let _ = send.reset(1u32.into());
                    return;
                };
                if !self
                    .bandwidth
                    .acquire(chunk.len() as u64, &self.cancel)
                    .await
                {
                    let _ = send.reset(1u32.into());
                    return;
                }
                let t_w = Instant::now();
                let write_res = race_cancel(&self.cancel, send.write_chunk(chunk)).await;
                add_us(&self.pipeline.out_quic_write_us, t_w.elapsed());
                if matches!(write_res, Ok(Ok(()))) {
                    self.pipeline.out_chunks.fetch_add(1, Ordering::Relaxed);
                } else {
                    let _ = send.reset(1u32.into());
                    return;
                }
            }
        }

        let t_fin = Instant::now();
        let fin_ok = send.finish().is_ok();
        add_us(&self.pipeline.out_finish_us, t_fin.elapsed());
        if fin_ok {
            self.pipeline.out_blobs.fetch_add(1, Ordering::Relaxed);
            self.pipeline.out_bytes.fetch_add(payload_len, Ordering::Relaxed);
            telemetry::record_peer_replicated("out", 1, payload_len);
        } else {
            let _ = send.reset(1u32.into());
        }
    }

    async fn handle_seq_notify(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: SeqNotifyMessage = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(_) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::SeqNotify,
                    &SeqNotifyAck {
                        ok: false,
                        peer_pulled_seq: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        if self.replicated_local_pack_size(&req.group, &req.repo).is_err() {
            let _ = write_frame_header(
                &mut send,
                PeerOp::SeqNotify,
                &SeqNotifyAck {
                    ok: false,
                    peer_pulled_seq: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        if let Some(acked) = req.ack_peer_pulled_seq {
            self.record_peer_ack(&rk, acked);
        }

        let cur_pulled = self
            .peer_state
            .get_cursor(&rk.group, &rk.repo)
            .ok()
            .flatten()
            .map(|c| c.peer_pulled_seq)
            .unwrap_or(0);

        self.update_repo_metric(&rk, |m| {
            m.peer_known_max_local_seq = m.peer_known_max_local_seq.max(req.max_local_seq);
            m.lag_seqs = m.peer_known_max_local_seq.saturating_sub(cur_pulled);
        });

        if req.max_local_seq > cur_pulled || !self.storage.local().repo_exists_on_disk(&rk) {
            self.schedule_pull(rk);
        }

        let _ = write_frame_header(
            &mut send,
            PeerOp::SeqNotify,
            &SeqNotifyAck {
                ok: true,
                peer_pulled_seq: cur_pulled,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_peer_delete(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerDeleteRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_peer_delete_err(&mut send, "invalid_input", e.to_string(), 0).await;
                return;
            }
        };
        let pack_target_size = match self.replicated_local_pack_size(&req.group, &req.repo) {
            Ok(s) => s,
            Err((code, msg)) => {
                let _ = send_peer_delete_err(&mut send, code, msg, 0).await;
                return;
            }
        };
        let obj_id = match parse_wire_object_id(req.kind, req.sha256_hex.as_deref()) {
            Ok(id) if id.kind != ObjectKind::Locks => id,
            Ok(_) => {
                let _ = send_peer_delete_err(
                    &mut send,
                    "invalid_input",
                    "locks must use PeerLockDelete".into(),
                    0,
                )
                .await;
                return;
            }
            Err(msg) => {
                let _ = send_peer_delete_err(&mut send, "invalid_input", msg, 0).await;
                return;
            }
        };

        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let lock = self.sync_delete_lock(&rk);
        let Ok(_del_guard) = tokio::time::timeout(REMOTE_LOCK_ACQUIRE_TIMEOUT, lock.lock()).await
        else {
            let _ =
                send_peer_delete_err(&mut send, "busy", "peer sync delete lock busy".into(), 0)
                    .await;
            return;
        };

        let guard = match self.storage.local().open_repo(&rk, pack_target_size).await {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_peer_delete_err(&mut send, "repo_not_found", m, 0).await;
                return;
            }
            Err(e) => {
                let _ = send_peer_delete_err(&mut send, "storage_error", e.to_string(), 0).await;
                return;
            }
        };

        let cur_max_local = match guard.max_local_seq() {
            Ok(s) => s,
            Err(e) => {
                let _ = send_peer_delete_err(&mut send, "storage_error", e.to_string(), 0).await;
                return;
            }
        };

        if cur_max_local > req.expected_peer_max_seq {
            let _ = send_peer_delete_err(
                &mut send,
                "seq_advanced",
                format!(
                    "peer max_local_seq ({cur_max_local}) > expected ({})",
                    req.expected_peer_max_seq
                ),
                cur_max_local,
            )
            .await;
            return;
        }

        let deleted = match guard.delete_blob(&obj_id).await {
            Ok(_) => {
                if let Err(e) = guard.flush().await {
                    let _ = send_peer_delete_err(
                        &mut send,
                        "storage_error",
                        e.to_string(),
                        cur_max_local,
                    )
                    .await;
                    return;
                }
                self.storage.invalidate_free_bytes_cache();
                true
            }
            Err(StorageError::NotFound(_)) => false,
            Err(e) => {
                let _ = send_peer_delete_err(
                    &mut send,
                    "storage_error",
                    e.to_string(),
                    cur_max_local,
                )
                .await;
                return;
            }
        };

        let _ = write_frame_header(
            &mut send,
            PeerOp::PeerDelete,
            &PeerDeleteResponse {
                ok: true,
                code: None,
                error: None,
                deleted,
                peer_max_local_seq: cur_max_local,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_peer_create_repo(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerCreateRepoRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerCreateRepo,
                    &PeerCreateRepoResponse {
                        ok: false,
                        code: Some("invalid_input".into()),
                        error: Some(e.to_string()),
                        already_existed_empty: false,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let pack_target_size = match self.replicated_local_pack_size(&req.group, &req.repo) {
            Ok(s) => s,
            Err((code, msg)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerCreateRepo,
                    &PeerCreateRepoResponse {
                        ok: false,
                        code: Some(code.into()),
                        error: Some(msg),
                        already_existed_empty: false,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };

        let resp = match self.storage.local().create_repo(&rk, pack_target_size).await {
            Ok(()) => {
                let _ = self
                    .peer_state
                    .set_cursor(&rk.group, &rk.repo, &PeerRepoCursor::default());
                PeerCreateRepoResponse {
                    ok: true,
                    code: None,
                    error: None,
                    already_existed_empty: false,
                }
            }
            Err(StorageError::RepoAlreadyExists(_)) => {
                match self.storage.local().open_repo(&rk, pack_target_size).await {
                    Ok(guard) => {
                        let empty = guard.stats_snapshot().logical_bytes == 0
                            && guard.head_blob(&ObjectId::config()).is_err()
                            && guard.max_local_seq().unwrap_or(1) == 0;
                        if empty {
                            let _ = self.peer_state.set_cursor(
                                &rk.group,
                                &rk.repo,
                                &PeerRepoCursor::default(),
                            );
                            PeerCreateRepoResponse {
                                ok: true,
                                code: None,
                                error: None,
                                already_existed_empty: true,
                            }
                        } else {
                            PeerCreateRepoResponse {
                                ok: false,
                                code: Some("already_exists".into()),
                                error: Some(format!("repository {rk} already exists on peer")),
                                already_existed_empty: false,
                            }
                        }
                    }
                    Err(e) => PeerCreateRepoResponse {
                        ok: false,
                        code: Some("storage_error".into()),
                        error: Some(e.to_string()),
                        already_existed_empty: false,
                    },
                }
            }
            Err(e) => PeerCreateRepoResponse {
                ok: false,
                code: Some("storage_error".into()),
                error: Some(e.to_string()),
                already_existed_empty: false,
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerCreateRepo, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_put_config(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let req: PeerPutConfigRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_put_config_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        let pack_target_size = match self.replicated_local_pack_size(&req.group, &req.repo) {
            Ok(s) => s,
            Err((code, msg)) => {
                let _ = send_put_config_err(&mut send, code, msg).await;
                return;
            }
        };
        let expected_sha = match parse_hex_sha256(&req.sha256_hex) {
            Ok(d) => d,
            Err(e) => {
                let _ = send_put_config_err(&mut send, "invalid_input", e).await;
                return;
            }
        };
        if req.payload_len > self.storage.storage_cfg().max_upload_size {
            let _ = send_put_config_err(
                &mut send,
                "invalid_input",
                "config payload exceeds max_upload_size".into(),
            )
            .await;
            return;
        }
        if let Err(e) = self
            .storage
            .check_inbound_replication_free_space(ObjectKind::Config, req.payload_len)
            .await
        {
            let _ = send_put_config_err(&mut send, "insufficient_storage", e.to_string()).await;
            return;
        }

        let mut buf = Vec::with_capacity(req.payload_len.min(1024 * 1024) as usize);
        if let Err(e) =
            stream_copy_with_sha256(&mut recv, &mut buf, req.payload_len, Some(&expected_sha))
                .await
        {
            let _ = send_put_config_err(&mut send, "checksum_mismatch", e.to_string()).await;
            return;
        }

        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let guard = match self.storage.local().open_repo(&rk, pack_target_size).await {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_put_config_err(&mut send, "repo_not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_put_config_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        let peer_source = WriteSource::Peer(
            self.transport()
                .and_then(|pt| pt.peer_node_id())
                .unwrap_or([0xfe; 16]),
        );
        if let Err(e) = guard
            .put_replicated_blob_bytes(ObjectId::config(), &buf, peer_source)
            .await
        {
            let _ = send_put_config_err(&mut send, "storage_error", e.to_string()).await;
            return;
        }
        if let Err(e) = guard.flush().await {
            let _ = send_put_config_err(&mut send, "storage_error", e.to_string()).await;
            return;
        }
        self.storage.invalidate_free_bytes_cache();

        let _ = write_frame_header(
            &mut send,
            PeerOp::PeerPutConfig,
            &PeerPutConfigResponse {
                ok: true,
                code: None,
                error: None,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_peer_soft_delete_repo(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerSoftDeleteRepoRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_soft_del_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        if let Err((code, msg)) = self.replicated_local_pack_size(&req.group, &req.repo) {
            let _ = send_soft_del_err(&mut send, code, msg).await;
            return;
        }
        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };

        let del_lock = self.sync_delete_lock(&rk);
        let Ok(_del_g) = tokio::time::timeout(REMOTE_LOCK_ACQUIRE_TIMEOUT, del_lock.lock()).await
        else {
            let _ = send_soft_del_err(&mut send, "busy", "sync_delete_lock busy".into()).await;
            return;
        };
        let pull_lock = self.repo_pull_lock(&rk);
        let Ok(_pull_g) =
            tokio::time::timeout(REMOTE_LOCK_ACQUIRE_TIMEOUT, pull_lock.lock()).await
        else {
            let _ = send_soft_del_err(&mut send, "busy", "repo_pull_lock busy".into()).await;
            return;
        };

        let resp = match self.storage.local().delete_repo(&rk).await {
            Ok(_) => {
                self.remove_repo_tracking(&rk);
                self.storage.invalidate_free_bytes_cache();
                PeerSoftDeleteRepoResponse {
                    ok: true,
                    code: None,
                    error: None,
                    not_found: false,
                }
            }
            Err(StorageError::NotFound(_)) => {
                self.remove_repo_tracking(&rk);
                PeerSoftDeleteRepoResponse {
                    ok: true,
                    code: None,
                    error: None,
                    not_found: true,
                }
            }
            Err(StorageError::Conflict(m) | StorageError::RepoBusy(m)) => {
                PeerSoftDeleteRepoResponse {
                    ok: false,
                    code: Some("busy".into()),
                    error: Some(m),
                    not_found: false,
                }
            }
            Err(e) => PeerSoftDeleteRepoResponse {
                ok: false,
                code: Some("storage_error".into()),
                error: Some(e.to_string()),
                not_found: false,
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerSoftDeleteRepo, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_put(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let req: PeerLockPutRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockPut,
                    &PeerLockPutResponse {
                        ok: false,
                        already_exists: false,
                        error: Some(e.to_string()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let pack_target_size = match self.replicated_local_pack_size(&req.group, &req.repo) {
            Ok(s) => s,
            Err((_, msg)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockPut,
                    &PeerLockPutResponse {
                        ok: false,
                        already_exists: false,
                        error: Some(msg),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let Ok(digest) = parse_hex_sha256(&req.sha256_hex) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockPut,
                &PeerLockPutResponse {
                    ok: false,
                    already_exists: false,
                    error: Some("invalid lock sha256".into()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };
        if req.payload_len > 16 * 1024 * 1024 {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockPut,
                &PeerLockPutResponse {
                    ok: false,
                    already_exists: false,
                    error: Some("lock payload too large".into()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        let mut buf = Vec::with_capacity(req.payload_len as usize);
        if let Err(e) =
            stream_copy_with_sha256(&mut recv, &mut buf, req.payload_len, Some(&digest)).await
        {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockPut,
                &PeerLockPutResponse {
                    ok: false,
                    already_exists: false,
                    error: Some(e.to_string()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let resp = match self.storage.local().open_repo(&rk, pack_target_size).await {
            Ok(guard) => match ObjectId::with_digest(ObjectKind::Locks, digest) {
                Ok(lock_id) => match guard.put_blob_bytes(lock_id, &buf).await {
                    Ok(()) => PeerLockPutResponse {
                        ok: true,
                        already_exists: false,
                        error: None,
                    },
                    Err(StorageError::AlreadyExists(_)) => PeerLockPutResponse {
                        ok: true,
                        already_exists: true,
                        error: None,
                    },
                    Err(e) => PeerLockPutResponse {
                        ok: false,
                        already_exists: false,
                        error: Some(e.to_string()),
                    },
                },
                Err(msg) => PeerLockPutResponse {
                    ok: false,
                    already_exists: false,
                    error: Some(msg),
                },
            },
            Err(e) => PeerLockPutResponse {
                ok: false,
                already_exists: false,
                error: Some(e.to_string()),
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerLockPut, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_delete(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerLockDeleteRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockDelete,
                    &PeerLockDeleteResponse {
                        ok: false,
                        deleted: false,
                        not_found: false,
                        error: Some(e.to_string()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let Ok(pack_target_size) = self.replicated_local_pack_size(&req.group, &req.repo) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockDelete,
                &PeerLockDeleteResponse {
                    ok: false,
                    deleted: false,
                    not_found: false,
                    error: Some("not_replicated".into()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };
        let Ok(digest) = parse_hex_sha256(&req.sha256_hex) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockDelete,
                &PeerLockDeleteResponse {
                    ok: false,
                    deleted: false,
                    not_found: false,
                    error: Some("invalid lock sha256".into()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let resp = match self.storage.local().open_repo(&rk, pack_target_size).await {
            Ok(guard) => {
                let lock_id = ObjectId::with_digest(ObjectKind::Locks, digest).unwrap();
                match guard.delete_blob(&lock_id).await {
                    Ok(_) => PeerLockDeleteResponse {
                        ok: true,
                        deleted: true,
                        not_found: false,
                        error: None,
                    },
                    Err(StorageError::NotFound(_)) => PeerLockDeleteResponse {
                        ok: true,
                        deleted: false,
                        not_found: true,
                        error: None,
                    },
                    Err(e) => PeerLockDeleteResponse {
                        ok: false,
                        deleted: false,
                        not_found: false,
                        error: Some(e.to_string()),
                    },
                }
            }
            Err(StorageError::NotFound(_)) => PeerLockDeleteResponse {
                ok: true,
                deleted: false,
                not_found: true,
                error: None,
            },
            Err(e) => PeerLockDeleteResponse {
                ok: false,
                deleted: false,
                not_found: false,
                error: Some(e.to_string()),
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerLockDelete, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_list(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerLockListRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockList,
                    &PeerLockListResponse {
                        ok: false,
                        error: Some(e.to_string()),
                        entries: Vec::new(),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let Ok(pack_target_size) = self.replicated_local_pack_size(&req.group, &req.repo) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockList,
                &PeerLockListResponse {
                    ok: false,
                    error: Some("not_replicated".into()),
                    entries: Vec::new(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };
        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let resp = match self.storage.local().open_repo(&rk, pack_target_size).await {
            Ok(guard) => match guard.list_blobs(ObjectKind::Locks) {
                Ok(list) => PeerLockListResponse {
                    ok: true,
                    error: None,
                    entries: list
                        .into_iter()
                        .map(|e| WireBlobHash {
                            sha256_hex: e.name,
                            payload_len: e.size,
                        })
                        .collect(),
                },
                Err(e) => PeerLockListResponse {
                    ok: false,
                    error: Some(e.to_string()),
                    entries: Vec::new(),
                },
            },
            Err(StorageError::NotFound(_)) => PeerLockListResponse {
                ok: true,
                error: None,
                entries: Vec::new(),
            },
            Err(e) => PeerLockListResponse {
                ok: false,
                error: Some(e.to_string()),
                entries: Vec::new(),
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerLockList, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_get(
        &self,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerLockGetRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: false,
                        error: Some(e.to_string()),
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let Ok(pack_target_size) = self.replicated_local_pack_size(&req.group, &req.repo) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockGet,
                &PeerLockGetResponseHeader {
                    ok: false,
                    not_found: false,
                    error: Some("not_replicated".into()),
                    payload_len: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };
        let Ok(digest) = parse_hex_sha256(&req.sha256_hex) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockGet,
                &PeerLockGetResponseHeader {
                    ok: false,
                    not_found: false,
                    error: Some("invalid lock sha256".into()),
                    payload_len: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let rk = ObjectRepo {
            group: req.group,
            repo: req.repo,
        };
        let guard = match self.storage.local().open_repo(&rk, pack_target_size).await {
            Ok(g) => g,
            Err(StorageError::NotFound(_)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: true,
                        error: None,
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: false,
                        error: Some(e.to_string()),
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let lock_id = ObjectId::with_digest(ObjectKind::Locks, digest).unwrap();
        let Ok(size) = guard.head_blob(&lock_id) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockGet,
                &PeerLockGetResponseHeader {
                    ok: false,
                    not_found: true,
                    error: None,
                    payload_len: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };
        let Ok(data) = guard.read_blob_range(&lock_id, 0, size).await else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockGet,
                &PeerLockGetResponseHeader {
                    ok: false,
                    not_found: false,
                    error: Some("failed to read lock".into()),
                    payload_len: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        if write_frame_header(
            &mut send,
            PeerOp::PeerLockGet,
            &PeerLockGetResponseHeader {
                ok: true,
                not_found: false,
                error: None,
                payload_len: data.len() as u64,
            },
        )
        .await
        .is_ok()
        {
            let _ = send.write_all(&data).await;
        }
        let _ = send.finish();
    }

    async fn handle_config_push(&self, header_json: Vec<u8>, mut send: quinn::SendStream) {
        let req: ConfigPushRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::ConfigPush,
                    &ConfigPushResponse {
                        ok: false,
                        applied: false,
                        conflict: false,
                        code: Some("invalid_request".to_string()),
                        error: Some(e.to_string()),
                        current_version: 0,
                        current_sha256: [0; 32],
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let Some(cs) = self.config_store.get().and_then(Weak::upgrade) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::ConfigPush,
                &ConfigPushResponse {
                    ok: false,
                    applied: false,
                    conflict: false,
                    code: Some("unsupported".to_string()),
                    error: Some("ConfigStore is not attached on this node".to_string()),
                    current_version: 0,
                    current_sha256: [0; 32],
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let resp = {
            let _guard = self.config_sync_lock.lock().await;
            match cs.apply_remote_push(&req).await {
                Ok(r) => r,
                Err(e) => ConfigPushResponse {
                    ok: false,
                    applied: false,
                    conflict: false,
                    code: Some("io_error".to_string()),
                    error: Some(e.to_string()),
                    current_version: 0,
                    current_sha256: [0; 32],
                },
            }
        };

        if let Some(target) = ConfigTarget::from_str_name(&req.target)
            && resp.ok
            && let Some(pt) = self.transport()
        {
            pt.update_peer_target_meta(
                target.is_ui_users(),
                PeerTargetMeta {
                    version: req.version,
                    updated_unix: req.updated_unix,
                    origin_node: req.origin_node,
                    sha256: req.payload_sha256,
                },
            );
        }

        let _ = write_frame_header(&mut send, PeerOp::ConfigPush, &resp).await;
        let _ = send.finish();

        if resp.applied && req.target == ConfigTarget::Config.as_str() {
            let _ = self.discover_and_schedule_all().await;
        }
    }
}

impl PeerRpcHandler for PeerReplicationEngine {
    fn handle_stream<'a>(
        &'a self,
        op: PeerOp,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> RpcBoxFuture<'a> {
        Box::pin(async move {
            match op {
                PeerOp::ListRepos => self.handle_list_repos(header_json, send).await,
                PeerOp::ListSeqSince => self.handle_list_seq_since(header_json, send).await,
                PeerOp::ListKindHashes => self.handle_list_kind_hashes(header_json, send).await,
                PeerOp::FetchBlob => self.handle_fetch_blob(header_json, send).await,
                PeerOp::SeqNotify => self.handle_seq_notify(header_json, send).await,
                PeerOp::PeerDelete => self.handle_peer_delete(header_json, send).await,
                PeerOp::PeerCreateRepo => self.handle_peer_create_repo(header_json, send).await,
                PeerOp::PeerPutConfig => {
                    self.handle_peer_put_config(header_json, send, recv).await
                }
                PeerOp::PeerSoftDeleteRepo => {
                    self.handle_peer_soft_delete_repo(header_json, send).await
                }
                PeerOp::PeerLockPut => self.handle_peer_lock_put(header_json, send, recv).await,
                PeerOp::PeerLockDelete => self.handle_peer_lock_delete(header_json, send).await,
                PeerOp::PeerLockList => self.handle_peer_lock_list(header_json, send).await,
                PeerOp::PeerLockGet => self.handle_peer_lock_get(header_json, send).await,
                PeerOp::ConfigPush => self.handle_config_push(header_json, send).await,
                PeerOp::Hello | PeerOp::Ping => {
                    let err = BasicErrorResponse {
                        ok: false,
                        code: "unsupported".to_string(),
                        message: format!("peer operation {op:?} is not valid on RPC stream"),
                    };
                    let _ = write_frame_header(&mut send, op, &err).await;
                    let _ = send.finish();
                }
            }
        })
    }
}

// -----------------------------------------------------------------------------
// Free helper functions
// -----------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn fetch_and_commit_blob_with_permit(
    pt: &Arc<PeerTransport>,
    storage: &Arc<StorageManager>,
    bandwidth: &Arc<TokenBucket>,
    pipeline: &Arc<PeerPipelineCounters>,
    cancel: &CancellationToken,
    guard: &Arc<RepoGuard>,
    repo_key: &ObjectRepo,
    obj_id: ObjectId,
    replace_corrupt: bool,
) -> Result<FetchOutcome, PeerError> {
    if cancel.is_cancelled() {
        return Err(PeerError::NotConnected);
    }
    if !replace_corrupt && obj_id.kind != ObjectKind::Config && guard.head_blob(&obj_id).is_ok() {
        return Ok(FetchOutcome::AlreadyPresent);
    }

    let _in_flight = InFlightGuard::enter(&pipeline.in_in_flight);
    let t_hdr = Instant::now();
    let (mut send, mut recv) = race_cancel(cancel, pt.open_bi()).await??;
    let req = FetchBlobRequest {
        group: repo_key.group.clone(),
        repo: repo_key.repo.clone(),
        kind: obj_id.kind as u8,
        sha256_hex: obj_id.id.map(hex::encode),
    };
    race_cancel(cancel, write_frame_header(&mut send, PeerOp::FetchBlob, &req)).await??;
    send.finish().map_err(|_| PeerError::NotConnected)?;

    let resp: FetchBlobResponseHeader =
        race_cancel(cancel, read_typed_frame(&mut recv, PeerOp::FetchBlob)).await??;
    add_us(&pipeline.in_rpc_header_us, t_hdr.elapsed());
    if !resp.ok {
        if resp.code.as_deref() == Some("not_found") && !replace_corrupt {
            return Ok(FetchOutcome::NotFoundOnPeer);
        }
        return Err(PeerError::Handshake(
            resp.error.unwrap_or_else(|| "FetchBlob failed".into()),
        ));
    }

    let expected_sha = if let Some(d) = obj_id.id {
        if let Some(ref h) = resp.sha256_hex
            && *h != hex::encode(d)
        {
            return Err(PeerError::Wire(WireError::ChecksumMismatch));
        }
        d
    } else {
        let Some(ref h) = resp.sha256_hex else {
            return Err(PeerError::Handshake(
                "config response missing sha256_hex".into(),
            ));
        };
        let remote_sha = parse_hex_sha256(h).map_err(PeerError::Handshake)?;
        if !replace_corrupt
            && let Ok(local_sha) = guard.read_blob_sha256(&ObjectId::config()).await
            && local_sha == remote_sha
        {
            return Ok(FetchOutcome::AlreadyPresent);
        }
        remote_sha
    };

    if resp.payload_len > storage.storage_cfg().max_upload_size {
        return Err(PeerError::Handshake(format!(
            "replicated blob length {} exceeds max_upload_size",
            resp.payload_len
        )));
    }
    storage
        .check_inbound_replication_free_space(obj_id.kind, resp.payload_len)
        .await
        .map_err(|e| PeerError::Handshake(e.to_string()))?;

    if obj_id.kind == ObjectKind::Config {
        let cap = usize::try_from(resp.payload_len).unwrap_or(0);
        let mut mem = Vec::with_capacity(cap.min(1024 * 1024));
        let mut read_buf = vec![0u8; cap.clamp(1, STREAM_CHUNK_BYTES)];
        let mut hasher = Sha256Hasher::new();
        let mut copied = 0u64;
        while copied < resp.payload_len {
            let want = usize::try_from(resp.payload_len - copied)
                .unwrap_or(STREAM_CHUNK_BYTES)
                .min(STREAM_CHUNK_BYTES);
            let t_read = Instant::now();
            let read_res = race_cancel(cancel, recv.read(&mut read_buf[..want])).await?;
            add_us(&pipeline.in_quic_read_us, t_read.elapsed());
            let n = match read_res {
                Ok(Some(n)) if n > 0 => n,
                Ok(None) | Ok(Some(_)) => {
                    return Err(PeerError::Wire(WireError::PayloadLengthMismatch {
                        expected: resp.payload_len,
                        actual: copied,
                    }));
                }
                Err(e) => return Err(PeerError::Wire(WireError::Io(std::io::Error::other(e)))),
            };
            pipeline.in_read_chunks.fetch_add(1, Ordering::Relaxed);
            if !bandwidth.acquire(n as u64, cancel).await {
                return Err(PeerError::NotConnected);
            }
            let t_stage = Instant::now();
            hasher.update(&read_buf[..n]);
            mem.extend_from_slice(&read_buf[..n]);
            add_us(&pipeline.in_stage_write_us, t_stage.elapsed());
            copied += n as u64;
        }
        let mut eof_buf = [0u8; 1];
        let t_eof = Instant::now();
        let eof_res = race_cancel(cancel, recv.read(&mut eof_buf)).await?;
        add_us(&pipeline.in_quic_read_us, t_eof.elapsed());
        match eof_res {
            Ok(None) | Ok(Some(0)) => {}
            Ok(Some(extra)) => {
                return Err(PeerError::Wire(WireError::PayloadLengthMismatch {
                    expected: resp.payload_len,
                    actual: copied + extra as u64,
                }));
            }
            Err(e) => return Err(PeerError::Wire(WireError::Io(std::io::Error::other(e)))),
        }
        let t_fin = Instant::now();
        let digest = hasher.finalize();
        add_us(&pipeline.in_stage_write_us, t_fin.elapsed());
        if digest != expected_sha {
            return Err(PeerError::Wire(WireError::ChecksumMismatch));
        }

        let peer_source = WriteSource::Peer(pt.peer_node_id().unwrap_or([0xfe; 16]));
        let t_commit = Instant::now();
        let commit_res = if replace_corrupt {
            guard.heal_blob_bytes(obj_id, &mem, peer_source).await
        } else {
            guard
                .put_replicated_blob_bytes(obj_id, &mem, peer_source)
                .await
        };
        add_us(&pipeline.in_commit_us, t_commit.elapsed());
        commit_res.map_err(|e| PeerError::Handshake(e.to_string()))?;
        pipeline.in_blobs.fetch_add(1, Ordering::Relaxed);
        pipeline.in_bytes.fetch_add(resp.payload_len, Ordering::Relaxed);
        telemetry::record_peer_replicated("in", 1, resp.payload_len);
        storage.note_local_bytes_written(resp.payload_len);
        return Ok(FetchOutcome::Written(resp.payload_len));
    }

    let expected_len = resp.payload_len;
    let mut stager = guard.begin_upload_stage(Some(expected_len));
    let buf_cap = usize::try_from(expected_len)
        .unwrap_or(STREAM_CHUNK_BYTES)
        .clamp(1, STREAM_CHUNK_BYTES);
    let mut read_buf = vec![0u8; buf_cap];
    let mut copied = 0u64;
    while copied < expected_len {
        let want = usize::try_from(expected_len - copied)
            .unwrap_or(STREAM_CHUNK_BYTES)
            .min(STREAM_CHUNK_BYTES);
        let t_read = Instant::now();
        let read_res = race_cancel(cancel, recv.read(&mut read_buf[..want])).await?;
        add_us(&pipeline.in_quic_read_us, t_read.elapsed());
        let n = match read_res {
            Ok(Some(n)) if n > 0 => n,
            Ok(None) | Ok(Some(_)) => {
                return Err(PeerError::Wire(WireError::PayloadLengthMismatch {
                    expected: expected_len,
                    actual: copied,
                }));
            }
            Err(e) => return Err(PeerError::Wire(WireError::Io(std::io::Error::other(e)))),
        };
        pipeline.in_read_chunks.fetch_add(1, Ordering::Relaxed);
        if !bandwidth.acquire(n as u64, cancel).await {
            return Err(PeerError::NotConnected);
        }
        let t_stage = Instant::now();
        let stage_res = stager.write_chunk(&read_buf[..n]).await;
        add_us(&pipeline.in_stage_write_us, t_stage.elapsed());
        stage_res.map_err(|e| PeerError::Handshake(e.to_string()))?;
        copied += n as u64;
    }

    let mut eof_buf = [0u8; 1];
    let t_eof = Instant::now();
    let eof_res = race_cancel(cancel, recv.read(&mut eof_buf)).await?;
    add_us(&pipeline.in_quic_read_us, t_eof.elapsed());
    match eof_res {
        Ok(None) | Ok(Some(0)) => {}
        Ok(Some(extra)) => {
            return Err(PeerError::Wire(WireError::PayloadLengthMismatch {
                expected: expected_len,
                actual: copied + extra as u64,
            }));
        }
        Err(e) => return Err(PeerError::Wire(WireError::Io(std::io::Error::other(e)))),
    }

    let t_fin = Instant::now();
    let finish_res = stager.finish().await;
    add_us(&pipeline.in_stage_write_us, t_fin.elapsed());
    let staged = finish_res.map_err(|e| PeerError::Handshake(e.to_string()))?;
    if staged.sha256() != expected_sha {
        return Err(PeerError::Wire(WireError::ChecksumMismatch));
    }

    let peer_source = WriteSource::Peer(pt.peer_node_id().unwrap_or([0xfe; 16]));
    let t_commit = Instant::now();
    let commit_res = guard
        .commit_staged_replicated_blob(
            obj_id,
            Some(expected_len),
            staged,
            replace_corrupt,
            peer_source,
        )
        .await;
    add_us(&pipeline.in_commit_us, t_commit.elapsed());
    match commit_res {
        Ok(()) => {
            pipeline.in_blobs.fetch_add(1, Ordering::Relaxed);
            pipeline.in_bytes.fetch_add(expected_len, Ordering::Relaxed);
            telemetry::record_peer_replicated("in", 1, expected_len);
            storage.note_local_bytes_written(expected_len);
            Ok(FetchOutcome::Written(expected_len))
        }
        Err(StorageError::AlreadyExists(_)) if !replace_corrupt => Ok(FetchOutcome::AlreadyPresent),
        Err(e) => Err(PeerError::Handshake(e.to_string())),
    }
}

fn parse_wire_seq_object_id(entry: &WireSeqEntry) -> Result<ObjectId, PeerError> {
    parse_wire_object_id(entry.kind, entry.sha256_hex.as_deref()).map_err(PeerError::Handshake)
}

async fn race_cancel<F, T>(cancel: &CancellationToken, fut: F) -> Result<T, PeerError>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(PeerError::NotConnected),
        res = fut => Ok(res),
    }
}

fn parse_wire_object_id(kind_u8: u8, sha256_hex: Option<&str>) -> Result<ObjectId, String> {
    let kind = ObjectKind::from_u8(kind_u8)
        .ok_or_else(|| format!("unknown object kind tag {kind_u8}"))?;
    match kind {
        ObjectKind::Config => {
            if sha256_hex.is_some() {
                return Err("config object must not specify sha256_hex".to_string());
            }
            Ok(ObjectId::config())
        }
        other => {
            let hex_str = sha256_hex
                .ok_or_else(|| format!("object kind {other} missing sha256_hex"))?;
            let digest = parse_hex_sha256(hex_str)?;
            ObjectId::with_digest(other, digest)
        }
    }
}

async fn send_list_seq_err(send: &mut quinn::SendStream, code: &str, msg: String) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::ListSeqSince,
        &ListSeqSinceResponse {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            peer_max_local_seq: 0,
            has_more: false,
            entries: Vec::new(),
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

async fn send_list_hashes_err(
    send: &mut quinn::SendStream,
    code: &str,
    msg: String,
) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::ListKindHashes,
        &ListKindHashesResponse {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            peer_max_local_seq: 0,
            has_more: false,
            entries: Vec::new(),
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

async fn send_fetch_err(send: &mut quinn::SendStream, code: &str, msg: String) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::FetchBlob,
        &FetchBlobResponseHeader {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            payload_len: 0,
            sha256_hex: None,
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

async fn send_peer_delete_err(
    send: &mut quinn::SendStream,
    code: &str,
    msg: String,
    peer_max_local_seq: u64,
) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::PeerDelete,
        &PeerDeleteResponse {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            deleted: false,
            peer_max_local_seq,
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

async fn send_put_config_err(send: &mut quinn::SendStream, code: &str, msg: String) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::PeerPutConfig,
        &PeerPutConfigResponse {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

async fn send_soft_del_err(send: &mut quinn::SendStream, code: &str, msg: String) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::PeerSoftDeleteRepo,
        &PeerSoftDeleteRepoResponse {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            not_found: false,
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::net::{SocketAddr, UdpSocket};
    use std::path::{Path, PathBuf};

    use base64::Engine as _;
    use http::{HeaderMap, Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper_util::rt::TokioIo;
    use tempfile::TempDir;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    use arc_swap::ArcSwap;
    use crate::auth::{AuthCompileDefaults, AuthConfigFile, CompiledAuth, RequiredPerm};
    use crate::config::{StorageConfig, UiConfig};
    use crate::config_store::{ConfigStoreError, ConfigTarget, ConfigValidator};
    use crate::http::handlers::AppState;
    use crate::http::spawn_plain_tcp_listener_with_policy;
    use crate::http::telemetry::{HttpTelemetry, ListenerKind, ListenerPolicy};
    use crate::peer::{
        PeerKeyAlg, PeersConfig, generate_self_signed_peer_cert, write_peer_cert_files,
    };
    use crate::reload::Reloader;
    use crate::storage::pack_format::NEEDLE_HEADER_LEN_V2;
    use crate::ui::users::{UiUserFileEntry, UiUsersStore, UiUsersTable};

    use super::*;

    struct ClusterNode {
        http_addr: SocketAddr,
        storage: Arc<StorageManager>,
        peer_state: Arc<PeerStateStore>,
        auth: Arc<AuthStore>,
        ui_users: Arc<UiUsersStore>,
        config_store: Arc<ConfigStore>,
        reloader: Arc<Reloader>,
        repl: Arc<PeerReplicationEngine>,
        transport: Arc<PeerTransport>,
        shut_tx: watch::Sender<bool>,
        http_handle: JoinHandle<()>,
        cfg_path: PathBuf,
        ui_users_path: PathBuf,
        root_dir: TempDir,
        cert_dir: PathBuf,
        peer_sha: [u8; 32],
    }

    impl ClusterNode {
        #[allow(clippy::too_many_arguments)]
        async fn start(
            name: &str,
            toml_text: &str,
            min_free_bytes: u64,
            bind_udp: Option<UdpSocket>,
            endpoint: Option<String>,
            own_cert_dir: PathBuf,
            peer_sha: [u8; 32],
            existing_root: Option<TempDir>,
        ) -> Self {
            Self::start_with_options(
                name,
                Some(toml_text),
                None,
                min_free_bytes,
                bind_udp,
                endpoint,
                own_cert_dir,
                peer_sha,
                existing_root,
            )
            .await
        }

        #[allow(clippy::too_many_arguments)]
        async fn start_from_preserved_disk(
            name: &str,
            min_free_bytes: u64,
            bind_udp: Option<UdpSocket>,
            endpoint: Option<String>,
            own_cert_dir: PathBuf,
            peer_sha: [u8; 32],
            existing_root: TempDir,
        ) -> Self {
            Self::start_with_options(
                name,
                None,
                None,
                min_free_bytes,
                bind_udp,
                endpoint,
                own_cert_dir,
                peer_sha,
                Some(existing_root),
            )
            .await
        }

        #[allow(clippy::too_many_arguments)]
        async fn start_with_options(
            name: &str,
            write_cfg_toml: Option<&str>,
            write_ui_users_toml: Option<&str>,
            min_free_bytes: u64,
            bind_udp: Option<UdpSocket>,
            endpoint: Option<String>,
            own_cert_dir: PathBuf,
            peer_sha: [u8; 32],
            existing_root: Option<TempDir>,
        ) -> Self {
            let root_dir = existing_root.unwrap_or_else(|| TempDir::new().unwrap());
            let data_dir = root_dir.path().join("data");
            std::fs::create_dir_all(&data_dir).unwrap();
            let cfg_path = root_dir.path().join("config.toml");
            let ui_users_path = root_dir.path().join("ui-users.toml");
            if let Some(toml_text) = write_cfg_toml {
                std::fs::write(&cfg_path, toml_text).unwrap();
            }
            if let Some(ui_text) = write_ui_users_toml {
                std::fs::write(&ui_users_path, ui_text).unwrap();
            }

            let peer_state = if data_dir.join(".peer-state.redb").is_file() {
                Arc::new(PeerStateStore::open_existing(&data_dir).unwrap())
            } else {
                Arc::new(PeerStateStore::init_on_base_path(&data_dir).unwrap())
            };

            let (local_node_name, peer_node_name) = match name {
                "a" | "a_iso" | "a2" | "node-a" => ("node-a", "node-b"),
                "b" | "b-iso" | "b-reconn" | "b2" | "b-empty" | "b-stale" | "node-b" => {
                    ("node-b", "node-a")
                }
                other => panic!("unexpected test ClusterNode name {other:?}"),
            };
            let endpoint_line = endpoint
                .as_deref()
                .map(|ep| format!("endpoint = {ep:?}\n"))
                .unwrap_or_default();
            let peers_toml = format!(
                "node_name = \"{local_node_name}\"\n\n[[peers]]\nname = \"{peer_node_name}\"\ncert_sha256 = \"{}\"\n{endpoint_line}sync_config = \"bidirectional\"\n",
                hex::encode(peer_sha),
            );
            let peers_cfg = PeersConfig::from_toml_str(&peers_toml).unwrap();
            let peers_handle = Arc::new(ArcSwap::from_pointee(Some(peers_cfg.clone())));

            let validator = ConfigValidator::new(data_dir.clone(), 1024 * 1024, None)
                .with_peers_config(Some(local_node_name.to_string()), peers_handle);
            let config_store = ConfigStore::local_with_peer(
                cfg_path.clone(),
                ui_users_path.clone(),
                Arc::clone(&peer_state),
                validator,
            );
            let cfg_snap = config_store.load(ConfigTarget::Config).await.unwrap();
            let ui_snap_opt = match config_store.load(ConfigTarget::UiUsers).await {
                Ok(s) => Some(s),
                Err(ConfigStoreError::NotFound(_)) => None,
                Err(e) => panic!("unexpected load ui-users error: {e}"),
            };
            config_store
                .sync_startup_peer_meta(ConfigTarget::Config, Some(&cfg_snap))
                .unwrap();
            config_store
                .sync_startup_peer_meta(ConfigTarget::UiUsers, ui_snap_opt.as_ref())
                .unwrap();

            let doc = AuthConfigFile::parse(&cfg_snap.raw_toml).unwrap();
            let compiled = CompiledAuth::from_file_doc_with_local_node(
                &doc,
                &data_dir,
                1024 * 1024,
                AuthCompileDefaults::default(),
                Some(local_node_name),
                Some(&peers_cfg),
            )
            .unwrap();
            let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
            let ui_table = match &ui_snap_opt {
                Some(s) => UiUsersTable::parse(&s.raw_toml).unwrap(),
                None => UiUsersTable::default(),
            };
            let ui_users = Arc::new(UiUsersStore::new(ui_table));

            let storage_cfg = StorageConfig {
                base_path: data_dir,
                pack_target_size: 1024 * 1024,
                group_commit_window: Duration::ZERO,
                min_free_bytes,
                ..StorageConfig::default()
            };
            let cancel = CancellationToken::new();
            let storage = Arc::new(StorageManager::open(storage_cfg, cancel.clone()).unwrap());
            storage.sync_groups(&auth.snapshot(), false).await.unwrap();

            let udp_vec = match bind_udp {
                Some(u) => {
                    u.set_nonblocking(true).unwrap();
                    vec![u]
                }
                None => Vec::new(),
            };

            let peer_cfg = PeerConfig {
                enabled: true,
                listen_quic: Vec::new(),
                endpoint,
                tls_cert_file: Some(own_cert_dir.join("peer.crt")),
                tls_key_file: Some(own_cert_dir.join("peer.key")),
                cert_sha256: Some(peer_sha),
                concurrency: 4,
                max_bandwidth_bytes_per_sec: 0,
                sync_timeout: Duration::from_secs(5),
                reconcile_interval: Duration::ZERO,
                ..PeerConfig::default()
            };

            let free_storage = Arc::clone(&storage);
            let free_fn = Arc::new(move || free_storage.cached_free_bytes());
            let groups_auth = Arc::clone(&auth);
            let groups_fn = Arc::new(move || {
                groups_auth
                    .snapshot()
                    .groups
                    .values()
                    .filter(|g| g.is_hosted() && g.has_any_replication())
                    .map(|g| g.name.clone())
                    .collect()
            });

            let reloader = Arc::new(Reloader::with_config_store(
                Arc::clone(&auth),
                Arc::clone(&storage),
                Arc::clone(&config_store),
                None,
            ));
            let hook_cs = Arc::clone(&config_store);
            let hook_u = Arc::clone(&ui_users);
            reloader.register_async_hook(
                "ui_users",
                Arc::new(move || {
                    let cs = Arc::clone(&hook_cs);
                    let u = Arc::clone(&hook_u);
                    Box::pin(async move {
                        match cs.load(ConfigTarget::UiUsers).await {
                            Ok(s) => Ok(format!("loaded {} UI users", u.reload_from_str(&s.raw_toml)?)),
                            Err(ConfigStoreError::NotFound(_)) => {
                                u.replace(UiUsersTable::default());
                                Ok("cleared".to_string())
                            }
                            Err(e) => Err(e.to_string()),
                        }
                    })
                }),
            );
            config_store.attach_reloader(&reloader);

            let repl = PeerReplicationEngine::new(
                Arc::clone(&storage),
                Arc::clone(&auth),
                Arc::clone(&peer_state),
                peer_cfg.clone(),
                cancel.child_token(),
            );
            repl.attach_config_sync(&config_store, &reloader);
            config_store.attach_peer_replicator(&repl);

            let transport = PeerTransport::start(
                peer_cfg,
                Arc::clone(&peer_state),
                udp_vec,
                free_fn,
                groups_fn,
                Arc::clone(&repl) as Arc<dyn PeerRpcHandler>,
                cancel.child_token(),
            )
            .unwrap();
            repl.attach_transport(&transport);
            repl.spawn_background_tasks().await;

            let http_tel = Arc::new(HttpTelemetry::new(Duration::from_millis(500)));
            let (shut_tx, shut_rx) = watch::channel(false);

            let state = Arc::new(
                AppState::new(
                    Arc::clone(&storage),
                    Arc::clone(&auth),
                    Arc::clone(&reloader),
                    http_tel,
                    Arc::new(UiConfig::default()),
                    Vec::new(),
                    shut_rx.clone(),
                    None,
                )
                .with_peer_replicator(Arc::clone(&repl)),
            );
            let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let http_addr = tl.local_addr().unwrap();
            let http_handle = spawn_plain_tcp_listener_with_policy(
                tl,
                state,
                shut_rx,
                ListenerPolicy::main_storage(ListenerKind::Http, false),
            );
            let _ = name;

            Self {
                http_addr,
                storage,
                peer_state,
                auth,
                ui_users,
                config_store,
                reloader,
                repl,
                transport,
                shut_tx,
                http_handle,
                cfg_path,
                ui_users_path,
                root_dir,
                cert_dir: own_cert_dir,
                peer_sha,
            }
        }

        async fn stop_preserve_disk(self) -> (TempDir, PathBuf, [u8; 32]) {
            let Self {
                storage,
                peer_state,
                auth,
                ui_users,
                config_store,
                reloader,
                repl,
                transport,
                shut_tx,
                http_handle,
                root_dir,
                cert_dir,
                peer_sha,
                ..
            } = self;
            let _ = shut_tx.send(true);
            let _ = http_handle.await;
            repl.cancel();
            transport.shutdown().await;
            repl.shutdown().await;
            storage.shutdown().await;
            drop(reloader);
            drop(config_store);
            drop(repl);
            drop(transport);
            drop(auth);
            drop(ui_users);
            drop(storage);
            drop(peer_state);
            (root_dir, cert_dir, peer_sha)
        }

        async fn shutdown(self) {
            let _ = self.stop_preserve_disk().await;
        }

        async fn http(
            &self,
            method: Method,
            uri: &str,
            auth_hdr: Option<&str>,
            body: Bytes,
        ) -> (StatusCode, HeaderMap, Bytes) {
            let stream = TcpStream::connect(self.http_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(a) = auth_hdr {
                b = b.header("authorization", a);
            }
            let req = b.body(Full::new(body)).unwrap();
            let resp: hyper::Response<Incoming> = sender.send_request(req).await.unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (status, headers, bytes)
        }
    }

    fn make_cert_pair() -> (TempDir, [u8; 32], TempDir, [u8; 32]) {
        let dir_a = TempDir::new().unwrap();
        let gen_a = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-a", 365).unwrap();
        write_peer_cert_files(dir_a.path(), &gen_a, true).unwrap();
        let sha_a = parse_hex_sha256(&gen_a.sha256_hex).unwrap();

        let dir_b = TempDir::new().unwrap();
        let gen_b = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-b", 365).unwrap();
        write_peer_cert_files(dir_b.path(), &gen_b, true).unwrap();
        let sha_b = parse_hex_sha256(&gen_b.sha256_hex).unwrap();

        (dir_a, sha_a, dir_b, sha_b)
    }

    fn basic_auth(user: &str, pass: &str) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {encoded}")
    }

    fn standard_cluster_toml(quota_friends: Option<&str>) -> (String, String) {
        let pass_hash = bcrypt::hash("secret123", 4).unwrap();
        let quota_line = quota_friends
            .map(|q| format!("quota = \"{q}\"\n"))
            .unwrap_or_default();
        let toml = format!(
            r#"
[replication_profiles.pair]
active = ["node-a", "node-b"]

[default]
replication_profile = "pair"

[groups.friends]
backend = "local"
{quota_line}
[[groups.friends.users]]
name = "alice"
password_hash = "{pass_hash}"
can_delete = true
can_delete_repo = true

[groups.localonly]
backend = "local"
active = ["node-a"]

[[groups.localonly.users]]
name = "alice"
password_hash = "{pass_hash}"
can_delete = true
can_delete_repo = true
"#
        );
        (toml, basic_auth("alice", "secret123"))
    }

    async fn wait_until<F, Fut>(timeout: Duration, mut pred: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if pred().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting after {timeout:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partition_bidirectional_resync_echo_suppression_and_non_replicated_isolation() {
        let (toml, auth_hdr) = standard_cluster_toml(None);
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start(
            "b",
            &toml,
            0,
            None,
            Some(addr_a.clone()),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;

        assert!(node_a.transport.wait_connected(Duration::from_secs(5)).await);
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        // Online: create replicated repo + config, and non-replicated localonly repo.
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/r1/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let cfg = Bytes::from_static(br#"{"id":"repo-r1","version":2}"#);
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/r1/config",
                Some(&auth_hdr),
                cfg.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/localonly/solo/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let solo_blob = Bytes::from_static(b"non-replicated-solo-data");
        let solo_hex = hex::encode(Sha256::digest(&solo_blob));
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/localonly/solo/data/{solo_hex}"),
                Some(&auth_hdr),
                solo_blob,
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        // Partition: shut down Node B (preserve its disk).
        let (disk_b, cert_dir_b, peer_sha_b) = node_b.stop_preserve_disk().await;
        wait_until(Duration::from_secs(3), || async {
            !node_a.transport.is_connected()
        })
        .await;

        // While partitioned: POST data, index, snapshot to Node A (must succeed locally!).
        let d_a1 = Bytes::from(vec![0xA1u8; 4096]);
        let d_a1_hex = hex::encode(Sha256::digest(&d_a1));
        let idx_a = Bytes::from_static(b"index-from-a");
        let idx_a_hex = hex::encode(Sha256::digest(&idx_a));
        let snap_a = Bytes::from_static(b"snapshot-from-a");
        let snap_a_hex = hex::encode(Sha256::digest(&snap_a));
        for (kind, hex_id, payload) in [
            ("data", &d_a1_hex, d_a1.clone()),
            ("index", &idx_a_hex, idx_a.clone()),
            ("snapshots", &snap_a_hex, snap_a.clone()),
        ] {
            let (st, _, _) = node_a
                .http(
                    Method::POST,
                    &format!("/backup/friends/r1/{kind}/{hex_id}"),
                    Some(&auth_hdr),
                    payload,
                )
                .await;
            assert_eq!(st, StatusCode::OK);
        }

        // Meanwhile start Node B isolated (no endpoint -> still partitioned) and write from client.
        let node_b_isolated = ClusterNode::start(
            "b-iso",
            &toml,
            0,
            None,
            None,
            cert_dir_b.clone(),
            peer_sha_b,
            Some(disk_b),
        )
        .await;
        assert!(!node_b_isolated.transport.is_connected());
        let d_b1 = Bytes::from(vec![0xB1u8; 3072]);
        let d_b1_hex = hex::encode(Sha256::digest(&d_b1));
        let snap_b = Bytes::from_static(b"snapshot-from-b");
        let snap_b_hex = hex::encode(Sha256::digest(&snap_b));
        for (kind, hex_id, payload) in [
            ("data", &d_b1_hex, d_b1.clone()),
            ("snapshots", &snap_b_hex, snap_b.clone()),
        ] {
            let (st, _, _) = node_b_isolated
                .http(
                    Method::POST,
                    &format!("/backup/friends/r1/{kind}/{hex_id}"),
                    Some(&auth_hdr),
                    payload,
                )
                .await;
            assert_eq!(st, StatusCode::OK);
        }
        let (disk_b2, _, _) = node_b_isolated.stop_preserve_disk().await;

        // Reconnect Node B -> Node A and verify bidirectional convergence!
        let node_b2 = ClusterNode::start(
            "b-reconn",
            &toml,
            0,
            None,
            Some(addr_a),
            cert_dir_b,
            peer_sha_b,
            Some(disk_b2),
        )
        .await;
        assert!(node_a.transport.wait_connected(Duration::from_secs(5)).await);
        assert!(node_b2.transport.wait_connected(Duration::from_secs(5)).await);

        wait_until(Duration::from_secs(5), || async {
            let (s1, _, _) = node_b2
                .http(
                    Method::GET,
                    &format!("/backup/friends/r1/snapshots/{snap_a_hex}"),
                    Some(&auth_hdr),
                    Bytes::new(),
                )
                .await;
            let (s2, _, _) = node_a
                .http(
                    Method::GET,
                    &format!("/backup/friends/r1/snapshots/{snap_b_hex}"),
                    Some(&auth_hdr),
                    Bytes::new(),
                )
                .await;
            s1 == StatusCode::OK && s2 == StatusCode::OK
        })
        .await;

        // Verify all payloads byte-for-byte on opposite nodes.
        let (st, _, got_da1) = node_b2
            .http(
                Method::GET,
                &format!("/backup/friends/r1/data/{d_a1_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_da1, d_a1);

        let (st, _, got_db1) = node_a
            .http(
                Method::GET,
                &format!("/backup/friends/r1/data/{d_b1_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_db1, d_b1);

        // Verify echo suppression: `list_local_seq_since` on A excludes B's blobs, and vice versa!
        let rk = ObjectRepo {
            group: "friends".into(),
            repo: "r1".into(),
        };
        let guard_a = node_a.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        let (_, seqs_a, _) = guard_a.list_local_seq_since(0, 100).unwrap();
        assert!(!seqs_a.iter().any(|s| s.sha256.map(hex::encode).as_deref() == Some(&d_b1_hex)));
        drop(guard_a);

        let guard_b = node_b2.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        let (_, seqs_b, _) = guard_b.list_local_seq_since(0, 100).unwrap();
        assert!(!seqs_b.iter().any(|s| s.sha256.map(hex::encode).as_deref() == Some(&d_a1_hex)));
        drop(guard_b);

        // Verify non-replicated `localonly` group stayed completely isolated.
        let (st, _, _) = node_b2
            .http(
                Method::GET,
                &format!("/backup/localonly/solo/data/{solo_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        node_b2.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn consistent_prefix_barrier_halts_index_and_snapshots_if_data_fetch_fails() {
        let (toml, auth_hdr) = standard_cluster_toml(None);
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start(
            "b",
            &toml,
            0,
            None,
            Some(addr_a.clone()),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_a.transport.wait_connected(Duration::from_secs(5)).await);
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/rbar/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let cfg = Bytes::from_static(br#"{"id":"rbar"}"#);
        let (st, _, _) = node_a
            .http(Method::POST, "/backup/friends/rbar/config", Some(&auth_hdr), cfg)
            .await;
        assert_eq!(st, StatusCode::OK);

        // Shut down Node B cleanly after initial sync of empty repo+config.
        let (disk_b, cert_dir_b, peer_sha_b) = node_b.stop_preserve_disk().await;
        wait_until(Duration::from_secs(3), || async {
            !node_a.transport.is_connected()
        })
        .await;

        let data_bytes = Bytes::from(vec![0x55u8; 2048]);
        let data_dig: [u8; 32] = Sha256::digest(&data_bytes).into();
        let data_hex = hex::encode(data_dig);
        let idx_bytes = Bytes::from_static(b"bar-index");
        let idx_dig: [u8; 32] = Sha256::digest(&idx_bytes).into();
        let idx_hex = hex::encode(idx_dig);
        let snap_bytes = Bytes::from_static(b"bar-snap");
        let snap_dig: [u8; 32] = Sha256::digest(&snap_bytes).into();
        let snap_hex = hex::encode(snap_dig);

        for (kind, hex_s, bytes) in [
            ("data", &data_hex, data_bytes.clone()),
            ("index", &idx_hex, idx_bytes.clone()),
            ("snapshots", &snap_hex, snap_bytes.clone()),
        ] {
            let (st, _, _) = node_a
                .http(
                    Method::POST,
                    &format!("/backup/friends/rbar/{kind}/{hex_s}"),
                    Some(&auth_hdr),
                    bytes,
                )
                .await;
            assert_eq!(st, StatusCode::OK);
        }

        // Corrupt D1's payload on Node A's disk so FetchBlob(D1) fails while Index/Snap stay intact.
        let rk = ObjectRepo {
            group: "friends".into(),
            repo: "rbar".into(),
        };
        let d_id = ObjectId::with_digest(ObjectKind::Data, data_dig).unwrap();
        let (pack_path, needle_off, _) = {
            let guard = node_a.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
            guard.debug_blob_disk_location(&d_id).unwrap()
        };
        let mut f = OpenOptions::new().read(true).write(true).open(&pack_path).unwrap();
        let mut orig_byte = [0u8; 1];
        use std::io::Read;
        f.seek(SeekFrom::Start(needle_off + NEEDLE_HEADER_LEN_V2 as u64)).unwrap();
        f.read_exact(&mut orig_byte).unwrap();
        f.seek(SeekFrom::Start(needle_off + NEEDLE_HEADER_LEN_V2 as u64)).unwrap();
        f.write_all(&[orig_byte[0] ^ 0xFF]).unwrap();
        f.flush().unwrap();
        node_a.storage.fd_cache().invalidate_prefix(pack_path.parent().unwrap());
        node_a.storage.cache().invalidate_repo(&rk);

        // Pause background auto-pull by calling pull_repo_delta directly after reconnect, or watch failure.
        let node_b2 = ClusterNode::start(
            "b2",
            &toml,
            0,
            None,
            Some(addr_a),
            cert_dir_b,
            peer_sha_b,
            Some(disk_b),
        )
        .await;
        assert!(node_b2.transport.wait_connected(Duration::from_secs(5)).await);

        let err_res = node_b2.repl.pull_repo_delta(&rk).await;
        assert!(err_res.is_err(), "pull must fail when Data blob fails FetchBlob");

        // Barrier check: NEITHER index NOR snapshots may exist on Node B!
        let guard_b = node_b2.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        assert!(guard_b
            .head_blob(&ObjectId::with_digest(ObjectKind::Index, idx_dig).unwrap())
            .is_err());
        assert!(guard_b
            .head_blob(&ObjectId::with_digest(ObjectKind::Snapshots, snap_dig).unwrap())
            .is_err());
        drop(guard_b);

        // Repair the flipped byte on Node A, clear caches, and verify Node B now converges all 3!
        f.seek(SeekFrom::Start(needle_off + NEEDLE_HEADER_LEN_V2 as u64)).unwrap();
        f.write_all(&orig_byte).unwrap();
        f.flush().unwrap();
        node_a.storage.fd_cache().invalidate_prefix(pack_path.parent().unwrap());
        node_a.storage.cache().invalidate_repo(&rk);

        node_b2.repl.pull_repo_delta(&rk).await.unwrap();
        let guard_b2 = node_b2.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        assert!(guard_b2.head_blob(&d_id).is_ok());
        assert!(guard_b2
            .head_blob(&ObjectId::with_digest(ObjectKind::Index, idx_dig).unwrap())
            .is_ok());
        assert!(guard_b2
            .head_blob(&ObjectId::with_digest(ObjectKind::Snapshots, snap_dig).unwrap())
            .is_ok());
        drop(guard_b2);

        node_b2.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbound_replication_exempt_from_group_quota_but_respects_min_free_bytes() {
        let (toml_a, auth_hdr) = standard_cluster_toml(Some("10KiB"));
        let (toml_b, _) = standard_cluster_toml(Some("1500B"));
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml_a,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start(
            "b",
            &toml_b,
            0,
            None,
            Some(addr_a),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/qrepo/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        let d1 = Bytes::from(vec![0x11u8; 1200]);
        let d1_hex = hex::encode(Sha256::digest(&d1));
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/friends/qrepo/data/{d1_hex}"),
                Some(&auth_hdr),
                d1.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        wait_until(Duration::from_secs(5), || async {
            let (s, _, _) = node_b
                .http(
                    Method::GET,
                    &format!("/backup/friends/qrepo/data/{d1_hex}"),
                    Some(&auth_hdr),
                    Bytes::new(),
                )
                .await;
            s == StatusCode::OK
        })
        .await;

        // Direct client upload to Node B hits 507 group quota (1200 + 600 > 1500).
        let d2 = Bytes::from(vec![0x22u8; 600]);
        let d2_hex = hex::encode(Sha256::digest(&d2));
        let (st, _, _) = node_b
            .http(
                Method::POST,
                &format!("/backup/friends/qrepo/data/{d2_hex}"),
                Some(&auth_hdr),
                d2.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);

        // Client uploads d2 to Node A -> Node B STILL accepts inbound replicated d2!
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/friends/qrepo/data/{d2_hex}"),
                Some(&auth_hdr),
                d2.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        wait_until(Duration::from_secs(5), || async {
            let (s, _, b) = node_b
                .http(
                    Method::GET,
                    &format!("/backup/friends/qrepo/data/{d2_hex}"),
                    Some(&auth_hdr),
                    Bytes::new(),
                )
                .await;
            s == StatusCode::OK && b == d2
        })
        .await;

        // Verify MEGAREST_MIN_FREE_BYTES floor still blocks inbound replication when disk is critically full.
        let full_dir = TempDir::new().unwrap();
        let full_cfg = StorageConfig {
            base_path: full_dir.path().to_path_buf(),
            min_free_bytes: u64::MAX,
            ..StorageConfig::default()
        };
        let mgr_full = StorageManager::open(full_cfg, CancellationToken::new()).unwrap();
        assert!(matches!(
            mgr_full
                .check_inbound_replication_free_space(ObjectKind::Data, 1024)
                .await,
            Err(StorageError::InsufficientStorage(_))
        ));
        mgr_full.shutdown().await;

        node_b.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sync_peer_first_ops_and_offline_503_retry_after() {
        let (toml, auth_hdr) = standard_cluster_toml(None);
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start(
            "b",
            &toml,
            0,
            None,
            Some(addr_a.clone()),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        // Online: create_repo, config, POST data -> DELETE data, and soft-delete repo!
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/rsync/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let cfg = Bytes::from_static(br#"{"id":"rsync"}"#);
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/rsync/config",
                Some(&auth_hdr),
                cfg.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        // Verify config synchronously replicated immediately on Node B!
        let (st, _, got_cfg) = node_b
            .http(
                Method::GET,
                "/backup/friends/rsync/config",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_cfg, cfg);

        // Create second repo & delete data synchronously right after upload.
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/rdel/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let d_sync = Bytes::from_static(b"delete-me-synchronously");
        let d_sync_hex = hex::encode(Sha256::digest(&d_sync));
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/friends/rdel/data/{d_sync_hex}"),
                Some(&auth_hdr),
                d_sync.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                &format!("/backup/friends/rdel/data/{d_sync_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        // Verify deleted on BOTH Node A and Node B!
        let (sa, _, _) = node_a
            .http(
                Method::GET,
                &format!("/backup/friends/rdel/data/{d_sync_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        let (sb, _, _) = node_b
            .http(
                Method::GET,
                &format!("/backup/friends/rdel/data/{d_sync_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(sa, StatusCode::NOT_FOUND);
        assert_eq!(sb, StatusCode::NOT_FOUND);

        // Delete non-existent blob online returns 404.
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                &format!("/backup/friends/rdel/data/{d_sync_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Soft-delete `rdel` online removes it from BOTH nodes!
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                "/backup/friends/rdel/",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (sa, _, _) = node_a
            .http(Method::GET, "/backup/friends/rdel/config", Some(&auth_hdr), Bytes::new())
            .await;
        let (sb, _, _) = node_b
            .http(Method::GET, "/backup/friends/rdel/config", Some(&auth_hdr), Bytes::new())
            .await;
        assert_eq!(sa, StatusCode::NOT_FOUND);
        assert_eq!(sb, StatusCode::NOT_FOUND);

        // Upload blob to `rsync` so we can test offline DELETE refusal next.
        let d_keep = Bytes::from_static(b"keep-when-offline");
        let d_keep_hex = hex::encode(Sha256::digest(&d_keep));
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/friends/rsync/data/{d_keep_hex}"),
                Some(&auth_hdr),
                d_keep.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        // Shut down Node B -> peer offline!
        node_b.shutdown().await;
        wait_until(Duration::from_secs(3), || async {
            !node_a.transport.is_connected()
        })
        .await;

        for (method, uri, body) in [
            (Method::POST, "/backup/friends/roff/?create=true", Bytes::new()),
            (
                Method::POST,
                "/backup/friends/rsync/config",
                Bytes::from_static(b"new-config"),
            ),
            (
                Method::DELETE,
                &format!("/backup/friends/rsync/data/{d_keep_hex}"),
                Bytes::new(),
            ),
            (Method::DELETE, "/backup/friends/rsync/", Bytes::new()),
        ] {
            let (st, hdr, _) = node_a.http(method, uri, Some(&auth_hdr), body).await;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "expected 503 on {uri}");
            assert_eq!(hdr.get("retry-after").unwrap(), "30");
        }

        // Local state on Node A untouched after offline refusals.
        let (st, _, got_cfg) = node_a
            .http(Method::GET, "/backup/friends/rsync/config", Some(&auth_hdr), Bytes::new())
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_cfg, cfg);
        let (st, _, got_dk) = node_a
            .http(
                Method::GET,
                &format!("/backup/friends/rsync/data/{d_keep_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_dk, d_keep);

        // Non-replicated group (`solo`) STILL allows offline create, config, delete, soft-delete!
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/localonly/s1/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/localonly/s1/config",
                Some(&auth_hdr),
                Bytes::from_static(b"solo-cfg"),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                "/backup/localonly/s1/config",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = node_a
            .http(Method::DELETE, "/backup/localonly/s1/", Some(&auth_hdr), Bytes::new())
            .await;
        assert_eq!(st, StatusCode::OK);

        node_a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn locks_best_effort_mirroring_union_list_fallback_get_and_offline_degradation() {
        let (toml, auth_hdr) = standard_cluster_toml(None);
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start(
            "b",
            &toml,
            0,
            None,
            Some(addr_a),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/rlock/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        // Lock 1 posted to Node A mirrors to Node B.
        let l1 = Bytes::from_static(b"lock-from-node-a");
        let l1_hex = hex::encode(Sha256::digest(&l1));
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/friends/rlock/locks/{l1_hex}"),
                Some(&auth_hdr),
                l1.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, got_b_l1) = node_b
            .http(
                Method::GET,
                &format!("/backup/friends/rlock/locks/{l1_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_b_l1, l1);

        // Inject Lock 2 ONLY into Node B locally (simulating partition-born lock).
        let l2 = Bytes::from_static(b"lock-only-on-node-b");
        let l2_dig: [u8; 32] = Sha256::digest(&l2).into();
        let l2_hex = hex::encode(l2_dig);
        let rk = ObjectRepo {
            group: "friends".into(),
            repo: "rlock".into(),
        };
        {
            let gb = node_b.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
            gb.put_blob_bytes(
                ObjectId::with_digest(ObjectKind::Locks, l2_dig).unwrap(),
                &l2,
            )
            .await
            .unwrap();
        }

        // Union LIST + fallback HEAD/GET (full & Range) on Node A see L2!
        let (st, _, list_json) = node_a
            .http(
                Method::GET,
                "/backup/friends/rlock/locks/",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let names: Vec<String> = serde_json::from_slice(&list_json).unwrap();
        assert!(names.contains(&l1_hex));
        assert!(names.contains(&l2_hex));

        let (st, hdr, _) = node_a
            .http(
                Method::HEAD,
                &format!("/backup/friends/rlock/locks/{l2_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdr.get("content-length").unwrap(), &l2.len().to_string());

        let (st, _, got_a_l2) = node_a
            .http(
                Method::GET,
                &format!("/backup/friends/rlock/locks/{l2_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_a_l2, l2);

        // Deleting L2 on Node A succeeds (deletes on B), second DELETE returns 404 (absent on both).
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                &format!("/backup/friends/rlock/locks/{l2_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                &format!("/backup/friends/rlock/locks/{l2_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Disconnect Node B: local lock ops succeed offline without 503!
        node_b.shutdown().await;
        wait_until(Duration::from_secs(3), || async {
            !node_a.transport.is_connected()
        })
        .await;

        let l3 = Bytes::from_static(b"offline-lock-l3");
        let l3_hex = hex::encode(Sha256::digest(&l3));
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/friends/rlock/locks/{l3_hex}"),
                Some(&auth_hdr),
                l3.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, got_l3) = node_a
            .http(
                Method::GET,
                &format!("/backup/friends/rlock/locks/{l3_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_l3, l3);
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                &format!("/backup/friends/rlock/locks/{l3_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        node_a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_disk_automatic_bootstrap_and_periodic_reconcile() {
        let (toml, auth_hdr) = standard_cluster_toml(None);
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;

        // Populate Node A before Node B (disk replacement / fresh initialized node) ever connects!
        let rk = ObjectRepo {
            group: "friends".into(),
            repo: "rboot".into(),
        };
        node_a.storage.local().create_repo(&rk, 1024 * 1024).await.unwrap();
        let cfg = Bytes::from_static(br#"{"id":"bootstrap-repo"}"#);
        let key_blob = Bytes::from_static(b"key-material");
        let key_dig: [u8; 32] = Sha256::digest(&key_blob).into();
        let small_data = Bytes::from(vec![0x42u8; 4096]);
        let small_dig: [u8; 32] = Sha256::digest(&small_data).into();
        let large_data = Bytes::from(vec![0x7Au8; 380 * 1024]);
        let large_dig: [u8; 32] = Sha256::digest(&large_data).into();
        let idx_blob = Bytes::from_static(b"boot-index");
        let idx_dig: [u8; 32] = Sha256::digest(&idx_blob).into();
        let snap_blob = Bytes::from_static(b"boot-snapshot");
        let snap_dig: [u8; 32] = Sha256::digest(&snap_blob).into();

        {
            let g = node_a.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
            g.put_blob_bytes(ObjectId::config(), &cfg).await.unwrap();
            g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Keys, key_dig).unwrap(), &key_blob)
                .await
                .unwrap();
            g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Data, small_dig).unwrap(), &small_data)
                .await
                .unwrap();
            g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Data, large_dig).unwrap(), &large_data)
                .await
                .unwrap();
            g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Index, idx_dig).unwrap(), &idx_blob)
                .await
                .unwrap();
            g.put_blob_bytes(
                ObjectId::with_digest(ObjectKind::Snapshots, snap_dig).unwrap(),
                &snap_blob,
            )
            .await
            .unwrap();
            g.flush().await.unwrap();
        }
        let a_max_local = {
            let g = node_a.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
            g.max_local_seq().unwrap()
        };

        // Start completely fresh initialized Node B (empty data dir, no repos).
        let node_b = ClusterNode::start(
            "b-empty",
            &toml,
            0,
            None,
            Some(addr_a),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        wait_until(Duration::from_secs(5), || async {
            node_b
                .peer_state
                .get_cursor("friends", "rboot")
                .ok()
                .flatten()
                .is_some_and(|c| c.state == RepoSyncState::Synced && c.peer_pulled_seq >= a_max_local)
        })
        .await;

        let (st, _, got_cfg) = node_b
            .http(Method::GET, "/backup/friends/rboot/config", Some(&auth_hdr), Bytes::new())
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_cfg, cfg);

        let (st, _, got_large) = node_b
            .http(
                Method::GET,
                &format!("/backup/friends/rboot/data/{}", hex::encode(large_dig)),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_large, large_data);

        let rec = node_b.repl.reconcile_all_now().await.unwrap();
        assert_eq!(rec.repos_checked, 1);

        node_b.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn break_glass_standalone_epoch_fencing_and_rebootstrap_from_peer() {
        let (toml, auth_hdr) = standard_cluster_toml(None);
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start(
            "b",
            &toml,
            0,
            None,
            Some(addr_a.clone()),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        for uri in ["/backup/friends/rfence/?create=true", "/backup/friends/rtrash/?create=true"] {
            let (st, _, _) = node_a.http(Method::POST, uri, Some(&auth_hdr), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK);
        }
        let d_keep = Bytes::from_static(b"fence-keep");
        let d_keep_hex = hex::encode(Sha256::digest(&d_keep));
        let d_del = Bytes::from_static(b"fence-delete-in-standalone");
        let d_del_hex = hex::encode(Sha256::digest(&d_del));
        for (h, b) in [(&d_keep_hex, d_keep.clone()), (&d_del_hex, d_del.clone())] {
            let (st, _, _) = node_a
                .http(
                    Method::POST,
                    &format!("/backup/friends/rfence/data/{h}"),
                    Some(&auth_hdr),
                    b,
                )
                .await;
            assert_eq!(st, StatusCode::OK);
        }

        wait_until(Duration::from_secs(5), || async {
            let (s, _, _) = node_b
                .http(
                    Method::GET,
                    &format!("/backup/friends/rfence/data/{d_del_hex}"),
                    Some(&auth_hdr),
                    Bytes::new(),
                )
                .await;
            s == StatusCode::OK
        })
        .await;

        // Partition: stop Node B (keep disk at epoch 1).
        let (disk_b, cert_dir_b, peer_sha_b) = node_b.stop_preserve_disk().await;
        wait_until(Duration::from_secs(3), || async {
            !node_a.transport.is_connected()
        })
        .await;

        // Before break-glass: DELETE returns 503.
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                &format!("/backup/friends/rfence/data/{d_del_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

        // Enable break-glass standalone on Node A -> bumps epoch to 2!
        let meta = node_a.repl.enable_break_glass_standalone().await.unwrap();
        assert_eq!(meta.cluster_epoch, 2);
        assert!(meta.standalone_mode);

        // Offline DELETE blob & DELETE repo succeed now!
        let (st, _, _) = node_a
            .http(
                Method::DELETE,
                &format!("/backup/friends/rfence/data/{d_del_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = node_a
            .http(Method::DELETE, "/backup/friends/rtrash/", Some(&auth_hdr), Bytes::new())
            .await;
        assert_eq!(st, StatusCode::OK);

        let d_new = Bytes::from_static(b"created-during-standalone");
        let d_new_hex = hex::encode(Sha256::digest(&d_new));
        let (st, _, _) = node_a
            .http(
                Method::POST,
                &format!("/backup/friends/rfence/data/{d_new_hex}"),
                Some(&auth_hdr),
                d_new.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        // Bring stale Node B back online (epoch 1) -> hits NeedsRebootstrap!
        let node_b_stale = ClusterNode::start(
            "b-stale",
            &toml,
            0,
            None,
            Some(addr_a),
            cert_dir_b,
            peer_sha_b,
            Some(disk_b),
        )
        .await;
        wait_until(Duration::from_secs(5), || async {
            node_b_stale.transport.status().state == PeerConnectionState::NeedsRebootstrap
                && node_a.transport.status().state == PeerConnectionState::NeedsRebootstrap
        })
        .await;

        // Rebootstrap Node B from Node A -> adopts epoch 2, trashes rtrash, deletes d_del, pulls d_new!
        let rep = node_b_stale.repl.rebootstrap_from_peer(None).await.unwrap();
        assert_eq!(node_b_stale.peer_state.meta().cluster_epoch, 2);
        assert!(!node_b_stale.peer_state.meta().standalone_mode);
        assert_eq!(rep.extra_repos_trashed, 1);
        assert!(rep.extra_blobs_deleted >= 1);

        let (s_keep, _, _) = node_b_stale
            .http(
                Method::GET,
                &format!("/backup/friends/rfence/data/{d_keep_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        let (s_new, _, got_new) = node_b_stale
            .http(
                Method::GET,
                &format!("/backup/friends/rfence/data/{d_new_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        let (s_del, _, _) = node_b_stale
            .http(
                Method::GET,
                &format!("/backup/friends/rfence/data/{d_del_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        let (s_trash, _, _) = node_b_stale
            .http(
                Method::GET,
                "/backup/friends/rtrash/data/",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(s_keep, StatusCode::OK);
        assert_eq!(s_new, StatusCode::OK);
        assert_eq!(got_new, d_new);
        assert_eq!(s_del, StatusCode::NOT_FOUND);
        assert_eq!(s_trash, StatusCode::NOT_FOUND);

        node_b_stale.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn induced_bit_rot_self_heals_transparently_on_http_get_verify_and_metrics() {
        let (toml, auth_hdr) = standard_cluster_toml(None);
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();
        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start(
            "b",
            &toml,
            0,
            None,
            Some(addr_a),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/rheal/?create=true",
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        let cfg = Bytes::from_static(br#"{"id":"heal-repo"}"#);
        let (st, _, _) = node_a
            .http(
                Method::POST,
                "/backup/friends/rheal/config",
                Some(&auth_hdr),
                cfg.clone(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);

        let d_small = Bytes::from(vec![0x33u8; 4096]);
        let d_small_dig: [u8; 32] = Sha256::digest(&d_small).into();
        let d_small_hex = hex::encode(d_small_dig);

        let d_large = Bytes::from(vec![0x77u8; 360 * 1024]);
        let d_large_dig: [u8; 32] = Sha256::digest(&d_large).into();
        let d_large_hex = hex::encode(d_large_dig);

        let d_verify = Bytes::from(vec![0x99u8; 4096]);
        let d_verify_dig: [u8; 32] = Sha256::digest(&d_verify).into();
        let d_verify_hex = hex::encode(d_verify_dig);

        for (h, b) in [
            (&d_small_hex, d_small.clone()),
            (&d_large_hex, d_large.clone()),
            (&d_verify_hex, d_verify.clone()),
        ] {
            let (st, _, _) = node_a
                .http(
                    Method::POST,
                    &format!("/backup/friends/rheal/data/{h}"),
                    Some(&auth_hdr),
                    b,
                )
                .await;
            assert_eq!(st, StatusCode::OK);
        }

        // Wait for Node B to pull all 3 blobs.
        let rk = ObjectRepo {
            group: "friends".into(),
            repo: "rheal".into(),
        };
        wait_until(Duration::from_secs(5), || async {
            let g = node_b.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
            g.head_blob(&ObjectId::with_digest(ObjectKind::Data, d_verify_dig).unwrap())
                .is_ok()
                && g.head_blob(&ObjectId::with_digest(ObjectKind::Data, d_large_dig).unwrap())
                    .is_ok()
        })
        .await;

        // Corrupt config payload, small data payload, large data needle header, and d_verify on Node B!
        let corrupt_at = |path: &Path, offset: u64| {
            let mut f = OpenOptions::new().read(true).write(true).open(path).unwrap();
            f.seek(SeekFrom::Start(offset)).unwrap();
            f.write_all(&[0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
            f.flush().unwrap();
        };

        {
            let gb = node_b.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
            let (p_cfg, off_cfg, _) = gb.debug_blob_disk_location(&ObjectId::config()).unwrap();
            let (p_sm, off_sm, _) = gb
                .debug_blob_disk_location(&ObjectId::with_digest(ObjectKind::Data, d_small_dig).unwrap())
                .unwrap();
            let (p_lg, off_lg, _) = gb
                .debug_blob_disk_location(&ObjectId::with_digest(ObjectKind::Data, d_large_dig).unwrap())
                .unwrap();
            let (p_vr, off_vr, _) = gb
                .debug_blob_disk_location(&ObjectId::with_digest(ObjectKind::Data, d_verify_dig).unwrap())
                .unwrap();

            corrupt_at(&p_cfg, off_cfg + NEEDLE_HEADER_LEN_V2 as u64);
            corrupt_at(&p_sm, off_sm + NEEDLE_HEADER_LEN_V2 as u64);
            // Corrupt header magic of large blob so stream_blob_range detects before 200 OK headers!
            corrupt_at(&p_lg, off_lg);
            corrupt_at(&p_vr, off_vr + NEEDLE_HEADER_LEN_V2 as u64);
        }
        node_b
            .storage
            .fd_cache()
            .invalidate_prefix(&node_b.storage.local().base_path().join("friends/rheal"));
        node_b.storage.cache().invalidate_repo(&rk);

        // Read config, small blob, and large blob via HTTP GET -> all 3 transparently self-heal & serve 200!
        let (st, _, got_cfg) = node_b
            .http(Method::GET, "/backup/friends/rheal/config", Some(&auth_hdr), Bytes::new())
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_cfg, cfg);

        let (st, _, got_small) = node_b
            .http(
                Method::GET,
                &format!("/backup/friends/rheal/data/{d_small_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_small, d_small);

        let (st, _, got_large) = node_b
            .http(
                Method::GET,
                &format!("/backup/friends/rheal/data/{d_large_hex}"),
                Some(&auth_hdr),
                Bytes::new(),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got_large, d_large);

        // Verify-time self-heal fixes `d_verify` and leaves 0 corrupt items!
        let vheal = node_b
            .repl
            .verify_and_heal_repo(&rk, 1024 * 1024, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(vheal.corrupt_found, 1);
        assert_eq!(vheal.blobs_healed, 1);
        assert!(vheal.heal_failures.is_empty());

        let gb = node_b.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        let final_verify = gb.verify(CancellationToken::new(), None).await.unwrap();
        assert!(final_verify.corrupt_items.is_empty(), "{:?}", final_verify.corrupt_items);
        drop(gb);

        // Verify pipeline stage telemetry captured both outbound (node_a) and inbound (node_b).
        let pipe_a = node_a.repl.pipeline_stats_snapshot();
        assert_eq!(pipe_a.out_in_flight, 0);
        assert!(pipe_a.out_blobs >= 3, "expected out_blobs >= 3, got {pipe_a:?}");
        assert!(pipe_a.out_bytes > 0);
        assert!(pipe_a.out_chunks >= 3);
        let pipe_b = node_b.repl.pipeline_stats_snapshot();
        assert_eq!(pipe_b.in_in_flight, 0);
        assert!(pipe_b.in_blobs >= 3, "expected in_blobs >= 3, got {pipe_b:?}");
        assert!(pipe_b.in_bytes > 0);
        assert!(pipe_b.in_read_chunks >= 3);

        // `/metrics` smoke check across all 6 Phase 9 metrics.
        telemetry::refresh_replication_metrics(&node_b.repl.metrics_snapshot());
        let (st, _, metrics_body) = node_b
            .http(Method::GET, "/metrics", None, Bytes::new())
            .await;
        assert_eq!(st, StatusCode::OK);
        let metrics_text = std::str::from_utf8(&metrics_body).unwrap();
        for metric_name in [
            "megarest_peer_repo_lag_seqs",
            "megarest_peer_repo_unsynced_bytes",
            "megarest_peer_replicated_blobs_total",
            "megarest_peer_replicated_bytes_total",
            "megarest_peer_healed_blobs_total",
            "megarest_peer_sync_ops_total",
        ] {
            assert!(
                metrics_text.contains(metric_name),
                "missing `{metric_name}` in:\n{metrics_text}"
            );
        }

        node_b.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test]
    async fn quic_config_push_online_invalid_rejection_and_offline_multiple_edits_convergence() {
        let (init_cfg, _) = standard_cluster_toml(None);
        let ui_h1 = bcrypt::hash("ui-pw1", 4).unwrap();
        let init_ui = format!(
            "[meta]\nversion = 1\nupdated_unix = 1700000000\n\n[[users]]\nusername = \"ops1\"\npassword_hash = \"{ui_h1}\"\n"
        );
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();

        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start_with_options(
            "a",
            Some(&init_cfg),
            Some(&init_ui),
            0,
            Some(udp_a),
            None,
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;
        let node_b = ClusterNode::start_with_options(
            "b",
            Some(&init_cfg),
            Some(&init_ui),
            0,
            None,
            Some(addr_a.clone()),
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;

        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);
        wait_until(Duration::from_secs(5), || async {
            node_a.peer_state.meta().config_synced_sha256 != [0; 32]
                && node_a.peer_state.meta().ui_users_synced_sha256 != [0; 32]
                && node_b.peer_state.meta().config_synced_sha256 != [0; 32]
                && node_b.peer_state.meta().ui_users_synced_sha256 != [0; 32]
        })
        .await;

        // 1. Online ConfigPush for both config.toml (add bob + bobgrp) and ui-users.toml (add ops_bob).
        let bob_hash = bcrypt::hash("bob-pw", 4).unwrap();
        let res_cfg = node_a
            .config_store
            .update_auth_config(0, |doc| {
                doc.users.push(crate::auth::UserConfig {
                    name: "bob".to_string(),
                    password_hash: bob_hash.clone(),
                    can_delete: false,
                    can_delete_repo: false,
                });
                doc.groups
                    .insert("bobgrp".to_string(), crate::auth::GroupConfig::default());
                Ok(())
            })
            .await
            .unwrap();
        assert!(res_cfg.peer_pushed, "{:?}", res_cfg.peer_push_error);

        let ops_bob_hash = bcrypt::hash("ops-bob-pw", 4).unwrap();
        let res_ui = node_a
            .config_store
            .update_ui_users(0, |doc| {
                doc.users.push(UiUserFileEntry {
                    username: "ops_bob".to_string(),
                    password_hash: ops_bob_hash.clone(),
                });
                Ok(())
            })
            .await
            .unwrap();
        assert!(res_ui.peer_pushed, "{:?}", res_ui.peer_push_error);

        // Node B immediately authenticates bob on bobgrp AND ops_bob in UI, with 0640 mode & no conflict!
        assert!(node_b
            .auth
            .verify_request("bobgrp", "bob", "bob-pw", RequiredPerm::ReadWrite)
            .await
            .is_ok());
        assert_eq!(
            node_b
                .ui_users
                .verify("ops_bob", "ops-bob-pw")
                .await
                .unwrap()
                .as_deref(),
            Some("ops_bob")
        );
        assert_eq!(node_b.peer_state.meta().config_version, res_cfg.snapshot.meta.version);
        assert_eq!(node_b.peer_state.meta().ui_users_version, res_ui.snapshot.meta.version);
        assert!(!node_b.peer_state.meta().config_conflict);
        assert!(!node_b.peer_state.meta().ui_users_conflict);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&node_b.cfg_path).unwrap().permissions().mode() & 0o777,
                0o640
            );
            assert_eq!(
                std::fs::metadata(&node_b.ui_users_path).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }

        // 2. Invalid ConfigPush TOML MUST be rejected without modifying Node B's disk or .peer-state.redb!
        let before_b_cfg = std::fs::read_to_string(&node_b.cfg_path).unwrap();
        let before_b_ver = node_b.peer_state.meta().config_version;
        let pt_a = node_a.repl.transport().unwrap();
        let invalid_toml = "bad_unknown_key = true\n".to_string();
        let bad_resp = node_a
            .repl
            .rpc_config_push(
                &pt_a,
                &crate::peer::wire::ConfigPushRequest {
                    target: "config".to_string(),
                    version: before_b_ver + 10,
                    updated_unix: unix_now_secs(),
                    origin_node: node_a.peer_state.meta().node_id,
                    sender_node_id: node_a.peer_state.meta().node_id,
                    prev_sha256: crate::config_store::sha256_bytes(before_b_cfg.as_bytes()),
                    base_sha256: crate::config_store::sha256_bytes(before_b_cfg.as_bytes()),
                    payload_sha256: crate::config_store::sha256_bytes(invalid_toml.as_bytes()),
                    payload_toml: invalid_toml,
                },
            )
            .await
            .unwrap();
        assert!(!bad_resp.ok);
        assert_eq!(bad_resp.code.as_deref(), Some("invalid_config"));
        assert_eq!(std::fs::read_to_string(&node_b.cfg_path).unwrap(), before_b_cfg);
        assert_eq!(node_b.peer_state.meta().config_version, before_b_ver);

        // 3. Offline multiple sequential edits on Node A -> Node B reconnects cleanly without false conflict!
        let (root_b, cert_b_dir, sha_a_saved) = node_b.stop_preserve_disk().await;
        wait_until(Duration::from_secs(3), || async {
            !node_a.transport.is_connected()
        })
        .await;

        let carol_hash = bcrypt::hash("carol-pw", 4).unwrap();
        let off1 = node_a
            .config_store
            .update_auth_config(0, |doc| {
                doc.users.push(crate::auth::UserConfig {
                    name: "carol".to_string(),
                    password_hash: carol_hash.clone(),
                    can_delete: false,
                    can_delete_repo: false,
                });
                Ok(())
            })
            .await
            .unwrap();
        assert!(!off1.peer_pushed);

        let dave_hash = bcrypt::hash("dave-pw", 4).unwrap();
        let off2 = node_a
            .config_store
            .update_auth_config(0, |doc| {
                doc.users.push(crate::auth::UserConfig {
                    name: "dave".to_string(),
                    password_hash: dave_hash.clone(),
                    can_delete: false,
                    can_delete_repo: false,
                });
                Ok(())
            })
            .await
            .unwrap();
        assert!(!off2.peer_pushed);

        let node_b2 = ClusterNode::start_from_preserved_disk(
            "b2",
            0,
            None,
            Some(addr_a),
            cert_b_dir,
            sha_a_saved,
            root_b,
        )
        .await;
        assert!(node_b2.transport.wait_connected(Duration::from_secs(5)).await);

        wait_until(Duration::from_secs(5), || async {
            node_b2
                .auth
                .verify_request("bobgrp", "dave", "dave-pw", RequiredPerm::ReadWrite)
                .await
                .is_ok()
        })
        .await;
        assert!(node_b2
            .auth
            .verify_request("bobgrp", "carol", "carol-pw", RequiredPerm::ReadWrite)
            .await
            .is_ok());
        assert!(!node_a.peer_state.meta().config_conflict);
        assert!(!node_b2.peer_state.meta().config_conflict);
        assert_eq!(node_b2.peer_state.meta().config_version, off2.snapshot.meta.version);

        for entry in std::fs::read_dir(node_b2.root_dir.path()).unwrap() {
            let fname = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!fname.contains(".conflict-"), "unexpected conflict file {fname}");
        }

        node_b2.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test]
    async fn quic_partition_concurrent_edit_conflict_detection_backup_and_metric() {
        let (mut init_cfg, _) = standard_cluster_toml(None);
        init_cfg = format!("[meta]\nversion = 1\nupdated_unix = 1700000000\n\n{init_cfg}");
        let ui_h1 = bcrypt::hash("ui-pw1", 4).unwrap();
        let init_ui = format!(
            "[meta]\nversion = 1\nupdated_unix = 1700000000\n\n[[users]]\nusername = \"ops1\"\npassword_hash = \"{ui_h1}\"\n"
        );
        let (cert_a, sha_a, cert_b, sha_b) = make_cert_pair();

        // Keep Node B bound so Node A can disconnect and reconnect later cleanly.
        let udp_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_b = udp_b.local_addr().unwrap().to_string();

        let node_b = ClusterNode::start_with_options(
            "b",
            Some(&init_cfg),
            Some(&init_ui),
            0,
            Some(udp_b),
            None,
            cert_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        let node_a = ClusterNode::start_with_options(
            "a",
            Some(&init_cfg),
            Some(&init_ui),
            0,
            None,
            Some(addr_b.clone()),
            cert_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;

        assert!(node_a.transport.wait_connected(Duration::from_secs(5)).await);
        wait_until(Duration::from_secs(5), || async {
            node_a.peer_state.meta().config_synced_sha256 != [0; 32]
                && node_a.peer_state.meta().ui_users_synced_sha256 != [0; 32]
                && node_b.peer_state.meta().config_synced_sha256 != [0; 32]
                && node_b.peer_state.meta().ui_users_synced_sha256 != [0; 32]
        })
        .await;

        // Partition: stop Node A.
        let (root_a, cert_a_dir, sha_b_saved) = node_a.stop_preserve_disk().await;
        wait_until(Duration::from_secs(3), || async {
            !node_b.transport.is_connected()
        })
        .await;

        // Winner Node B makes TWO edits offline (v1 -> v2 -> v3) to BOTH config.toml and ui-users.toml.
        let beta_h1 = bcrypt::hash("beta-tmp", 4).unwrap();
        let beta_h2 = bcrypt::hash("beta-pw", 4).unwrap();
        node_b
            .config_store
            .update_auth_config(0, |doc| {
                doc.users.push(crate::auth::UserConfig {
                    name: "beta".to_string(),
                    password_hash: beta_h1.clone(),
                    can_delete: false,
                    can_delete_repo: false,
                });
                Ok(())
            })
            .await
            .unwrap();
        let win_cfg = node_b
            .config_store
            .update_auth_config(0, |doc| {
                doc.users.last_mut().unwrap().password_hash = beta_h2.clone();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(win_cfg.snapshot.meta.version, 3);

        let ui_beta_h1 = bcrypt::hash("ui-beta-tmp", 4).unwrap();
        let ui_beta_h2 = bcrypt::hash("ui-beta-pw", 4).unwrap();
        node_b
            .config_store
            .update_ui_users(0, |doc| {
                doc.users.push(UiUserFileEntry {
                    username: "ui_beta".to_string(),
                    password_hash: ui_beta_h1.clone(),
                });
                Ok(())
            })
            .await
            .unwrap();
        let win_ui = node_b
            .config_store
            .update_ui_users(0, |doc| {
                doc.users.last_mut().unwrap().password_hash = ui_beta_h2.clone();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(win_ui.snapshot.meta.version, 3);

        // Isolated Node A makes ONE conflicting edit (v1 -> v2) to BOTH config.toml and ui-users.toml.
        let node_a_iso = ClusterNode::start_from_preserved_disk(
            "a_iso",
            0,
            None,
            None,
            cert_a_dir,
            sha_b_saved,
            root_a,
        )
        .await;
        let alpha_h = bcrypt::hash("alpha-pw", 4).unwrap();
        node_a_iso
            .config_store
            .update_auth_config(0, |doc| {
                doc.users.push(crate::auth::UserConfig {
                    name: "alpha".to_string(),
                    password_hash: alpha_h.clone(),
                    can_delete: false,
                    can_delete_repo: false,
                });
                Ok(())
            })
            .await
            .unwrap();
        let ui_alpha_h = bcrypt::hash("ui-alpha-pw", 4).unwrap();
        node_a_iso
            .config_store
            .update_ui_users(0, |doc| {
                doc.users.push(UiUserFileEntry {
                    username: "ui_alpha".to_string(),
                    password_hash: ui_alpha_h.clone(),
                });
                Ok(())
            })
            .await
            .unwrap();

        let displaced_cfg_toml = std::fs::read_to_string(&node_a_iso.cfg_path).unwrap();
        let displaced_ui_toml = std::fs::read_to_string(&node_a_iso.ui_users_path).unwrap();
        let (root_a, cert_a_dir, sha_b_saved) = node_a_iso.stop_preserve_disk().await;

        // Heal partition: reconnect Node A to Node B!
        let node_a2 = ClusterNode::start_from_preserved_disk(
            "a2",
            0,
            None,
            Some(addr_b),
            cert_a_dir,
            sha_b_saved,
            root_a,
        )
        .await;
        assert!(node_a2.transport.wait_connected(Duration::from_secs(5)).await);

        // Both nodes converge to Node B's v3 config.toml and ui-users.toml!
        wait_until(Duration::from_secs(5), || async {
            node_a2
                .auth
                .verify_request("friends", "beta", "beta-pw", RequiredPerm::ReadWrite)
                .await
                .is_ok()
                && node_a2
                    .ui_users
                    .verify("ui_beta", "ui-beta-pw")
                    .await
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some("ui_beta")
        })
        .await;

        assert!(node_a2
            .auth
            .verify_request("friends", "alpha", "alpha-pw", RequiredPerm::ReadWrite)
            .await
            .is_err());
        assert_eq!(
            node_a2.ui_users.verify("ui_alpha", "ui-alpha-pw").await.unwrap(),
            None
        );

        let a_meta = node_a2.peer_state.meta();
        assert!(a_meta.config_conflict);
        assert!(a_meta.ui_users_conflict);
        assert_eq!(a_meta.config_version, 3);
        assert_eq!(a_meta.ui_users_version, 3);

        // Verify displaced *.conflict-* backups on Node A contain exact displaced contents.
        let mut cfg_backups = Vec::new();
        let mut ui_backups = Vec::new();
        for entry in std::fs::read_dir(node_a2.root_dir.path()).unwrap() {
            let entry = entry.unwrap();
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("config.toml.conflict-") {
                cfg_backups.push(entry.path());
            } else if fname.starts_with("ui-users.toml.conflict-") {
                ui_backups.push(entry.path());
            }
        }
        assert_eq!(cfg_backups.len(), 1, "expected 1 config conflict backup");
        assert_eq!(ui_backups.len(), 1, "expected 1 ui-users conflict backup");
        assert_eq!(std::fs::read_to_string(&cfg_backups[0]).unwrap(), displaced_cfg_toml);
        assert_eq!(std::fs::read_to_string(&ui_backups[0]).unwrap(), displaced_ui_toml);

        // Verify Prometheus metrics reflect conflict = 1, version = 3, then reset to 0 on clear.
        telemetry::refresh_peer_metrics(&node_a2.transport.status());
        let (st, _, body) = node_a2.http(Method::GET, "/metrics", None, Bytes::new()).await;
        assert_eq!(st, StatusCode::OK);
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("megarest_peer_config_conflict 1"), "{text}");
        assert!(text.contains("megarest_peer_config_version 3"), "{text}");

        node_a2.peer_state.clear_config_conflict(false).unwrap();
        node_a2.peer_state.clear_config_conflict(true).unwrap();
        telemetry::refresh_peer_metrics(&node_a2.transport.status());
        let (st, _, body2) = node_a2.http(Method::GET, "/metrics", None, Bytes::new()).await;
        assert_eq!(st, StatusCode::OK);
        let text2 = std::str::from_utf8(&body2).unwrap();
        assert!(text2.contains("megarest_peer_config_conflict 0"), "{text2}");

        node_a2.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn token_bucket_acquire_observes_cancel_when_unthrottled() {
        let tb = TokenBucket::new(0);
        let cancel = CancellationToken::new();
        assert!(tb.acquire(1024, &cancel).await);
        assert!(tb.acquire(0, &cancel).await);

        cancel.cancel();
        assert!(!tb.acquire(1024, &cancel).await);
        assert!(!tb.acquire(0, &cancel).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn graceful_shutdown_aborts_in_flight_replication_promptly() {
        let (toml, _auth_hdr) = standard_cluster_toml(Some("500MiB"));
        let (dir_a, sha_a, dir_b, sha_b) = make_cert_pair();

        let udp_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = udp_a.local_addr().unwrap().to_string();

        let node_a = ClusterNode::start(
            "a",
            &toml,
            0,
            Some(udp_a),
            None,
            dir_a.path().to_path_buf(),
            sha_b,
            None,
        )
        .await;

        let rk = ObjectRepo {
            group: "friends".into(),
            repo: "rshut".into(),
        };
        node_a
            .storage
            .local()
            .create_repo(&rk, 32 * 1024 * 1024)
            .await
            .unwrap();
        let guard_a = node_a
            .storage
            .local()
            .open_repo(&rk, 32 * 1024 * 1024)
            .await
            .unwrap();

        // Seed 64 blobs (16 MiB total) on Node A before connecting Node B so bootstrap/sync
        // is actively transferring when shutdown fires.
        for i in 0..64u8 {
            let mut payload = vec![i.wrapping_mul(17).wrapping_add(1); 256 * 1024];
            payload[0] = i;
            let digest: [u8; 32] = Sha256::digest(&payload).into();
            let obj_id = ObjectId::with_digest(ObjectKind::Data, digest).unwrap();
            guard_a.put_blob_bytes(obj_id, &payload).await.unwrap();
        }
        guard_a.flush().await.unwrap();
        drop(guard_a);

        let node_b = ClusterNode::start(
            "b",
            &toml,
            0,
            None,
            Some(addr_a),
            dir_b.path().to_path_buf(),
            sha_a,
            None,
        )
        .await;
        assert!(node_b.transport.wait_connected(Duration::from_secs(5)).await);

        let repl_b = Arc::clone(&node_b.repl);
        let bootstrap_task = tokio::spawn(async move { repl_b.bootstrap_repo(&rk, false).await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        let shutdown_start = Instant::now();
        tokio::time::timeout(Duration::from_secs(3), async {
            node_b.repl.cancel();
            node_b.transport.shutdown().await;
            node_b.repl.shutdown().await;
            node_b.storage.shutdown().await;
        })
        .await
        .expect("node_b peer/storage shutdown hung during active replication");
        let _ = tokio::time::timeout(Duration::from_secs(2), bootstrap_task)
            .await
            .expect("bootstrap_repo did not abort promptly on cancel");
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(3),
            "shutdown took too long: {:?}",
            shutdown_start.elapsed()
        );

        let _ = node_b.shut_tx.send(true);
        let _ = node_b.http_handle.await;
        node_a.shutdown().await;
    }
}
