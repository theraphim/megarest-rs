//! Multi-peer `megarest-peer-v2` replication engine: relay-capable async pull with
//! unified `Put | Delete` causal ordering, N-active 2PC coordination, soft-delete
//! propagation, per-group epoch fencing/break-glass/rebootstrap, active-only lock
//! visibility, multi-peer `ConfigStore` gossip, and active-first self-healing.

mod rpc;
mod two_pc;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, broadcast};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthStore, EffectiveBackend, GroupLocalRole};
use crate::config::PeerConfig;
use crate::config_store::{ConfigStore, ConfigTarget, ConfigVersionTuple, origin_node_to_bytes};
use crate::hash::Sha256Hasher;
use crate::reload::Reloader;
use crate::storage::multi_repo::{RepoGuard, StorageManager};
use crate::storage::peer_state::{
    GroupEpochState, PeerConfigSync, PeerRepoCursor, PeerStateStore, RepoSyncState,
    SoftDeletedRepo, TxRole, TxState,
};
use crate::storage::redb_index::WriteSource;
use crate::storage::{
    BlobEntry, ObjectId, ObjectKind, ObjectRepo, StorageError, parse_hex_sha256, unix_now_secs,
    validate_repo_or_group_name,
};
use crate::telemetry;

use super::config::{PeerGroupRole, PeersConfig};
use super::transport::{PeerConnEvent, PeerConnectionState, PeerError, PeerTargetMeta, PeerTransport};
use super::wire::{
    ConfigPushRequest, ConfigPushResponse, FetchBlobRequest, FetchBlobResponseHeader,
    ListKindHashesRequest, ListKindHashesResponse, ListReposRequest, ListReposResponse,
    ListSeqSinceRequest, ListSeqSinceResponse, MAX_CONFIG_PUSH_TOML_BYTES, PeerLockDeleteRequest,
    PeerLockDeleteResponse, PeerLockGetRequest, PeerLockGetResponseHeader, PeerLockListRequest,
    PeerLockListResponse, PeerLockPutRequest, PeerLockPutResponse, PeerOp, STREAM_CHUNK_BYTES,
    SeqNotifyAck, SeqNotifyMessage, WireError, WireGroupHello, WireSeqEntry, WireSeqOp,
    read_typed_frame, stream_copy_with_sha256, write_frame_header,
};

use two_pc::ActiveTxLease;

pub(crate) const DELTA_PAGE_SIZE: usize = 512;
pub(crate) const KIND_HASH_PAGE_SIZE: usize = 1000;
const FALLBACK_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_REPO_PULLS: usize = 4;
const NOTIFY_COALESCE_DELAY: Duration = Duration::from_millis(15);
const LOCK_RPC_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const REMOTE_LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(200);
const RESOLVED_TX_MAX_AGE_SECS: u64 = 3600;

const BOOTSTRAP_KIND_ORDER: [ObjectKind; 5] = [
    ObjectKind::Config,
    ObjectKind::Keys,
    ObjectKind::Data,
    ObjectKind::Index,
    ObjectKind::Snapshots,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoReplicationMetrics {
    pub peer_name: String,
    pub peer_node_id: [u8; 16],
    pub group: String,
    pub repo: String,
    pub peer_pulled_seq: u64,
    pub peer_acked_seq: u64,
    pub peer_known_max_local_seq: u64,
    pub lag_seqs: u64,
    pub unsynced_bytes: u64,
    pub state: RepoSyncState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl RepoReplicationMetrics {
    fn from_cursor(
        peer_name: String,
        peer_node_id: [u8; 16],
        key: &ObjectRepo,
        cursor: &PeerRepoCursor,
    ) -> Self {
        Self {
            peer_name,
            peer_node_id,
            group: key.group.clone(),
            repo: key.repo.clone(),
            peer_pulled_seq: cursor.peer_pulled_seq,
            peer_acked_seq: cursor.peer_acked_seq,
            peer_known_max_local_seq: cursor.peer_pulled_seq,
            lag_seqs: 0,
            unsynced_bytes: 0,
            state: cursor.state,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAggregateMetrics {
    pub peer_name: String,
    pub peer_node_id: [u8; 16],
    pub total_lag_seqs: u64,
    pub total_unsynced_bytes: u64,
    pub repo_count: usize,
    pub syncing_repos: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ReplicationMetricsSnapshot {
    pub repos: Vec<RepoReplicationMetrics>,
    pub total_lag_seqs: u64,
    pub total_unsynced_bytes: u64,
    pub active_sync_repos: usize,
    pub by_peer: BTreeMap<String, PeerAggregateMetrics>,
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

impl PeerPipelineStats {
    fn add_assign(&mut self, rhs: &Self) {
        self.out_in_flight = self.out_in_flight.saturating_add(rhs.out_in_flight);
        self.out_blobs = self.out_blobs.saturating_add(rhs.out_blobs);
        self.out_bytes = self.out_bytes.saturating_add(rhs.out_bytes);
        self.out_chunks = self.out_chunks.saturating_add(rhs.out_chunks);
        self.out_open_index_us = self.out_open_index_us.saturating_add(rhs.out_open_index_us);
        self.out_disk_read_us = self.out_disk_read_us.saturating_add(rhs.out_disk_read_us);
        self.out_quic_write_us = self.out_quic_write_us.saturating_add(rhs.out_quic_write_us);
        self.out_finish_us = self.out_finish_us.saturating_add(rhs.out_finish_us);
        self.in_in_flight = self.in_in_flight.saturating_add(rhs.in_in_flight);
        self.in_blobs = self.in_blobs.saturating_add(rhs.in_blobs);
        self.in_bytes = self.in_bytes.saturating_add(rhs.in_bytes);
        self.in_read_chunks = self.in_read_chunks.saturating_add(rhs.in_read_chunks);
        self.in_rpc_header_us = self.in_rpc_header_us.saturating_add(rhs.in_rpc_header_us);
        self.in_quic_read_us = self.in_quic_read_us.saturating_add(rhs.in_quic_read_us);
        self.in_stage_write_us = self.in_stage_write_us.saturating_add(rhs.in_stage_write_us);
        self.in_commit_us = self.in_commit_us.saturating_add(rhs.in_commit_us);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerPipelineStageSnapshot {
    pub aggregate: PeerPipelineStats,
    pub by_peer: BTreeMap<String, PeerPipelineStats>,
}

#[derive(Default)]
pub struct PeerPipelineCounters {
    pub(crate) out_in_flight: AtomicU64,
    pub(crate) out_blobs: AtomicU64,
    pub(crate) out_bytes: AtomicU64,
    pub(crate) out_chunks: AtomicU64,
    pub(crate) out_open_index_us: AtomicU64,
    pub(crate) out_disk_read_us: AtomicU64,
    pub(crate) out_quic_write_us: AtomicU64,
    pub(crate) out_finish_us: AtomicU64,
    pub(crate) in_in_flight: AtomicU64,
    pub(crate) in_blobs: AtomicU64,
    pub(crate) in_bytes: AtomicU64,
    pub(crate) in_read_chunks: AtomicU64,
    pub(crate) in_rpc_header_us: AtomicU64,
    pub(crate) in_quic_read_us: AtomicU64,
    pub(crate) in_stage_write_us: AtomicU64,
    pub(crate) in_commit_us: AtomicU64,
}

impl PeerPipelineCounters {
    pub fn snapshot(&self) -> PeerPipelineStats {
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
pub(crate) fn add_us(target: &AtomicU64, d: Duration) {
    let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
    target.fetch_add(us, Ordering::Relaxed);
}

pub(crate) struct InFlightGuard<'a>(&'a AtomicU64);

impl<'a> InFlightGuard<'a> {
    pub(crate) fn enter(counter: &'a AtomicU64) -> Self {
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

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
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

#[derive(Debug, Clone, Default)]
struct PendingNotify {
    max_seq: u64,
    soft_deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PeerRepoKey {
    peer_name: String,
    repo: ObjectRepo,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MetricKey {
    peer_node_id: [u8; 16],
    repo: ObjectRepo,
}

/// Multi-peer `megarest-peer-v2` replication engine.
pub struct PeerReplicationEngine {
    pub(crate) peer_cfg: PeerConfig,
    pub(crate) peers_config: Arc<ArcSwap<Option<PeersConfig>>>,
    pub(crate) peer_state: Arc<PeerStateStore>,
    pub(crate) storage: Arc<StorageManager>,
    pub(crate) auth: Arc<AuthStore>,
    pub(crate) transport: OnceLock<Weak<PeerTransport>>,
    pub(crate) config_store: OnceLock<Weak<ConfigStore>>,
    pub(crate) reloader: OnceLock<Weak<Reloader>>,
    pub(crate) config_sync_lock: tokio::sync::Mutex<()>,
    peer_buckets: RwLock<HashMap<String, Arc<TokenBucket>>>,
    peer_pipelines: RwLock<HashMap<String, Arc<PeerPipelineCounters>>>,
    peer_fetch_sems: RwLock<HashMap<String, (usize, Arc<Semaphore>)>>,
    pub(crate) tx_locks: SyncMutex<HashMap<ObjectRepo, ActiveTxLease>>,
    pub(crate) tx_lock_notify: Arc<Notify>,
    repo_pull_locks: SyncMutex<HashMap<ObjectRepo, Arc<tokio::sync::Mutex<()>>>>,
    dirty_repos: SyncMutex<HashSet<PeerRepoKey>>,
    discover_requested: AtomicBool,
    pull_notify: Arc<Notify>,
    pending_notify: SyncMutex<HashMap<PeerRepoKey, PendingNotify>>,
    outbound_notify_wake: Arc<Notify>,
    pub(crate) ack_notify: Arc<Notify>,
    repo_metrics: RwLock<HashMap<MetricKey, RepoReplicationMetrics>>,
    active_sync_repos: Arc<AtomicUsize>,
    pub(crate) cancel: CancellationToken,
    tasks: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl PeerReplicationEngine {
    pub fn new(
        peer_cfg: PeerConfig,
        peers_config: Arc<ArcSwap<Option<PeersConfig>>>,
        peer_state: Arc<PeerStateStore>,
        storage: Arc<StorageManager>,
        auth: Arc<AuthStore>,
    ) -> Arc<Self> {
        let mut peer_buckets = HashMap::new();
        let mut peer_pipelines = HashMap::new();
        let mut peer_fetch_sems = HashMap::new();
        if let Some(cfg) = (**peers_config.load()).as_ref() {
            for p in &cfg.peers {
                let bw = p
                    .max_bandwidth
                    .unwrap_or(peer_cfg.max_bandwidth_bytes_per_sec);
                let conc = p.concurrency.unwrap_or(peer_cfg.concurrency).max(1);
                peer_buckets.insert(p.name.clone(), Arc::new(TokenBucket::new(bw)));
                peer_pipelines.insert(p.name.clone(), Arc::new(PeerPipelineCounters::default()));
                peer_fetch_sems.insert(p.name.clone(), (conc, Arc::new(Semaphore::new(conc))));
            }
        }

        let mut id_to_name: HashMap<[u8; 16], String> = HashMap::new();
        if let Ok(identities) = peer_state.list_peer_identities() {
            for (name, id) in identities {
                id_to_name.insert(id, name);
            }
        }

        let mut initial_metrics = HashMap::new();
        if let Ok(cursors) = peer_state.list_all_peer_cursors() {
            for (peer_node_id, group, repo, cursor) in cursors {
                let peer_name = id_to_name
                    .get(&peer_node_id)
                    .cloned()
                    .unwrap_or_else(|| hex::encode(peer_node_id));
                let rk = ObjectRepo { group, repo };
                initial_metrics.insert(
                    MetricKey {
                        peer_node_id,
                        repo: rk.clone(),
                    },
                    RepoReplicationMetrics::from_cursor(peer_name, peer_node_id, &rk, &cursor),
                );
            }
        }

        // Rehydrate unresolved participant 2PC leases so restarts never bypass QueryTx recovery.
        let mut tx_locks = HashMap::new();
        if let Ok(txs) = peer_state.list_txs() {
            for tx in txs {
                if tx.role == TxRole::Participant && tx.state == TxState::Prepared {
                    let rk = ObjectRepo {
                        group: tx.group,
                        repo: tx.repo,
                    };
                    tx_locks.insert(
                        rk,
                        ActiveTxLease {
                            tx_id: tx.tx_id,
                            holder_node_id: tx.coordinator_node_id,
                            lease_expires_unix_ms: tx.lease_expires_unix_ms,
                        },
                    );
                }
            }
        }

        Arc::new(Self {
            peer_cfg,
            peers_config,
            peer_state,
            storage,
            auth,
            transport: OnceLock::new(),
            config_store: OnceLock::new(),
            reloader: OnceLock::new(),
            config_sync_lock: tokio::sync::Mutex::new(()),
            peer_buckets: RwLock::new(peer_buckets),
            peer_pipelines: RwLock::new(peer_pipelines),
            peer_fetch_sems: RwLock::new(peer_fetch_sems),
            tx_locks: SyncMutex::new(tx_locks),
            tx_lock_notify: Arc::new(Notify::new()),
            repo_pull_locks: SyncMutex::new(HashMap::new()),
            dirty_repos: SyncMutex::new(HashSet::new()),
            discover_requested: AtomicBool::new(false),
            pull_notify: Arc::new(Notify::new()),
            pending_notify: SyncMutex::new(HashMap::new()),
            outbound_notify_wake: Arc::new(Notify::new()),
            ack_notify: Arc::new(Notify::new()),
            repo_metrics: RwLock::new(initial_metrics),
            active_sync_repos: Arc::new(AtomicUsize::new(0)),
            cancel: CancellationToken::new(),
            tasks: tokio::sync::Mutex::new(Vec::new()),
        })
    }

    /// Binds [`ConfigStore`] and [`Reloader`] via `Weak` pointers (preventing `Arc` cycles).
    pub fn attach_config_sync(&self, config_store: Arc<ConfigStore>, reloader: Arc<Reloader>) {
        let _ = self.config_store.set(Arc::downgrade(&config_store));
        let _ = self.reloader.set(Arc::downgrade(&reloader));
    }

    /// Binds the started [`PeerTransport`].
    pub fn attach_transport(&self, transport: &Arc<PeerTransport>) {
        let _ = self.transport.set(Arc::downgrade(transport));
    }

    pub fn transport(&self) -> Option<Arc<PeerTransport>> {
        self.transport.get().and_then(Weak::upgrade)
    }

    pub fn peer_state(&self) -> &Arc<PeerStateStore> {
        &self.peer_state
    }

    pub fn peers_config(&self) -> &Arc<ArcSwap<Option<PeersConfig>>> {
        &self.peers_config
    }

    /// Spawns background connection-event, coalesced pull, outbound `SeqNotify`,
    /// and periodic anti-entropy reconciliation tasks.
    pub async fn spawn_background_tasks(self: &Arc<Self>) {
        let mut handles = Vec::new();

        if let Some(pt) = self.transport() {
            let rx = pt.subscribe_peer_events();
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

    /// Signals immediate cancellation to all replication loops and in-flight batches.
    pub fn cancel(&self) {
        self.cancel.cancel();
        self.pull_notify.notify_waiters();
        self.outbound_notify_wake.notify_waiters();
        self.ack_notify.notify_waiters();
        self.tx_lock_notify.notify_waiters();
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

    // -------------------------------------------------------------------------
    // Per-peer limiters, pipeline counters & metrics
    // -------------------------------------------------------------------------

    pub(crate) fn bucket_for_peer(&self, peer_name: &str) -> Arc<TokenBucket> {
        if let Some(tb) = self.peer_buckets.read().get(peer_name).cloned() {
            return tb;
        }
        let bw = self.configured_bandwidth_for_peer(peer_name);
        let mut map = self.peer_buckets.write();
        Arc::clone(
            map.entry(peer_name.to_string())
                .or_insert_with(|| Arc::new(TokenBucket::new(bw))),
        )
    }

    pub(crate) fn pipeline_for_peer(&self, peer_name: &str) -> Arc<PeerPipelineCounters> {
        if let Some(p) = self.peer_pipelines.read().get(peer_name).cloned() {
            return p;
        }
        let mut map = self.peer_pipelines.write();
        Arc::clone(
            map.entry(peer_name.to_string())
                .or_insert_with(|| Arc::new(PeerPipelineCounters::default())),
        )
    }

    fn fetch_sem_for_peer(&self, peer_name: &str) -> Arc<Semaphore> {
        let want = self.configured_concurrency_for_peer(peer_name);
        if let Some((cur, sem)) = self.peer_fetch_sems.read().get(peer_name)
            && *cur == want
        {
            return Arc::clone(sem);
        }
        let mut map = self.peer_fetch_sems.write();
        let entry = map
            .entry(peer_name.to_string())
            .or_insert_with(|| (want, Arc::new(Semaphore::new(want))));
        if entry.0 != want {
            *entry = (want, Arc::new(Semaphore::new(want)));
        }
        Arc::clone(&entry.1)
    }

    fn configured_bandwidth_for_peer(&self, peer_name: &str) -> u64 {
        let cfg_guard = self.peers_config.load();
        (**cfg_guard)
            .as_ref()
            .and_then(|c| c.peer(peer_name))
            .and_then(|p| p.max_bandwidth)
            .unwrap_or(self.peer_cfg.max_bandwidth_bytes_per_sec)
    }

    fn configured_concurrency_for_peer(&self, peer_name: &str) -> usize {
        let cfg_guard = self.peers_config.load();
        (**cfg_guard)
            .as_ref()
            .and_then(|c| c.peer(peer_name))
            .and_then(|p| p.concurrency)
            .unwrap_or(self.peer_cfg.concurrency)
            .max(1)
    }

    /// Rebuilds per-peer token buckets, concurrency semaphores, and pipeline maps after `peers.toml` reload.
    pub fn on_peers_reloaded(&self) {
        let active_peers: HashMap<String, (u64, usize)> = {
            let cfg_guard = self.peers_config.load();
            match (**cfg_guard).as_ref() {
                Some(cfg) => cfg
                    .peers
                    .iter()
                    .map(|p| {
                        let bw = p
                            .max_bandwidth
                            .unwrap_or(self.peer_cfg.max_bandwidth_bytes_per_sec);
                        let conc = p.concurrency.unwrap_or(self.peer_cfg.concurrency).max(1);
                        (p.name.clone(), (bw, conc))
                    })
                    .collect(),
                None => HashMap::new(),
            }
        };

        {
            let mut buckets = self.peer_buckets.write();
            buckets.retain(|k, _| active_peers.contains_key(k));
            for (name, &(bw, _)) in &active_peers {
                let replace = buckets.get(name).is_none_or(|b| b.rate_bps() != bw);
                if replace {
                    buckets.insert(name.clone(), Arc::new(TokenBucket::new(bw)));
                }
            }
        }
        {
            let mut sems = self.peer_fetch_sems.write();
            sems.retain(|k, _| active_peers.contains_key(k));
            for (name, &(_, conc)) in &active_peers {
                let replace = sems.get(name).is_none_or(|(c, _)| *c != conc);
                if replace {
                    sems.insert(name.clone(), (conc, Arc::new(Semaphore::new(conc))));
                }
            }
        }
        {
            let mut pipes = self.peer_pipelines.write();
            pipes.retain(|k, _| active_peers.contains_key(k));
            for name in active_peers.keys() {
                pipes
                    .entry(name.clone())
                    .or_insert_with(|| Arc::new(PeerPipelineCounters::default()));
            }
        }

        // Refresh display peer names on cached metrics.
        if let Ok(identities) = self.peer_state.list_peer_identities() {
            let id_to_name: HashMap<[u8; 16], String> =
                identities.into_iter().map(|(n, id)| (id, n)).collect();
            let mut metrics = self.repo_metrics.write();
            for m in metrics.values_mut() {
                if let Some(name) = id_to_name.get(&m.peer_node_id) {
                    m.peer_name = name.clone();
                }
            }
        }

        // Drop pending dirty/notify items for removed peers and trigger discovery.
        self.dirty_repos
            .lock()
            .retain(|k| active_peers.contains_key(&k.peer_name));
        self.pending_notify
            .lock()
            .retain(|k, _| active_peers.contains_key(&k.peer_name));
        self.discover_requested.store(true, Ordering::Release);
        self.pull_notify.notify_one();
    }

    pub fn metrics_snapshot(&self) -> ReplicationMetricsSnapshot {
        let mut repos: Vec<RepoReplicationMetrics> =
            self.repo_metrics.read().values().cloned().collect();
        repos.sort_by(|a, b| {
            a.peer_name
                .cmp(&b.peer_name)
                .then_with(|| a.group.cmp(&b.group))
                .then_with(|| a.repo.cmp(&b.repo))
        });

        let mut total_lag_seqs = 0u64;
        let mut total_unsynced_bytes = 0u64;
        let mut by_peer: BTreeMap<String, PeerAggregateMetrics> = BTreeMap::new();
        for r in &repos {
            total_lag_seqs = total_lag_seqs.saturating_add(r.lag_seqs);
            total_unsynced_bytes = total_unsynced_bytes.saturating_add(r.unsynced_bytes);
            let agg = by_peer
                .entry(r.peer_name.clone())
                .or_insert_with(|| PeerAggregateMetrics {
                    peer_name: r.peer_name.clone(),
                    peer_node_id: r.peer_node_id,
                    ..Default::default()
                });
            agg.total_lag_seqs = agg.total_lag_seqs.saturating_add(r.lag_seqs);
            agg.total_unsynced_bytes = agg.total_unsynced_bytes.saturating_add(r.unsynced_bytes);
            agg.repo_count += 1;
            if matches!(
                r.state,
                RepoSyncState::CatchingUp | RepoSyncState::Bootstrapping
            ) {
                agg.syncing_repos += 1;
            }
        }

        ReplicationMetricsSnapshot {
            repos,
            total_lag_seqs,
            total_unsynced_bytes,
            active_sync_repos: self.active_sync_repos.load(Ordering::Acquire),
            by_peer,
        }
    }

    pub fn pipeline_stats_snapshot(&self) -> PeerPipelineStats {
        let mut agg = PeerPipelineStats::default();
        for counters in self.peer_pipelines.read().values() {
            agg.add_assign(&counters.snapshot());
        }
        agg
    }

    pub fn peer_pipeline_stats_snapshot(&self, peer_name: &str) -> PeerPipelineStats {
        self.peer_pipelines
            .read()
            .get(peer_name)
            .map(|c| c.snapshot())
            .unwrap_or_default()
    }

    pub fn pipeline_stage_snapshot(&self) -> PeerPipelineStageSnapshot {
        let mut aggregate = PeerPipelineStats::default();
        let mut by_peer = BTreeMap::new();
        for (name, counters) in self.peer_pipelines.read().iter() {
            let s = counters.snapshot();
            aggregate.add_assign(&s);
            by_peer.insert(name.clone(), s);
        }
        PeerPipelineStageSnapshot { aggregate, by_peer }
    }

    // -------------------------------------------------------------------------
    // Per-group metadata, epoch & role helpers
    // -------------------------------------------------------------------------

    pub fn group_epoch_state(&self, group: &str) -> GroupEpochState {
        self.peer_state
            .get_group_epoch(group)
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    pub fn is_group_fenced_for_peer(&self, group: &str, peer_name: &str) -> bool {
        self.group_epoch_state(group).fenced_peers.contains(peer_name)
    }

    pub fn is_group_needs_rebootstrap(&self, group: &str) -> bool {
        self.group_epoch_state(group).needs_rebootstrap
    }

    /// Returns `(role, ignore_deletes)` for `(peer_name, local_group)` if authorized.
    pub fn peer_group_role(
        &self,
        peer_name: &str,
        local_group: &str,
    ) -> Option<(PeerGroupRole, bool)> {
        let auth_snap = self.auth.snapshot();
        let g = auth_snap.groups.get(local_group)?;
        if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
            return None;
        }
        let assign = g.peer_assignments.iter().find(|a| a.peer_name == peer_name)?;
        let ignore_deletes = g.local_role == GroupLocalRole::Archive || {
            let cfg_guard = self.peers_config.load();
            (**cfg_guard)
                .as_ref()
                .and_then(|c| c.peer(peer_name))
                .and_then(|p| p.group_mapping_by_local(local_group))
                .is_some_and(|m| m.ignore_deletes)
        };
        Some((assign.role, ignore_deletes))
    }

    /// Returns non-fenced `Active` peer names for `group` (empty if `standalone_mode == true`
    /// or local group role is not `Active`).
    pub fn active_peer_names_for_group(&self, group: &str) -> Vec<String> {
        let epoch_state = self.group_epoch_state(group);
        if epoch_state.standalone_mode {
            return Vec::new();
        }
        let auth_snap = self.auth.snapshot();
        let Some(g) = auth_snap.groups.get(group) else {
            return Vec::new();
        };
        if g.local_role != GroupLocalRole::Active
            || !matches!(g.backend, EffectiveBackend::Local { .. })
        {
            return Vec::new();
        }
        let mut out: Vec<String> = g
            .peer_assignments
            .iter()
            .filter(|a| {
                a.role == PeerGroupRole::Active && !epoch_state.fenced_peers.contains(&a.peer_name)
            })
            .map(|a| a.peer_name.clone())
            .collect();
        out.sort();
        out
    }

    /// Builds `WireGroupHello` entries for all local hosted groups authorized for `peer_name`,
    /// using the peer's mapped `remote_group` name from `GroupPeerAssignment` / `translate_local_to_remote`.
    pub fn build_group_hellos_for_peer(&self, peer_name: &str) -> Vec<WireGroupHello> {
        let auth_snap = self.auth.snapshot();
        let peers_guard = self.peers_config.load();
        let peers_ref = (**peers_guard).as_ref();

        let mut out = Vec::new();
        for g in auth_snap.groups.values() {
            if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
                continue;
            }
            let Some(assign) = g.peer_assignments.iter().find(|a| a.peer_name == peer_name)
            else {
                continue;
            };
            let remote_group = peers_ref
                .and_then(|c| c.translate_local_to_remote(peer_name, &g.name))
                .unwrap_or(&assign.remote_group)
                .to_string();
            let epoch_state = self.group_epoch_state(&g.name);
            out.push(WireGroupHello {
                group: remote_group,
                role: g.local_role.as_str().to_string(),
                group_epoch: epoch_state.group_epoch,
                fenced: epoch_state.fenced_peers.contains(peer_name),
            });
        }
        out.sort_by(|a, b| a.group.cmp(&b.group));
        out
    }

    pub fn replicated_group_names(&self) -> Vec<String> {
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

    pub(crate) fn remote_group_for(&self, peer_name: &str, local_group: &str) -> Option<String> {
        let auth_snap = self.auth.snapshot();
        let g = auth_snap.groups.get(local_group)?;
        if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
            return None;
        }
        let assign = g.peer_assignments.iter().find(|a| a.peer_name == peer_name)?;
        let peers_guard = self.peers_config.load();
        let mapped = (**peers_guard)
            .as_ref()
            .and_then(|c| c.translate_local_to_remote(peer_name, local_group))
            .unwrap_or(&assign.remote_group);
        Some(mapped.to_string())
    }

    pub(crate) fn local_group_role(&self, group: &str) -> Option<GroupLocalRole> {
        self.auth.snapshot().groups.get(group).map(|g| g.local_role)
    }

    pub(crate) fn local_pack_size(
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

    pub(crate) fn peers_hosting_group_except(
        &self,
        group: &str,
        exclude_peer: Option<&str>,
    ) -> Vec<String> {
        let Some(pt) = self.transport() else {
            return Vec::new();
        };
        let auth_snap = self.auth.snapshot();
        let Some(g) = auth_snap.groups.get(group) else {
            return Vec::new();
        };
        if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
            return Vec::new();
        }
        let epoch_state = self.group_epoch_state(group);
        let mut peers = Vec::new();
        for assign in &g.peer_assignments {
            if exclude_peer == Some(assign.peer_name.as_str()) {
                continue;
            }
            if epoch_state.fenced_peers.contains(&assign.peer_name) {
                continue;
            }
            if matches!(
                assign.role,
                PeerGroupRole::Active | PeerGroupRole::PassiveTarget
            ) && pt.is_connected(&assign.peer_name)
            {
                peers.push(assign.peer_name.clone());
            }
        }
        peers.sort();
        peers
    }

    pub(crate) fn upstream_peers_for_group(&self, group: &str) -> Vec<String> {
        let Some(pt) = self.transport() else {
            return Vec::new();
        };
        let auth_snap = self.auth.snapshot();
        let Some(g) = auth_snap.groups.get(group) else {
            return Vec::new();
        };
        if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
            return Vec::new();
        }
        let epoch_state = self.group_epoch_state(group);
        let mut candidates: Vec<(u8, u64, String)> = Vec::new();
        for assign in &g.peer_assignments {
            if !matches!(
                assign.role,
                PeerGroupRole::Active | PeerGroupRole::PassiveSource
            ) {
                continue;
            }
            if epoch_state.fenced_peers.contains(&assign.peer_name) {
                continue;
            }
            if !pt.is_connected(&assign.peer_name) {
                continue;
            }
            let tier = if assign.role == PeerGroupRole::Active {
                0
            } else {
                1
            };
            let rtt_us = pt
                .slot_status(&assign.peer_name)
                .and_then(|s| s.rtt_ms)
                .map(|ms| (ms * 1000.0) as u64)
                .unwrap_or(u64::MAX);
            candidates.push((tier, rtt_us, assign.peer_name.clone()));
        }
        candidates.sort();
        candidates.into_iter().map(|(_, _, n)| n).collect()
    }

    fn all_connected_peers_for_group(&self, group: &str) -> Vec<String> {
        let Some(pt) = self.transport() else {
            return Vec::new();
        };
        let auth_snap = self.auth.snapshot();
        let Some(g) = auth_snap.groups.get(group) else {
            return Vec::new();
        };
        if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
            return Vec::new();
        }
        let epoch_state = self.group_epoch_state(group);
        let mut candidates: Vec<(u8, u64, String)> = Vec::new();
        for assign in &g.peer_assignments {
            if epoch_state.fenced_peers.contains(&assign.peer_name) {
                continue;
            }
            if !pt.is_connected(&assign.peer_name) {
                continue;
            }
            let tier = match assign.role {
                PeerGroupRole::Active => 0,
                PeerGroupRole::PassiveSource => 1,
                PeerGroupRole::PassiveTarget => 2,
            };
            let rtt_us = pt
                .slot_status(&assign.peer_name)
                .and_then(|s| s.rtt_ms)
                .map(|ms| (ms * 1000.0) as u64)
                .unwrap_or(u64::MAX);
            candidates.push((tier, rtt_us, assign.peer_name.clone()));
        }
        candidates.sort();
        candidates.into_iter().map(|(_, _, n)| n).collect()
    }

    fn repo_pull_lock(&self, key: &ObjectRepo) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.repo_pull_locks.lock();
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn update_repo_metric<F>(&self, peer_name: &str, peer_node_id: [u8; 16], key: &ObjectRepo, f: F)
    where
        F: FnOnce(&mut RepoReplicationMetrics),
    {
        let mut map = self.repo_metrics.write();
        let mk = MetricKey {
            peer_node_id,
            repo: key.clone(),
        };
        let entry = map.entry(mk).or_insert_with(|| RepoReplicationMetrics {
            peer_name: peer_name.to_string(),
            peer_node_id,
            group: key.group.clone(),
            repo: key.repo.clone(),
            peer_pulled_seq: 0,
            peer_acked_seq: 0,
            peer_known_max_local_seq: 0,
            lag_seqs: 0,
            unsynced_bytes: 0,
            state: RepoSyncState::Synced,
            last_error: None,
        });
        entry.peer_name = peer_name.to_string();
        f(entry);
    }

    pub(crate) fn remove_repo_tracking_all_peers(&self, key: &ObjectRepo) {
        self.repo_metrics.write().retain(|k, _| &k.repo != key);
        self.dirty_repos.lock().retain(|k| &k.repo != key);
        self.pending_notify.lock().retain(|k, _| &k.repo != key);
        if let Ok(all) = self.peer_state.list_all_peer_cursors() {
            for (peer_id, group, repo, _) in all {
                if group == key.group && repo == key.repo {
                    let _ = self
                        .peer_state
                        .delete_cursor_for_peer(peer_id, &group, &repo);
                }
            }
        }
    }

    fn remove_repo_tracking_for_peer(&self, peer_name: &str, peer_node_id: [u8; 16], key: &ObjectRepo) {
        self.repo_metrics.write().remove(&MetricKey {
            peer_node_id,
            repo: key.clone(),
        });
        self.dirty_repos.lock().remove(&PeerRepoKey {
            peer_name: peer_name.to_string(),
            repo: key.clone(),
        });
        self.pending_notify.lock().remove(&PeerRepoKey {
            peer_name: peer_name.to_string(),
            repo: key.clone(),
        });
        let _ = self
            .peer_state
            .delete_cursor_for_peer(peer_node_id, &key.group, &key.repo);
    }

    pub(crate) fn peer_acked_seq_for(&self, peer_node_id: [u8; 16], key: &ObjectRepo) -> u64 {
        self.repo_metrics
            .read()
            .get(&MetricKey {
                peer_node_id,
                repo: key.clone(),
            })
            .map(|m| m.peer_acked_seq)
            .unwrap_or(0)
    }

    pub(crate) fn record_peer_ack(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
        key: &ObjectRepo,
        seq: u64,
    ) {
        if seq > 0 {
            self.update_repo_metric(peer_name, peer_node_id, key, |m| {
                m.peer_acked_seq = m.peer_acked_seq.max(seq);
            });
            self.ack_notify.notify_waiters();
        }
    }

    fn record_transport_active_sync(&self, peer_name: &str) -> Option<ActiveSyncGuard> {
        self.transport()
            .and_then(|pt| pt.active_sync_repos_counter(peer_name))
            .map(|c| ActiveSyncGuard::enter(&c))
    }

    // -------------------------------------------------------------------------
    // Notification & scheduling API
    // -------------------------------------------------------------------------

    /// Enqueues coalesced `SeqNotify` for all connected peers hosting `rk.group`.
    pub fn notify_local_write(&self, rk: &ObjectRepo, max_seq: u64) {
        self.notify_downstream_peers_except(rk, max_seq, None, None);
    }

    pub(crate) fn notify_downstream_peers_except(
        &self,
        rk: &ObjectRepo,
        max_seq: u64,
        exclude_peer: Option<&str>,
        soft_deleted: Option<bool>,
    ) {
        let targets = self.peers_hosting_group_except(&rk.group, exclude_peer);
        if targets.is_empty() {
            return;
        }
        {
            let mut pending = self.pending_notify.lock();
            for peer_name in targets {
                let entry = pending
                    .entry(PeerRepoKey {
                        peer_name,
                        repo: rk.clone(),
                    })
                    .or_default();
                entry.max_seq = entry.max_seq.max(max_seq);
                if soft_deleted == Some(true) {
                    entry.soft_deleted = true;
                }
            }
        }
        self.outbound_notify_wake.notify_one();
    }

    /// Marks `(peer_name, rk)` dirty for immediate background delta pull.
    pub fn schedule_pull(&self, peer_name: &str, rk: ObjectRepo) {
        self.dirty_repos.lock().insert(PeerRepoKey {
            peer_name: peer_name.to_string(),
            repo: rk,
        });
        self.pull_notify.notify_one();
    }

    // -------------------------------------------------------------------------
    // Multi-peer ConfigStore gossip
    // -------------------------------------------------------------------------

    pub fn max_known_peer_config_version(&self, target: ConfigTarget) -> u64 {
        let Some(pt) = self.transport() else {
            return 0;
        };
        let cfg_guard = self.peers_config.load();
        let Some(cfg) = (**cfg_guard).as_ref() else {
            return 0;
        };
        let mut max_ver = 0u64;
        for peer_name in pt.connected_peers() {
            let trusted =
                cfg.should_push_config_to(&peer_name) || cfg.can_accept_config_push(&peer_name);
            if !trusted {
                continue;
            }
            if let Some(m) = pt.peer_target_meta(&peer_name, target.is_ui_users()) {
                max_ver = max_ver.max(m.version);
            }
        }
        max_ver
    }

    /// Pushes `target` to every connected peer where `should_push_config_to(peer_name)` is true.
    /// Returns the number of peers successfully pushed/acknowledged, or `Err(...)` if any failed
    /// (while still attempting all eligible peers).
    pub async fn push_config_target_to_all(
        &self,
        target: ConfigTarget,
        prev_sha256: [u8; 32],
    ) -> Result<usize, String> {
        self.push_config_target_filtered(target, prev_sha256, None, None)
            .await
    }

    /// Forwards an accepted remote `ConfigPush` to every other connected pushable peer.
    pub async fn forward_config_push_to_others(
        &self,
        target: ConfigTarget,
        exclude_peer: &str,
        prev_sha256: [u8; 32],
    ) {
        if let Err(err) = self
            .push_config_target_filtered(target, prev_sha256, Some(exclude_peer), None)
            .await
        {
            tracing::warn!(
                target = target.as_str(),
                exclude_peer = %exclude_peer,
                error = %err,
                "ConfigPush gossip forward reported errors"
            );
        }
    }

    async fn push_config_target_filtered(
        &self,
        target: ConfigTarget,
        prev_sha256: [u8; 32],
        exclude_peer: Option<&str>,
        only_peer: Option<&str>,
    ) -> Result<usize, String> {
        let Some(cs) = self.config_store.get().and_then(Weak::upgrade) else {
            return Ok(0);
        };
        if cs.is_read_only() && exclude_peer.is_none() && only_peer.is_none() {
            return Ok(0);
        }
        let Some(pt) = self.transport() else {
            return Ok(0);
        };

        let targets: Vec<String> = {
            let cfg_guard = self.peers_config.load();
            let Some(cfg) = (**cfg_guard).as_ref() else {
                return Ok(0);
            };
            pt.connected_peers()
                .into_iter()
                .filter(|name| {
                    if let Some(only) = only_peer
                        && name != only
                    {
                        return false;
                    }
                    if let Some(excl) = exclude_peer
                        && name == excl
                    {
                        return false;
                    }
                    cfg.should_push_config_to(name)
                })
                .collect()
        };
        if targets.is_empty() {
            return Ok(0);
        }

        let _guard = self.config_sync_lock.lock().await;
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

        let meta = self.peer_state.node_meta();
        let (ver, updated_unix, origin_node, recent_shas) = match target {
            ConfigTarget::Config => (
                meta.config_version,
                meta.config_updated_unix,
                meta.config_origin_node,
                meta.recent_config_sha256s.clone(),
            ),
            ConfigTarget::UiUsers => (
                meta.ui_users_version,
                meta.ui_users_updated_unix,
                meta.ui_users_origin_node,
                meta.recent_ui_users_sha256s.clone(),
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

        let mut js: JoinSet<(String, Result<bool, String>)> = JoinSet::new();
        for peer_name in targets {
            let Some(peer_node_id) = pt.peer_node_id(&peer_name) else {
                continue;
            };
            let peer_sync = self
                .peer_state
                .get_peer_config_sync(peer_node_id)
                .ok()
                .flatten()
                .unwrap_or_default();
            let synced_sha = match target {
                ConfigTarget::Config => peer_sync.config_synced_sha256,
                ConfigTarget::UiUsers => peer_sync.ui_users_synced_sha256,
            };
            if let Some(peer_meta) = pt.peer_target_meta(&peer_name, target.is_ui_users())
                && peer_meta.sha256 == snap.sha256
                && synced_sha == snap.sha256
            {
                continue;
            }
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
                recent_sha256s: recent_shas.clone(),
                payload_sha256: snap.sha256,
                payload_toml: snap.raw_toml.clone(),
            };
            let pt_c = Arc::clone(&pt);
            let ps_c = Arc::clone(&self.peer_state);
            let payload_sha = snap.sha256;
            js.spawn(async move {
                let res = rpc_config_push(&pt_c, &peer_name, &req).await;
                match res {
                    Ok(resp) => {
                        if resp.ok {
                            if resp.code.as_deref() != Some("already_superseded") {
                                let _ = update_peer_sync_sha(
                                    &ps_c,
                                    peer_node_id,
                                    target,
                                    payload_sha,
                                );
                            }
                            if resp.conflict {
                                let _ = ps_c.update_node_meta(|m| {
                                    if target.is_ui_users() {
                                        m.ui_users_conflict = true;
                                    } else {
                                        m.config_conflict = true;
                                    }
                                    Ok(())
                                });
                            }
                            pt_c.update_peer_target_meta(
                                &peer_name,
                                target.is_ui_users(),
                                PeerTargetMeta {
                                    version: resp.current_version,
                                    updated_unix: effective_updated,
                                    origin_node: effective_origin,
                                    sha256: resp.current_sha256,
                                },
                            );
                            (peer_name, Ok(true))
                        } else {
                            if resp.conflict {
                                let _ = ps_c.update_node_meta(|m| {
                                    if target.is_ui_users() {
                                        m.ui_users_conflict = true;
                                    } else {
                                        m.config_conflict = true;
                                    }
                                    Ok(())
                                });
                            }
                            let msg = resp
                                .error
                                .unwrap_or_else(|| "peer rejected ConfigPush".to_string());
                            (peer_name, Err(msg))
                        }
                    }
                    Err(e) => (peer_name, Err(format!("ConfigPush RPC failed: {e}"))),
                }
            });
        }

        let mut pushed = 0usize;
        let mut errs = Vec::new();
        while let Some(joined) = js.join_next().await {
            match joined {
                Ok((_, Ok(true))) => pushed += 1,
                Ok((_, Ok(false))) => {}
                Ok((peer, Err(e))) => errs.push(format!("{peer}: {e}")),
                Err(e) => errs.push(format!("ConfigPush task panicked: {e}")),
            }
        }
        if errs.is_empty() {
            Ok(pushed)
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn reconcile_configs_for_peer(&self, peer_name: &str) {
        let Some(cs) = self.config_store.get().and_then(Weak::upgrade) else {
            return;
        };
        let Some(pt) = self.transport() else {
            return;
        };
        if !pt.is_connected(peer_name) {
            return;
        }
        let (should_push, is_unidirectional_push) = {
            let cfg_guard = self.peers_config.load();
            (**cfg_guard)
                .as_ref()
                .map(|c| {
                    let push = c.should_push_config_to(peer_name);
                    let accept = c.can_accept_config_push(peer_name);
                    (push, push && !accept)
                })
                .unwrap_or((false, false))
        };
        if !should_push {
            return;
        }
        let Some(peer_node_id) = pt.peer_node_id(peer_name) else {
            return;
        };

        for target in [ConfigTarget::Config, ConfigTarget::UiUsers] {
            let snap_opt = cs.load(target).await.ok();
            let _ = cs.sync_startup_peer_meta(target, snap_opt.as_ref());

            let local_meta = self.peer_state.node_meta();
            let (local_ver, local_ts, local_origin, local_sha) = match target {
                ConfigTarget::Config => (
                    local_meta.config_version,
                    local_meta.config_updated_unix,
                    local_meta.config_origin_node,
                    local_meta.config_sha256,
                ),
                ConfigTarget::UiUsers => (
                    local_meta.ui_users_version,
                    local_meta.ui_users_updated_unix,
                    local_meta.ui_users_origin_node,
                    local_meta.ui_users_sha256,
                ),
            };
            if local_sha == [0u8; 32] {
                continue;
            }
            let Some(peer_meta) = pt.peer_target_meta(peer_name, target.is_ui_users()) else {
                continue;
            };
            let synced_sha = self
                .peer_state
                .get_peer_config_sync(peer_node_id)
                .ok()
                .flatten()
                .map(|s| match target {
                    ConfigTarget::Config => s.config_synced_sha256,
                    ConfigTarget::UiUsers => s.ui_users_synced_sha256,
                })
                .unwrap_or([0u8; 32]);

            if peer_meta.sha256 == local_sha {
                if synced_sha != local_sha {
                    let _ = update_peer_sync_sha(&self.peer_state, peer_node_id, target, local_sha);
                }
                continue;
            }

            let push_needed = if peer_meta.sha256 == [0u8; 32] {
                true
            } else if is_unidirectional_push
                && (peer_meta.version == 0
                    || peer_meta.origin_node == peer_node_id
                    || peer_meta.origin_node == [0u8; 16])
            {
                // On a unidirectional push edge (`sync_config = "push"`), upstream is
                // strictly authoritative over any unversioned or follower-originated
                // config on the downstream node (e.g. RPM template or local edit that
                // bumped the follower's .peer-state.redb version above upstream's v0).
                true
            } else if local_ver == 0 && peer_meta.version == 0 {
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

            if push_needed {
                match self
                    .push_config_target_filtered(target, synced_sha, None, Some(peer_name))
                    .await
                {
                    Ok(pushed) => {
                        tracing::info!(
                            peer = %peer_name,
                            target = target.as_str(),
                            local_ver,
                            peer_ver = peer_meta.version,
                            pushed,
                            "reconciled config to peer"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            peer = %peer_name,
                            target = target.as_str(),
                            local_ver,
                            peer_ver = peer_meta.version,
                            error = %err,
                            "reconcile ConfigPush failed on peer connect"
                        );
                    }
                }
            } else {
                tracing::debug!(
                    peer = %peer_name,
                    target = target.as_str(),
                    local_ver,
                    peer_ver = peer_meta.version,
                    is_unidirectional_push,
                    "skipping ConfigPush during peer reconcile; peer config not superseded"
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // Background loops
    // -------------------------------------------------------------------------

    async fn connection_event_loop(
        self: Arc<Self>,
        mut rx: broadcast::Receiver<PeerConnEvent>,
    ) {
        let mut last_gen: HashMap<String, u64> = HashMap::new();
        let mut connect_tasks = JoinSet::new();

        // Catch peers that finished connecting before spawn_background_tasks started.
        if let Some(pt) = self.transport() {
            for peer_name in pt.connected_peers() {
                if let Some(peer_node_id) = pt.peer_node_id(&peer_name) {
                    let me = Arc::clone(&self);
                    connect_tasks.spawn(async move {
                        let _ =
                            race_cancel(&me.cancel, me.on_peer_connected(&peer_name, peer_node_id))
                                .await;
                    });
                }
            }
        }

        loop {
            while connect_tasks.try_join_next().is_some() {}
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                res = rx.recv() => match res {
                    Ok(ev) => {
                        if ev.state == PeerConnectionState::Connected {
                            let prev = last_gen.get(&ev.peer_name).copied().unwrap_or(0);
                            if ev.r#gen != prev || prev == 0 {
                                last_gen.insert(ev.peer_name.clone(), ev.r#gen);
                                let me = Arc::clone(&self);
                                connect_tasks.spawn(async move {
                                    let _ = race_cancel(
                                        &me.cancel,
                                        me.on_peer_connected(&ev.peer_name, ev.peer_node_id),
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if let Some(pt) = self.transport() {
                            for peer_name in pt.connected_peers() {
                                if let Some(peer_node_id) = pt.peer_node_id(&peer_name) {
                                    let me = Arc::clone(&self);
                                    connect_tasks.spawn(async move {
                                        let _ = race_cancel(
                                            &me.cancel,
                                            me.on_peer_connected(&peer_name, peer_node_id),
                                        )
                                        .await;
                                    });
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }

        connect_tasks.abort_all();
        while connect_tasks.join_next().await.is_some() {}
    }

    async fn on_peer_connected(&self, peer_name: &str, peer_node_id: [u8; 16]) {
        if self.cancel.is_cancelled() {
            return;
        }
        self.reconcile_configs_for_peer(peer_name).await;
        if self.cancel.is_cancelled() {
            return;
        }
        self.recover_unresolved_txs_for_peer(peer_name, peer_node_id)
            .await;
        if self.cancel.is_cancelled() {
            return;
        }
        if let Err(err) = self.discover_and_schedule_peer(peer_name).await {
            tracing::debug!(peer = %peer_name, error = %err, "initial peer repo discovery failed");
        }
        if self.cancel.is_cancelled() {
            return;
        }

        // Notify this peer about any local repos in groups it pulls from us.
        let local_groups: Vec<String> = self
            .replicated_group_names()
            .into_iter()
            .filter(|g| {
                !self.is_group_fenced_for_peer(g, peer_name)
                    && matches!(
                        self.peer_group_role(peer_name, g),
                        Some((PeerGroupRole::Active | PeerGroupRole::PassiveTarget, _))
                    )
            })
            .collect();
        if local_groups.is_empty() {
            return;
        }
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
                let Ok(pack_target_size) = self.local_pack_size(&rk.group, &rk.repo) else {
                    continue;
                };
                if let Ok(guard) = self.storage.local().open_repo(&rk, pack_target_size).await {
                    let max_seq = guard.max_seq().unwrap_or(0);
                    drop(guard);
                    if max_seq > 0 {
                        {
                            let mut pending = self.pending_notify.lock();
                            let entry = pending
                                .entry(PeerRepoKey {
                                    peer_name: peer_name.to_string(),
                                    repo: rk,
                                })
                                .or_default();
                            entry.max_seq = entry.max_seq.max(max_seq);
                        }
                        self.outbound_notify_wake.notify_one();
                    }
                }
            }
        }
    }

    async fn pull_worker_loop(self: Arc<Self>) {
        let mut sweep_interval = tokio::time::interval(FALLBACK_SWEEP_INTERVAL);
        sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Separate repo-worker concurrency from `peer_fetch_sems` so outer pull tasks
        // never starve inner `fetch_object_batch` blob permits (deadlock when
        // `dirty_repos.len() >= peer concurrency`).
        let repo_pull_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REPO_PULLS));

        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = self.pull_notify.notified() => {}
                _ = sweep_interval.tick() => {
                    if let Some(pt) = self.transport() {
                        for peer_name in pt.connected_peers() {
                            if self.cancel.is_cancelled() {
                                break;
                            }
                            let _ = race_cancel(&self.cancel, self.discover_and_schedule_peer(&peer_name)).await;
                        }
                    }
                }
            }

            if self.cancel.is_cancelled() {
                break;
            }
            let Some(pt) = self.transport() else {
                continue;
            };

            if self.discover_requested.swap(false, Ordering::AcqRel) {
                for peer_name in pt.connected_peers() {
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    let _ = race_cancel(&self.cancel, self.discover_and_schedule_peer(&peer_name))
                        .await;
                }
            }

            loop {
                let mut batch: Vec<PeerRepoKey> = {
                    let mut g = self.dirty_repos.lock();
                    g.drain().collect()
                };
                if batch.is_empty() || self.cancel.is_cancelled() {
                    break;
                }

                // Prefer active upstream peers first, then lowest RTT.
                batch.sort_by_key(|item| {
                    let tier = match self.peer_group_role(&item.peer_name, &item.repo.group) {
                        Some((PeerGroupRole::Active, _)) => 0u8,
                        Some((PeerGroupRole::PassiveSource, _)) => 1u8,
                        _ => 2u8,
                    };
                    let rtt_us = pt
                        .slot_status(&item.peer_name)
                        .and_then(|s| s.rtt_ms)
                        .map(|ms| (ms * 1000.0) as u64)
                        .unwrap_or(u64::MAX);
                    (tier, rtt_us)
                });

                let mut js = JoinSet::new();
                for item in batch {
                    if self.cancel.is_cancelled() {
                        js.abort_all();
                        while js.join_next().await.is_some() {}
                        break;
                    }
                    if !pt.is_connected(&item.peer_name) {
                        continue;
                    }
                    let permit = tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => {
                            js.abort_all();
                            while js.join_next().await.is_some() {}
                            break;
                        }
                        res = repo_pull_sem.clone().acquire_owned() => match res {
                            Ok(p) => p,
                            Err(_) => continue,
                        },
                    };
                    let me = Arc::clone(&self);
                    let peer_node_id_opt = pt.peer_node_id(&item.peer_name);
                    js.spawn(async move {
                        let _permit = permit;
                        let _active_local = ActiveSyncGuard::enter(&me.active_sync_repos);
                        let _active_pt = me.record_transport_active_sync(&item.peer_name);
                        if me.tx_locks.lock().contains_key(&item.repo) {
                            return;
                        }
                        match me
                            .pull_repo_delta_from_peer(&item.peer_name, &item.repo)
                            .await
                        {
                            Ok(_) => {
                                if let Some(pid) = peer_node_id_opt {
                                    me.update_repo_metric(&item.peer_name, pid, &item.repo, |m| {
                                        m.last_error = None;
                                    });
                                }
                            }
                            Err(err) => {
                                if let Some(pid) = peer_node_id_opt {
                                    let msg = err.to_string();
                                    me.update_repo_metric(&item.peer_name, pid, &item.repo, |m| {
                                        m.last_error = Some(msg);
                                    });
                                }
                                if matches!(err, PeerError::NotConnected) {
                                    tracing::debug!(
                                        peer = %item.peer_name,
                                        repo = %item.repo,
                                        error = %err,
                                        "background delta pull deferred"
                                    );
                                } else {
                                    tracing::warn!(
                                        peer = %item.peer_name,
                                        repo = %item.repo,
                                        error = %err,
                                        "background replication pull/bootstrap failed"
                                    );
                                }
                            }
                        }
                    });
                }

                if self.discover_requested.swap(false, Ordering::AcqRel) {
                for peer_name in pt.connected_peers() {
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    let _ = race_cancel(&self.cancel, self.discover_and_schedule_peer(&peer_name))
                        .await;
                }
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

            let items: Vec<(PeerRepoKey, PendingNotify)> = {
                let mut g = self.pending_notify.lock();
                g.drain().collect()
            };
            if items.is_empty() {
                continue;
            }
            let Some(pt) = self.transport() else {
                continue;
            };
            for (key, notif) in items {
                if self.cancel.is_cancelled() {
                    break;
                }
                if !pt.is_connected(&key.peer_name) {
                    continue;
                }
                let Some(peer_node_id) = pt.peer_node_id(&key.peer_name) else {
                    continue;
                };
                let ack = self
                    .peer_state
                    .get_cursor_for_peer(peer_node_id, &key.repo.group, &key.repo.repo)
                    .ok()
                    .flatten()
                    .map(|c| c.peer_pulled_seq);
                let sd = if notif.soft_deleted {
                    Some(true)
                } else {
                    None
                };
                if let Ok(Ok(resp)) = race_cancel(
                    &self.cancel,
                    self.send_seq_notify(&pt, &key.peer_name, &key.repo, notif.max_seq, ack, sd),
                )
                .await
                {
                    self.record_peer_ack(
                        &key.peer_name,
                        peer_node_id,
                        &key.repo,
                        resp.peer_pulled_seq,
                    );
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
                    if self.transport().is_some_and(|pt| !pt.connected_peers().is_empty()) {
                        let _ = race_cancel(&self.cancel, self.reconcile_all_now()).await;
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Discovery, soft-delete propagation & unified causal puller
    // -------------------------------------------------------------------------

    pub(crate) async fn discover_and_schedule_peer(&self, peer_name: &str) -> Result<(), PeerError> {
        let pt = self
            .transport()
            .filter(|p| p.is_connected(peer_name))
            .ok_or(PeerError::NotConnected)?;
        let peer_node_id = pt.peer_node_id(peer_name).ok_or(PeerError::NotConnected)?;

        let mut remote_groups = Vec::new();
        let mut remote_to_local: HashMap<String, String> = HashMap::new();
        for local_group in self.replicated_group_names() {
            if self.is_group_fenced_for_peer(&local_group, peer_name)
                || self.is_group_needs_rebootstrap(&local_group)
            {
                continue;
            }
            let Some((role, _)) = self.peer_group_role(peer_name, &local_group) else {
                continue;
            };
            if !matches!(role, PeerGroupRole::Active | PeerGroupRole::PassiveSource) {
                continue;
            }
            if let Some(remote) = self.remote_group_for(peer_name, &local_group) {
                remote_to_local.insert(remote.clone(), local_group);
                remote_groups.push(remote);
            }
        }
        if remote_groups.is_empty() {
            return Ok(());
        }
        remote_groups.sort();

        let resp = race_cancel(&self.cancel, rpc_list_repos(&pt, peer_name, remote_groups)).await??;
        if !resp.ok {
            return Err(PeerError::Handshake(
                resp.error.unwrap_or_else(|| "ListRepos failed".to_string()),
            ));
        }

        let mut soft_deleted_set: HashSet<ObjectRepo> = HashSet::new();
        for sd in &resp.soft_deleted_repos {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            let Some(local_group) = remote_to_local.get(&sd.group) else {
                continue;
            };
            let rk = ObjectRepo {
                group: local_group.clone(),
                repo: sd.repo.clone(),
            };
            soft_deleted_set.insert(rk.clone());

            // Only non-archive Passive replicas apply repo-level soft-deletes via ListRepos.
            if self.local_group_role(local_group) != Some(GroupLocalRole::Passive) {
                continue;
            }
            self.apply_passive_soft_delete(
                peer_name,
                peer_node_id,
                &rk,
                sd.deleted_unix,
                sd.group_epoch,
                sd.origin_node,
            )
            .await;
        }

        let mut live_by_group: HashMap<String, HashSet<ObjectRepo>> = HashMap::new();
        let mut to_schedule = Vec::new();
        for info in resp.repos {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            let Some(local_group) = remote_to_local.get(&info.group) else {
                continue;
            };
            let rk = ObjectRepo {
                group: local_group.clone(),
                repo: info.repo.clone(),
            };
            if soft_deleted_set.contains(&rk) {
                continue;
            }
            live_by_group
                .entry(local_group.clone())
                .or_default()
                .insert(rk.clone());
            if self.local_pack_size(&rk.group, &rk.repo).is_err() {
                continue;
            }

            // If a previously soft-deleted repo is live again on the peer, clear stale tombstone.
            if self
                .local_group_role(local_group)
                .is_some_and(|r| matches!(r, GroupLocalRole::Passive | GroupLocalRole::Archive))
            {
                let _ = self.peer_state.remove_soft_deleted_repo(&rk.group, &rk.repo);
            }

            let local_exists = self.storage.local().repo_exists_on_disk(&rk);
            let cursor = self
                .peer_state
                .get_cursor_for_peer(peer_node_id, &rk.group, &rk.repo)
                .ok()
                .flatten();
            let pulled = cursor.as_ref().map(|c| c.peer_pulled_seq).unwrap_or(0);
            let state = cursor
                .as_ref()
                .map(|c| c.state)
                .unwrap_or(RepoSyncState::Bootstrapping);
            self.update_repo_metric(peer_name, peer_node_id, &rk, |m| {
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

        if resp.soft_deletes_truncated {
            for local_group in remote_to_local.values() {
                if self.local_group_role(local_group) != Some(GroupLocalRole::Passive) {
                    continue;
                }
                let live_set = live_by_group.get(local_group);
                if let Ok(local_repos) = self
                    .storage
                    .local()
                    .list_local_repos_in_groups(&[local_group.clone()])
                    .await
                {
                    for local_rk in local_repos {
                        if self.cancel.is_cancelled() {
                            return Err(PeerError::NotConnected);
                        }
                        if live_set.is_none_or(|s| !s.contains(&local_rk)) {
                            let epoch = self.group_epoch_state(local_group).group_epoch;
                            self.apply_passive_soft_delete(
                                peer_name,
                                peer_node_id,
                                &local_rk,
                                unix_now_secs(),
                                epoch,
                                peer_node_id,
                            )
                            .await;
                        }
                    }
                }
            }
        }

        if !to_schedule.is_empty() {
            let mut g = self.dirty_repos.lock();
            for rk in to_schedule {
                g.insert(PeerRepoKey {
                    peer_name: peer_name.to_string(),
                    repo: rk,
                });
            }
            self.pull_notify.notify_one();
        }
        Ok(())
    }

    async fn apply_passive_soft_delete(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
        rk: &ObjectRepo,
        deleted_unix: u64,
        group_epoch: u64,
        origin_node: [u8; 16],
    ) {
        let pull_lock = self.repo_pull_lock(rk);
        let _pull_g = pull_lock.lock().await;
        if !self.storage.local().repo_exists_on_disk(rk) {
            self.remove_repo_tracking_for_peer(peer_name, peer_node_id, rk);
            return;
        }
        match self.storage.local().delete_repo(rk).await {
            Ok(_) | Err(StorageError::NotFound(_)) => {
                let _ = self.peer_state.put_soft_deleted_repo(&SoftDeletedRepo {
                    group: rk.group.clone(),
                    repo: rk.repo.clone(),
                    deleted_unix,
                    group_epoch,
                    origin_node,
                    source_node_id: peer_node_id,
                });
                self.remove_repo_tracking_for_peer(peer_name, peer_node_id, rk);
                self.storage.invalidate_free_bytes_cache();
                self.notify_downstream_peers_except(rk, 0, Some(peer_name), Some(true));
            }
            Err(e) => {
                tracing::warn!(
                    peer = %peer_name,
                    repo = %rk,
                    error = %e,
                    "failed to apply passive repo soft-delete"
                );
            }
        }
    }

    /// Synchronously pulls pending unified `Put | Delete` delta batches from `peer_name`
    /// (or bootstraps on first sync).
    pub async fn pull_repo_delta_from_peer(
        &self,
        peer_name: &str,
        repo_key: &ObjectRepo,
    ) -> Result<u64, PeerError> {
        let lock = self.repo_pull_lock(repo_key);
        let _pull_guard = lock.lock().await;
        self.pull_repo_delta_from_peer_locked(peer_name, repo_key)
            .await
    }

    async fn pull_repo_delta_from_peer_locked(
        &self,
        peer_name: &str,
        repo_key: &ObjectRepo,
    ) -> Result<u64, PeerError> {
        if self.is_group_fenced_for_peer(&repo_key.group, peer_name)
            || self.is_group_needs_rebootstrap(&repo_key.group)
        {
            return Err(PeerError::NeedsRebootstrap);
        }
        let Some((peer_role, ignore_deletes)) = self.peer_group_role(peer_name, &repo_key.group)
        else {
            return Ok(0);
        };
        if !matches!(
            peer_role,
            PeerGroupRole::Active | PeerGroupRole::PassiveSource
        ) {
            return Ok(0);
        }

        let pt = self
            .transport()
            .filter(|p| p.is_connected(peer_name))
            .ok_or(PeerError::NotConnected)?;
        let peer_node_id = pt.peer_node_id(peer_name).ok_or(PeerError::NotConnected)?;
        let Ok(pack_target_size) = self.local_pack_size(&repo_key.group, &repo_key.repo) else {
            return Ok(0);
        };

        let existing_cursor = self
            .peer_state
            .get_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo)
            .map_err(|e| PeerError::Handshake(e.to_string()))?;

        let local_exists = self.storage.local().repo_exists_on_disk(repo_key);
        let cursor = match existing_cursor {
            Some(c) if local_exists && c.state != RepoSyncState::Bootstrapping => c,
            _ => {
                let _rep = self
                    .bootstrap_repo_from_peer_locked(peer_name, repo_key, false)
                    .await?;
                return Ok(self
                    .peer_state
                    .get_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo)
                    .ok()
                    .flatten()
                    .map(|c| c.peer_pulled_seq)
                    .unwrap_or(0));
            }
        };

        let guard = match self
            .storage
            .local()
            .open_repo(repo_key, pack_target_size)
            .await
        {
            Ok(g) => Arc::new(g),
            Err(StorageError::NotFound(_)) => {
                let _ = self
                    .bootstrap_repo_from_peer_locked(peer_name, repo_key, false)
                    .await?;
                return Ok(self
                    .peer_state
                    .get_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo)
                    .ok()
                    .flatten()
                    .map(|c| c.peer_pulled_seq)
                    .unwrap_or(0));
            }
            Err(e) => return Err(PeerError::Handshake(e.to_string())),
        };

        self.pull_repo_delta_with_cursor(
            &pt,
            peer_name,
            peer_node_id,
            ignore_deletes,
            repo_key,
            guard,
            cursor,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn pull_repo_delta_with_cursor(
        &self,
        pt: &Arc<PeerTransport>,
        peer_name: &str,
        peer_node_id: [u8; 16],
        ignore_deletes: bool,
        repo_key: &ObjectRepo,
        guard: Arc<RepoGuard>,
        mut cursor: PeerRepoCursor,
    ) -> Result<u64, PeerError> {
        let Some(remote_group) = self.remote_group_for(peer_name, &repo_key.group) else {
            return Ok(cursor.peer_pulled_seq);
        };
        let local_role = self.local_group_role(&repo_key.group);
        let mut any_committed = false;

        loop {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            let resp = race_cancel(
                &self.cancel,
                rpc_list_seq_since(
                    pt,
                    peer_name,
                    &remote_group,
                    &repo_key.repo,
                    cursor.peer_pulled_seq,
                    DELTA_PAGE_SIZE,
                ),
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

            if resp.tombstones_truncated {
                if ignore_deletes || local_role == Some(GroupLocalRole::Archive) {
                    tracing::debug!(
                        peer = %peer_name,
                        repo = %repo_key,
                        "ignoring tombstones_truncated on archive replica"
                    );
                } else if local_role == Some(GroupLocalRole::Passive) {
                    tracing::warn!(
                        peer = %peer_name,
                        repo = %repo_key,
                        after_seq = cursor.peer_pulled_seq,
                        "tombstones_truncated on passive replica; running destructive reconcile"
                    );
                    drop(guard);
                    let _ = Box::pin(self.bootstrap_repo_from_peer_locked(peer_name, repo_key, true))
                        .await?;
                    return Ok(self
                        .peer_state
                        .get_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo)
                        .ok()
                        .flatten()
                        .map(|c| c.peer_pulled_seq)
                        .unwrap_or(0));
                } else {
                    tracing::warn!(
                        peer = %peer_name,
                        repo = %repo_key,
                        "tombstones_truncated reported on active group; continuing additive pull"
                    );
                }
            }

            let batch_bytes: u64 = resp.entries.iter().map(|e| e.payload_len).sum();
            let prev_pulled = cursor.peer_pulled_seq;
            self.update_repo_metric(peer_name, peer_node_id, repo_key, |m| {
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
                        let _ = self.peer_state.set_cursor_for_peer(
                            peer_node_id,
                            &repo_key.group,
                            &repo_key.repo,
                            &cursor,
                        );
                    }
                    self.update_repo_metric(peer_name, peer_node_id, repo_key, |m| {
                        m.peer_pulled_seq = cursor.peer_pulled_seq;
                        m.peer_known_max_local_seq =
                            resp.peer_max_local_seq.max(cursor.peer_pulled_seq);
                        m.lag_seqs = 0;
                        m.unsynced_bytes = 0;
                        m.state = RepoSyncState::Synced;
                        m.last_error = None;
                    });
                    if target > prev_pulled {
                        let local_max = guard.max_seq().unwrap_or(0);
                        let _ = race_cancel(
                            &self.cancel,
                            self.send_seq_notify(
                                pt,
                                peer_name,
                                repo_key,
                                local_max,
                                Some(cursor.peer_pulled_seq),
                                None,
                            ),
                        )
                        .await;
                    }
                    break;
                }
                continue;
            }

            // Interleave Put and Delete in exact monotonic seq order:
            // all lower-seq Puts (Data/Keys before Index/Snapshots/Config) MUST commit
            // before applying each Delete!
            let mut put_segment: Vec<ObjectId> = Vec::new();
            let mut segment_max_seq = cursor.peer_pulled_seq;
            let mut page_max_seq = cursor.peer_pulled_seq;

            for entry in &resp.entries {
                page_max_seq = page_max_seq.max(entry.seq);
                let obj_id = parse_wire_seq_object_id(entry)?;
                match entry.op {
                    WireSeqOp::Put => {
                        if obj_id.kind != ObjectKind::Locks {
                            put_segment.push(obj_id);
                        }
                        segment_max_seq = segment_max_seq.max(entry.seq);
                    }
                    WireSeqOp::Delete => {
                        if !put_segment.is_empty() {
                            let (written_blobs, _) = self
                                .flush_put_segment(
                                    pt,
                                    peer_name,
                                    peer_node_id,
                                    &guard,
                                    repo_key,
                                    &remote_group,
                                    std::mem::take(&mut put_segment),
                                )
                                .await?;
                            if written_blobs > 0 {
                                any_committed = true;
                            }
                            cursor.peer_pulled_seq = cursor.peer_pulled_seq.max(segment_max_seq);
                            cursor.state = RepoSyncState::CatchingUp;
                            cursor.last_sync_unix = unix_now_secs();
                            self.peer_state
                                .set_cursor_for_peer(
                                    peer_node_id,
                                    &repo_key.group,
                                    &repo_key.repo,
                                    &cursor,
                                )
                                .map_err(|e| PeerError::Handshake(e.to_string()))?;
                        }

                        if !ignore_deletes && obj_id.kind != ObjectKind::Locks {
                            match guard
                                .delete_blob_with_source(&obj_id, WriteSource::Peer(peer_node_id))
                                .await
                            {
                                Ok(_) => {
                                    any_committed = true;
                                    let _ = guard.flush().await;
                                    self.storage.invalidate_free_bytes_cache();
                                }
                                Err(StorageError::NotFound(_)) => {}
                                Err(e) => return Err(PeerError::Handshake(e.to_string())),
                            }
                        }

                        segment_max_seq = segment_max_seq.max(entry.seq);
                        cursor.peer_pulled_seq = cursor.peer_pulled_seq.max(segment_max_seq);
                        cursor.state = RepoSyncState::CatchingUp;
                        cursor.last_sync_unix = unix_now_secs();
                        self.peer_state
                            .set_cursor_for_peer(
                                peer_node_id,
                                &repo_key.group,
                                &repo_key.repo,
                                &cursor,
                            )
                            .map_err(|e| PeerError::Handshake(e.to_string()))?;
                    }
                }
            }

            if !put_segment.is_empty() {
                let (written_blobs, _) = self
                    .flush_put_segment(
                        pt,
                        peer_name,
                        peer_node_id,
                        &guard,
                        repo_key,
                        &remote_group,
                        put_segment,
                    )
                    .await?;
                if written_blobs > 0 {
                    any_committed = true;
                }
            }

            let new_seq = if resp.has_more {
                page_max_seq
            } else {
                resp.peer_max_local_seq.max(page_max_seq)
            };
            cursor.peer_pulled_seq = cursor.peer_pulled_seq.max(new_seq);
            cursor.state = if resp.has_more {
                RepoSyncState::CatchingUp
            } else {
                RepoSyncState::Synced
            };
            cursor.last_sync_unix = unix_now_secs();
            self.peer_state
                .set_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo, &cursor)
                .map_err(|e| PeerError::Handshake(e.to_string()))?;

            let known_max = resp.peer_max_local_seq.max(cursor.peer_pulled_seq);
            self.update_repo_metric(peer_name, peer_node_id, repo_key, |m| {
                m.peer_pulled_seq = cursor.peer_pulled_seq;
                m.peer_known_max_local_seq = known_max;
                m.lag_seqs = known_max.saturating_sub(cursor.peer_pulled_seq);
                m.unsynced_bytes = 0;
                m.state = cursor.state;
                m.last_error = None;
            });

            let local_max = guard.max_seq().unwrap_or(0);
            if let Ok(Ok(ack)) = race_cancel(
                &self.cancel,
                self.send_seq_notify(
                    pt,
                    peer_name,
                    repo_key,
                    local_max,
                    Some(cursor.peer_pulled_seq),
                    None,
                ),
            )
            .await
            {
                self.record_peer_ack(peer_name, peer_node_id, repo_key, ack.peer_pulled_seq);
            }

            if !resp.has_more {
                break;
            }
        }

        if any_committed {
            let local_max = guard.max_seq().unwrap_or(0);
            self.notify_downstream_peers_except(repo_key, local_max, Some(peer_name), None);
        }

        Ok(cursor.peer_pulled_seq)
    }

    #[allow(clippy::too_many_arguments)]
    async fn flush_put_segment(
        &self,
        pt: &Arc<PeerTransport>,
        peer_name: &str,
        peer_node_id: [u8; 16],
        guard: &Arc<RepoGuard>,
        repo_key: &ObjectRepo,
        remote_group: &str,
        ids: Vec<ObjectId>,
    ) -> Result<(u64, u64), PeerError> {
        let mut phase1 = Vec::new();
        let mut phase2 = Vec::new();
        for id in ids {
            match id.kind {
                ObjectKind::Data | ObjectKind::Keys => phase1.push(id),
                ObjectKind::Config | ObjectKind::Index | ObjectKind::Snapshots => phase2.push(id),
                ObjectKind::Locks => {}
            }
        }

        // Consistent-prefix barrier: phase1 (Data + Keys) MUST finish committing before phase2!
        let (b1, bytes1) = self
            .fetch_object_batch(pt, peer_name, peer_node_id, guard, repo_key, remote_group, phase1)
            .await?;
        let (b2, bytes2) = self
            .fetch_object_batch(pt, peer_name, peer_node_id, guard, repo_key, remote_group, phase2)
            .await?;
        guard
            .flush()
            .await
            .map_err(|e| PeerError::Handshake(e.to_string()))?;
        Ok((b1 + b2, bytes1 + bytes2))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_object_batch(
        &self,
        pt: &Arc<PeerTransport>,
        peer_name: &str,
        peer_node_id: [u8; 16],
        guard: &Arc<RepoGuard>,
        repo_key: &ObjectRepo,
        remote_group: &str,
        ids: Vec<ObjectId>,
    ) -> Result<(u64, u64), PeerError> {
        if ids.is_empty() {
            return Ok((0, 0));
        }
        let sem = self.fetch_sem_for_peer(peer_name);
        let bw = self.bucket_for_peer(peer_name);
        let pipeline = self.pipeline_for_peer(peer_name);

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
                res = sem.clone().acquire_owned() => res.map_err(|_| PeerError::NotConnected)?,
            };
            let pt_c = Arc::clone(pt);
            let peer_c = peer_name.to_string();
            let remote_g_c = remote_group.to_string();
            let guard_c = Arc::clone(guard);
            let rk_c = repo_key.clone();
            let storage_c = Arc::clone(&self.storage);
            let bw_c = Arc::clone(&bw);
            let pipeline_c = Arc::clone(&pipeline);
            let cancel_c = self.cancel.clone();
            js.spawn(async move {
                let _permit = permit;
                match fetch_and_commit_blob_with_permit(
                    &pt_c,
                    &peer_c,
                    peer_node_id,
                    &remote_g_c,
                    &storage_c,
                    &bw_c,
                    &pipeline_c,
                    &cancel_c,
                    &guard_c,
                    &rk_c,
                    id,
                    false,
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

    // -------------------------------------------------------------------------
    // Bootstrap & targeted anti-entropy reconcile
    // -------------------------------------------------------------------------

    /// Bootstraps `rk` from the best connected upstream peer hosting `rk.group`.
    pub async fn bootstrap_repo(
        &self,
        rk: &ObjectRepo,
        delete_extras: bool,
    ) -> Result<ReconcileReport, PeerError> {
        let upstreams = self.upstream_peers_for_group(&rk.group);
        let Some(best_peer) = upstreams.into_iter().next() else {
            return Err(PeerError::NotConnected);
        };
        self.bootstrap_repo_from_peer(&best_peer, rk, delete_extras)
            .await
    }

    /// Performs dependency-ordered full-set bootstrap/reconciliation for `rk` from `peer_name`.
    pub async fn bootstrap_repo_from_peer(
        &self,
        peer_name: &str,
        rk: &ObjectRepo,
        delete_extras: bool,
    ) -> Result<ReconcileReport, PeerError> {
        let lock = self.repo_pull_lock(rk);
        let _pull_guard = lock.lock().await;
        let peer_node_id_opt = self.transport().and_then(|pt| pt.peer_node_id(peer_name));
        let res = self
            .bootstrap_repo_from_peer_locked(peer_name, rk, delete_extras)
            .await;
        if let Some(pid) = peer_node_id_opt {
            match &res {
                Ok(_) => self.update_repo_metric(peer_name, pid, rk, |m| {
                    m.last_error = None;
                }),
                Err(err) => {
                    let msg = err.to_string();
                    self.update_repo_metric(peer_name, pid, rk, |m| {
                        m.last_error = Some(msg);
                    });
                }
            }
        }
        res
    }

    async fn bootstrap_repo_from_peer_locked(
        &self,
        peer_name: &str,
        repo_key: &ObjectRepo,
        delete_extras: bool,
    ) -> Result<ReconcileReport, PeerError> {
        let pt = self
            .transport()
            .filter(|p| p.is_connected(peer_name))
            .ok_or(PeerError::NotConnected)?;
        let peer_node_id = pt.peer_node_id(peer_name).ok_or(PeerError::NotConnected)?;
        let Some(remote_group) = self.remote_group_for(peer_name, &repo_key.group) else {
            return Err(PeerError::Handshake(format!(
                "peer {peer_name:?} not authorized for group {:?}",
                repo_key.group
            )));
        };
        let pack_target_size = self
            .local_pack_size(&repo_key.group, &repo_key.repo)
            .map_err(|(_, msg)| PeerError::Handshake(msg))?;
        let ignore_deletes = self
            .peer_group_role(peer_name, &repo_key.group)
            .is_some_and(|(_, ign)| ign)
            || self.local_group_role(&repo_key.group) == Some(GroupLocalRole::Archive);
        let effective_delete_extras = delete_extras && !ignore_deletes;

        let existed_locally = self.storage.local().repo_exists_on_disk(repo_key);
        if !existed_locally {
            // Probe peer existence before creating the local repo directory so a stale
            // queued pull racing behind 2PC SoftDeleteRepo never recreates a zombie repo.
            let probe = race_cancel(
                &self.cancel,
                rpc_list_kind_hashes(
                    &pt,
                    peer_name,
                    &remote_group,
                    &repo_key.repo,
                    ObjectKind::Data,
                    None,
                    1,
                ),
            )
            .await??;
            if !probe.ok {
                if probe.code.as_deref() == Some("repo_not_found") {
                    return Ok(ReconcileReport::default());
                }
                return Err(PeerError::Handshake(
                    probe
                        .error
                        .unwrap_or_else(|| "ListKindHashes probe failed".to_string()),
                ));
            }
        }

        match self
            .storage
            .local()
            .create_repo(repo_key, pack_target_size)
            .await
        {
            Ok(()) | Err(StorageError::RepoAlreadyExists(_)) => {}
            Err(e) => return Err(PeerError::Handshake(e.to_string())),
        }
        let _ = self
            .peer_state
            .remove_soft_deleted_repo(&repo_key.group, &repo_key.repo);

        let prev_cursor = self
            .peer_state
            .get_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo)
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
            .set_cursor_for_peer(
                peer_node_id,
                &repo_key.group,
                &repo_key.repo,
                &bootstrapping_cursor,
            )
            .map_err(|e| PeerError::Handshake(e.to_string()))?;
        self.update_repo_metric(peer_name, peer_node_id, repo_key, |m| {
            m.state = RepoSyncState::Bootstrapping;
        });

        let guard = Arc::new(
            self.storage
                .local()
                .open_repo(repo_key, pack_target_size)
                .await
                .map_err(|e| PeerError::Handshake(e.to_string()))?,
        );
        tracing::info!(
            peer = %peer_name,
            repo = %repo_key,
            "starting repo bootstrap from peer"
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
            if matches!(kind, ObjectKind::Index)
                && let Some(start_seq) = baseline_seq
            {
                self.pull_data_keys_barrier_since(
                    &pt,
                    peer_name,
                    peer_node_id,
                    &guard,
                    repo_key,
                    &remote_group,
                    start_seq,
                )
                .await?;
            }

            let mut after_hex: Option<String> = None;
            let mut remote_hashes: HashSet<String> = HashSet::new();
            let mut remote_has_config = false;

            if self.discover_requested.swap(false, Ordering::AcqRel) {
                for peer_name in pt.connected_peers() {
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    let _ = race_cancel(&self.cancel, self.discover_and_schedule_peer(&peer_name))
                        .await;
                }
            }

            loop {
                if self.cancel.is_cancelled() {
                    return Err(PeerError::NotConnected);
                }
                let resp = race_cancel(
                    &self.cancel,
                    rpc_list_kind_hashes(
                        &pt,
                        peer_name,
                        &remote_group,
                        &repo_key.repo,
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
                    .fetch_object_batch(
                        &pt,
                        peer_name,
                        peer_node_id,
                        &guard,
                        repo_key,
                        &remote_group,
                        to_fetch,
                    )
                    .await?;
                report.blobs_fetched += b;
                report.bytes_fetched += bytes;

                if !resp.has_more {
                    break;
                }
                after_hex = last_hex;
            }

            if effective_delete_extras {
                if kind == ObjectKind::Config {
                    if !remote_has_config && guard.head_blob(&ObjectId::config()).is_ok() {
                        let _ = guard
                            .delete_blob_with_source(
                                &ObjectId::config(),
                                WriteSource::Peer(peer_node_id),
                            )
                            .await;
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
                            if guard
                                .delete_blob_with_source(&obj_id, WriteSource::Peer(peer_node_id))
                                .await
                                .is_ok()
                            {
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
            .set_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo, &next_cursor)
            .map_err(|e| PeerError::Handshake(e.to_string()))?;

        let final_seq = self
            .pull_repo_delta_with_cursor(
                &pt,
                peer_name,
                peer_node_id,
                ignore_deletes,
                repo_key,
                guard.clone(),
                next_cursor.clone(),
            )
            .await?;

        let mut synced_cursor = self
            .peer_state
            .get_cursor_for_peer(peer_node_id, &repo_key.group, &repo_key.repo)
            .ok()
            .flatten()
            .unwrap_or(next_cursor);
        synced_cursor.peer_pulled_seq = synced_cursor.peer_pulled_seq.max(final_seq);
        synced_cursor.last_full_reconcile_unix = now;
        synced_cursor.state = RepoSyncState::Synced;
        let _ = self.peer_state.set_cursor_for_peer(
            peer_node_id,
            &repo_key.group,
            &repo_key.repo,
            &synced_cursor,
        );
        self.update_repo_metric(peer_name, peer_node_id, repo_key, |m| {
            m.peer_pulled_seq = synced_cursor.peer_pulled_seq;
            m.state = RepoSyncState::Synced;
            m.last_error = None;
        });
        tracing::info!(
            peer = %peer_name,
            repo = %repo_key,
            blobs = report.blobs_fetched,
            bytes = report.bytes_fetched,
            "completed repo bootstrap from peer"
        );

        if report.blobs_fetched > 0 || report.extra_blobs_deleted > 0 {
            let local_max = guard.max_seq().unwrap_or(0);
            self.notify_downstream_peers_except(repo_key, local_max, Some(peer_name), None);
        }

        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    async fn pull_data_keys_barrier_since(
        &self,
        pt: &Arc<PeerTransport>,
        peer_name: &str,
        peer_node_id: [u8; 16],
        guard: &Arc<RepoGuard>,
        repo_key: &ObjectRepo,
        remote_group: &str,
        after_seq: u64,
    ) -> Result<(), PeerError> {
        let mut cursor = after_seq;
        loop {
            if self.cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            let resp = race_cancel(
                &self.cancel,
                rpc_list_seq_since(
                    pt,
                    peer_name,
                    remote_group,
                    &repo_key.repo,
                    cursor,
                    DELTA_PAGE_SIZE,
                ),
            )
            .await??;
            if !resp.ok || resp.entries.is_empty() {
                break;
            }
            let mut barrier_ids = Vec::new();
            let mut max_s = cursor;
            for entry in &resp.entries {
                max_s = max_s.max(entry.seq);
                if entry.op != WireSeqOp::Put {
                    continue;
                }
                let obj_id = parse_wire_seq_object_id(entry)?;
                if matches!(obj_id.kind, ObjectKind::Data | ObjectKind::Keys) {
                    barrier_ids.push(obj_id);
                }
            }
            let _ = self
                .fetch_object_batch(
                    pt,
                    peer_name,
                    peer_node_id,
                    guard,
                    repo_key,
                    remote_group,
                    barrier_ids,
                )
                .await?;
            if !resp.has_more || max_s <= cursor {
                break;
            }
            cursor = max_s;
        }
        Ok(())
    }

    /// Runs targeted additive anti-entropy reconciliation (never destructive for `Archive`).
    pub async fn reconcile_now(
        &self,
        peer_filter: Option<&str>,
        group_filter: Option<&str>,
        repo_filter: Option<&ObjectRepo>,
    ) -> Result<usize, String> {
        let rep = self
            .reconcile_inner(peer_filter, group_filter, repo_filter)
            .await?;
        Ok(rep.repos_checked)
    }

    /// Runs an on-demand additive anti-entropy pass across all connected peers and replicated repos.
    pub async fn reconcile_all_now(&self) -> Result<ReconcileReport, String> {
        self.reconcile_inner(None, None, None).await
    }

    async fn reconcile_inner(
        &self,
        peer_filter: Option<&str>,
        group_filter: Option<&str>,
        repo_filter: Option<&ObjectRepo>,
    ) -> Result<ReconcileReport, String> {
        if self.cancel.is_cancelled() {
            return Err("replication engine shutting down".to_string());
        }
        let pt = self
            .transport()
            .ok_or_else(|| "peer transport is not running".to_string())?;
        let peers: Vec<String> = match peer_filter {
            Some(name) => {
                if !pt.is_connected(name) {
                    return Err(format!("peer {name:?} is not connected"));
                }
                vec![name.to_string()]
            }
            None => pt.connected_peers(),
        };
        if peers.is_empty() {
            return Err("no peers are connected".to_string());
        }

        let mut total = ReconcileReport::default();
        for peer_name in peers {
            if self.cancel.is_cancelled() {
                return Err("replication engine shutting down".to_string());
            }
            if group_filter.is_none() && repo_filter.is_none() {
                self.reconcile_configs_for_peer(&peer_name).await;
            }
            let mut remote_groups = Vec::new();
            let mut remote_to_local: HashMap<String, String> = HashMap::new();
            for local_group in self.replicated_group_names() {
                if let Some(gf) = group_filter
                    && local_group != gf
                {
                    continue;
                }
                if let Some(rf) = repo_filter
                    && local_group != rf.group
                {
                    continue;
                }
                if self.is_group_fenced_for_peer(&local_group, &peer_name)
                    || self.is_group_needs_rebootstrap(&local_group)
                {
                    continue;
                }
                let Some((role, _)) = self.peer_group_role(&peer_name, &local_group) else {
                    continue;
                };
                if !matches!(role, PeerGroupRole::Active | PeerGroupRole::PassiveSource) {
                    continue;
                }
                if let Some(remote) = self.remote_group_for(&peer_name, &local_group) {
                    remote_to_local.insert(remote.clone(), local_group);
                    remote_groups.push(remote);
                }
            }
            if remote_groups.is_empty() {
                continue;
            }
            let repos_resp =
                race_cancel(&self.cancel, rpc_list_repos(&pt, &peer_name, remote_groups))
                    .await
                    .map_err(|e| format!("ListRepos({peer_name}) failed: {e}"))?
                    .map_err(|e| format!("ListRepos({peer_name}) failed: {e}"))?;
            if !repos_resp.ok {
                return Err(repos_resp
                    .error
                    .unwrap_or_else(|| format!("ListRepos({peer_name}) failed")));
            }
            for info in repos_resp.repos {
                if self.cancel.is_cancelled() {
                    return Err("replication engine shutting down".to_string());
                }
                let Some(local_group) = remote_to_local.get(&info.group) else {
                    continue;
                };
                let rk = ObjectRepo {
                    group: local_group.clone(),
                    repo: info.repo,
                };
                if let Some(rf) = repo_filter
                    && &rk != rf
                {
                    continue;
                }
                if self.local_pack_size(&rk.group, &rk.repo).is_err() {
                    continue;
                }
                let sub = self
                    .bootstrap_repo_from_peer(&peer_name, &rk, false)
                    .await
                    .map_err(|e| format!("reconcile {rk} from {peer_name}: {e}"))?;
                total.repos_checked += sub.repos_checked;
                total.repos_bootstrapped += sub.repos_bootstrapped;
                total.blobs_fetched += sub.blobs_fetched;
                total.bytes_fetched += sub.bytes_fetched;
            }
        }
        Ok(total)
    }

    // -------------------------------------------------------------------------
    // Per-group break-glass fencing & targeted rebootstrap
    // -------------------------------------------------------------------------

    /// Partially evicts `peer_name` from `group` by bumping `group_epoch` and adding
    /// `peer_name` to `fenced_peers`, WITHOUT dropping the QUIC link or affecting other groups.
    pub async fn enable_group_break_glass_fence_peer(
        &self,
        group: &str,
        peer_name: &str,
    ) -> Result<GroupEpochState, String> {
        validate_repo_or_group_name(group)?;
        let st = self
            .peer_state
            .bump_group_epoch_fence_peer(group, peer_name)
            .map_err(|e| e.to_string())?;
        // Clear any stale prepared participant locks held by the fenced peer in this group.
        self.clear_tx_leases_for_group(group);
        self.ack_notify.notify_waiters();
        Ok(st)
    }

    /// Bumps `group_epoch` and enables `standalone_mode = true` for `group` only.
    pub async fn enable_group_break_glass_standalone(
        &self,
        group: &str,
    ) -> Result<GroupEpochState, String> {
        validate_repo_or_group_name(group)?;
        let st = self
            .peer_state
            .bump_group_epoch_standalone(group)
            .map_err(|e| e.to_string())?;
        self.clear_tx_leases_for_group(group);
        self.ack_notify.notify_waiters();
        Ok(st)
    }

    pub fn exit_group_standalone_mode(&self, group: &str) -> Result<GroupEpochState, String> {
        validate_repo_or_group_name(group)?;
        self.peer_state
            .update_group_epoch(group, |st| {
                st.standalone_mode = false;
                Ok(())
            })
            .map_err(|e| e.to_string())
    }

    /// Removes `peer_name` from `fenced_peers` for `group` and wakes waiting acks.
    pub fn unfence_group_peer(
        &self,
        group: &str,
        peer_name: &str,
    ) -> Result<GroupEpochState, String> {
        validate_repo_or_group_name(group)?;
        let st = self
            .peer_state
            .update_group_epoch(group, |st| {
                st.fenced_peers.remove(peer_name);
                Ok(())
            })
            .map_err(|e| e.to_string())?;
        self.ack_notify.notify_waiters();
        Ok(st)
    }

    /// Adopts `peer_name`'s higher `group_epoch` for `group`, clears `needs_rebootstrap`,
    /// `fenced_peers`, and `standalone_mode`, resets `group` cursors, trashes repos absent
    /// on `peer_name`, and destructively reconciles `group` while leaving other groups untouched.
    pub async fn rebootstrap_group_from_peer(
        &self,
        group: &str,
        peer_name: &str,
        expected_epoch: Option<u64>,
    ) -> Result<GroupEpochState, String> {
        validate_repo_or_group_name(group)?;
        let pt = self
            .transport()
            .filter(|p| p.is_connected(peer_name))
            .ok_or_else(|| format!("peer {peer_name:?} is not connected"))?;
        let Some(remote_group) = self.remote_group_for(peer_name, group) else {
            return Err(format!("peer {peer_name:?} is not authorized for group {group:?}"));
        };

        let remote_epoch = expected_epoch
            .or_else(|| {
                pt.slot_status(peer_name).and_then(|st| {
                    st.peer_group_hellos
                        .iter()
                        .find(|gh| gh.group == remote_group || gh.group == group)
                        .map(|gh| gh.group_epoch)
                })
            })
            .unwrap_or_else(|| self.group_epoch_state(group).group_epoch);

        let updated_state = self
            .peer_state
            .update_group_epoch(group, |st| {
                st.group_epoch = st.group_epoch.max(remote_epoch);
                st.standalone_mode = false;
                st.needs_rebootstrap = false;
                st.fenced_peers.clear();
                Ok(())
            })
            .map_err(|e| format!("update group_epoch({group}): {e}"))?;

        self.clear_tx_leases_for_group(group);
        self.peer_state
            .reset_group_cursors_for_rebootstrap(group)
            .map_err(|e| format!("reset cursors({group}): {e}"))?;
        self.repo_metrics
            .write()
            .retain(|k, _| k.repo.group != group);

        if self.cancel.is_cancelled() {
            return Err("replication engine shutting down".to_string());
        }

        let peer_repos_resp = race_cancel(
            &self.cancel,
            rpc_list_repos(&pt, peer_name, vec![remote_group.clone()]),
        )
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
            .filter(|r| r.group == remote_group)
            .filter(|r| self.local_pack_size(group, &r.repo).is_ok())
            .map(|r| ObjectRepo {
                group: group.to_string(),
                repo: r.repo.clone(),
            })
            .collect();

        // Trash any local repo in `group` that no longer exists on the authoritative peer.
        let local_repos = self
            .storage
            .local()
            .list_local_repos_in_groups(&[group.to_string()])
            .await
            .map_err(|e| format!("list local repos: {e}"))?;
        for local_rk in local_repos {
            if self.cancel.is_cancelled() {
                return Err("replication engine shutting down".to_string());
            }
            if !peer_repo_set.contains(&local_rk) {
                let pull_lock = self.repo_pull_lock(&local_rk);
                let _pull_g = pull_lock.lock().await;
                match self.storage.local().delete_repo(&local_rk).await {
                    Ok(_) | Err(StorageError::NotFound(_)) => {
                        self.remove_repo_tracking_all_peers(&local_rk);
                    }
                    Err(e) => {
                        return Err(format!("delete stale repo {local_rk} during rebootstrap: {e}"));
                    }
                }
            }
        }

        for rk in peer_repo_set {
            if self.cancel.is_cancelled() {
                return Err("replication engine shutting down".to_string());
            }
            self.bootstrap_repo_from_peer(peer_name, &rk, true)
                .await
                .map_err(|e| format!("rebootstrap {rk} from {peer_name}: {e}"))?;
        }

        Ok(updated_state)
    }

    // -------------------------------------------------------------------------
    // Active-only online locks (`locks/*`)
    // -------------------------------------------------------------------------

    pub async fn mirror_lock_put(&self, repo_key: &ObjectRepo, digest: [u8; 32], data: &[u8]) {
        let Some(pt) = self.transport() else {
            return;
        };
        let active_peers = self.active_peer_names_for_group(&repo_key.group);
        if active_peers.is_empty() {
            return;
        }
        let hex_id = hex::encode(digest);
        let mut js = JoinSet::new();
        for peer_name in active_peers {
            if !pt.is_connected(&peer_name) {
                continue;
            }
            let Some(remote_group) = self.remote_group_for(&peer_name, &repo_key.group) else {
                continue;
            };
            let req = PeerLockPutRequest {
                group: remote_group,
                repo: repo_key.repo.clone(),
                sha256_hex: hex_id.clone(),
                payload_len: data.len() as u64,
            };
            let pt_c = Arc::clone(&pt);
            let bytes_c = data.to_vec();
            js.spawn(async move {
                let fut = async {
                    let (mut send, mut recv) = pt_c.open_bi(&peer_name).await?;
                    write_frame_header(&mut send, PeerOp::PeerLockPut, &req).await?;
                    send.write_all(&bytes_c).await.map_err(WireError::from)?;
                    send.finish().map_err(|_| PeerError::NotConnected)?;
                    let resp: PeerLockPutResponse =
                        read_typed_frame(&mut recv, PeerOp::PeerLockPut).await?;
                    Ok::<PeerLockPutResponse, PeerError>(resp)
                };
                match tokio::time::timeout(LOCK_RPC_TIMEOUT, fut).await {
                    Ok(Ok(resp)) if !resp.ok => {
                        tracing::warn!(
                            peer = %peer_name,
                            repo = %req.repo,
                            error = ?resp.error,
                            "mirror_lock_put rejected by peer"
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(
                            peer = %peer_name,
                            repo = %req.repo,
                            error = %e,
                            "mirror_lock_put RPC failed"
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            peer = %peer_name,
                            repo = %req.repo,
                            "mirror_lock_put RPC timed out"
                        );
                    }
                }
            });
        }
        while js.join_next().await.is_some() {}
    }

    /// Best-effort lock delete across online non-fenced active peers; returns `true` if any deleted.
    pub async fn mirror_lock_delete(&self, repo_key: &ObjectRepo, digest: [u8; 32]) -> bool {
        let Some(pt) = self.transport() else {
            return false;
        };
        let active_peers = self.active_peer_names_for_group(&repo_key.group);
        if active_peers.is_empty() {
            return false;
        }
        let hex_id = hex::encode(digest);
        let mut js = JoinSet::new();
        for peer_name in active_peers {
            if !pt.is_connected(&peer_name) {
                continue;
            }
            let Some(remote_group) = self.remote_group_for(&peer_name, &repo_key.group) else {
                continue;
            };
            let req = PeerLockDeleteRequest {
                group: remote_group,
                repo: repo_key.repo.clone(),
                sha256_hex: hex_id.clone(),
            };
            let pt_c = Arc::clone(&pt);
            js.spawn(async move {
                let fut = async {
                    let (mut send, mut recv) = pt_c.open_bi(&peer_name).await?;
                    write_frame_header(&mut send, PeerOp::PeerLockDelete, &req).await?;
                    send.finish().map_err(|_| PeerError::NotConnected)?;
                    let resp: PeerLockDeleteResponse =
                        read_typed_frame(&mut recv, PeerOp::PeerLockDelete).await?;
                    Ok::<PeerLockDeleteResponse, PeerError>(resp)
                };
                match tokio::time::timeout(LOCK_RPC_TIMEOUT, fut).await {
                    Ok(Ok(resp)) if resp.ok && resp.deleted => true,
                    Ok(Ok(resp)) => {
                        if !resp.ok {
                            tracing::warn!(
                                peer = %peer_name,
                                repo = %req.repo,
                                error = ?resp.error,
                                "mirror_lock_delete rejected by peer"
                            );
                        }
                        false
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(
                            peer = %peer_name,
                            repo = %req.repo,
                            error = %e,
                            "mirror_lock_delete RPC failed"
                        );
                        false
                    }
                    Err(_) => {
                        tracing::warn!(
                            peer = %peer_name,
                            repo = %req.repo,
                            "mirror_lock_delete RPC timed out"
                        );
                        false
                    }
                }
            });
        }
        let mut any_deleted = false;
        while let Some(res) = js.join_next().await {
            if matches!(res, Ok(true)) {
                any_deleted = true;
            }
        }
        any_deleted
    }

    /// Returns sorted union of local `locks` and online non-fenced active peers' `locks`.
    pub async fn union_lock_list(
        &self,
        repo_key: &ObjectRepo,
        local_entries: Vec<BlobEntry>,
    ) -> Vec<BlobEntry> {
        let Some(pt) = self.transport() else {
            return local_entries;
        };
        let active_peers = self.active_peer_names_for_group(&repo_key.group);
        if active_peers.is_empty() {
            return local_entries;
        }
        let mut merged: HashMap<String, u64> =
            local_entries.into_iter().map(|e| (e.name, e.size)).collect();
        let mut js = JoinSet::new();
        for peer_name in active_peers {
            if !pt.is_connected(&peer_name) {
                continue;
            }
            let Some(remote_group) = self.remote_group_for(&peer_name, &repo_key.group) else {
                continue;
            };
            let req = PeerLockListRequest {
                group: remote_group,
                repo: repo_key.repo.clone(),
            };
            let pt_c = Arc::clone(&pt);
            js.spawn(async move {
                let fut = async {
                    let (mut send, mut recv) = pt_c.open_bi(&peer_name).await?;
                    write_frame_header(&mut send, PeerOp::PeerLockList, &req).await?;
                    send.finish().map_err(|_| PeerError::NotConnected)?;
                    let resp: PeerLockListResponse =
                        read_typed_frame(&mut recv, PeerOp::PeerLockList).await?;
                    Ok::<PeerLockListResponse, PeerError>(resp)
                };
                tokio::time::timeout(LOCK_RPC_TIMEOUT, fut)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            });
        }
        while let Some(res) = js.join_next().await {
            if let Ok(Some(resp)) = res
                && resp.ok
            {
                for remote in resp.entries {
                    merged
                        .entry(remote.sha256_hex)
                        .or_insert(remote.payload_len);
                }
            }
        }
        let mut out: Vec<BlobEntry> = merged
            .into_iter()
            .map(|(name, size)| BlobEntry { name, size })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Fallback lock fetch across online non-fenced active peers.
    pub async fn fallback_lock_get(&self, repo_key: &ObjectRepo, digest: [u8; 32]) -> Option<Bytes> {
        let pt = self.transport()?;
        let active_peers = self.active_peer_names_for_group(&repo_key.group);
        if active_peers.is_empty() {
            return None;
        }
        let hex_id = hex::encode(digest);
        for peer_name in active_peers {
            if !pt.is_connected(&peer_name) {
                continue;
            }
            let Some(remote_group) = self.remote_group_for(&peer_name, &repo_key.group) else {
                continue;
            };
            let req = PeerLockGetRequest {
                group: remote_group,
                repo: repo_key.repo.clone(),
                sha256_hex: hex_id.clone(),
            };
            let fut = async {
                let (mut send, mut recv) = pt.open_bi(&peer_name).await?;
                write_frame_header(&mut send, PeerOp::PeerLockGet, &req).await?;
                send.finish().map_err(|_| PeerError::NotConnected)?;
                let hdr: PeerLockGetResponseHeader =
                    read_typed_frame(&mut recv, PeerOp::PeerLockGet).await?;
                if !hdr.ok || hdr.not_found || hdr.payload_len > 16 * 1024 * 1024 {
                    return Ok::<Option<Bytes>, PeerError>(None);
                }
                let mut buf = Vec::with_capacity(hdr.payload_len as usize);
                stream_copy_with_sha256(&mut recv, &mut buf, hdr.payload_len, Some(&digest)).await?;
                Ok(Some(Bytes::from(buf)))
            };
            if let Ok(Ok(Some(bytes))) = tokio::time::timeout(LOCK_RPC_TIMEOUT, fut).await {
                return Some(bytes);
            }
        }
        None
    }

    // -------------------------------------------------------------------------
    // Active-first multi-upstream self-healing
    // -------------------------------------------------------------------------

    /// Fetches a corrupt/missing pack blob trying online non-fenced `Active` peers first,
    /// then `PassiveSource` / `PassiveTarget` peers hosting `rk.group`.
    pub async fn heal_blob_from_peer(
        &self,
        rk: &ObjectRepo,
        id: &ObjectId,
        expect_corrupt_replace: bool,
    ) -> Result<(), String> {
        let candidates = self.all_connected_peers_for_group(&rk.group);
        if candidates.is_empty() {
            return Err("cannot self-heal: no connected peers hosting group".to_string());
        }
        let pt = self
            .transport()
            .ok_or_else(|| "peer transport not started".to_string())?;
        let pack_target_size = self
            .local_pack_size(&rk.group, &rk.repo)
            .map_err(|(_, msg)| msg)?;
        let guard = Arc::new(
            self.storage
                .local()
                .open_repo(rk, pack_target_size)
                .await
                .map_err(|e| format!("open repo for heal: {e}"))?,
        );

        let mut last_err = "no peer held valid copy of blob".to_string();
        for peer_name in candidates {
            let Some(peer_node_id) = pt.peer_node_id(&peer_name) else {
                continue;
            };
            let Some(remote_group) = self.remote_group_for(&peer_name, &rk.group) else {
                continue;
            };
            let sem = self.fetch_sem_for_peer(&peer_name);
            let permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "replicator shutting down".to_string())?;
            let bw = self.bucket_for_peer(&peer_name);
            let pipeline = self.pipeline_for_peer(&peer_name);
            let res = fetch_and_commit_blob_with_permit(
                &pt,
                &peer_name,
                peer_node_id,
                &remote_group,
                &self.storage,
                &bw,
                &pipeline,
                &self.cancel,
                &guard,
                rk,
                *id,
                expect_corrupt_replace,
            )
            .await;
            drop(permit);

            match res {
                Ok(FetchOutcome::Written(_)) => {
                    telemetry::record_peer_healed_blob(&peer_name);
                    tracing::warn!(
                        peer = %peer_name,
                        repo = %rk,
                        kind = %id.kind,
                        id = ?id.id.map(hex::encode),
                        "healed corrupt local blob transparently from peer"
                    );
                    return Ok(());
                }
                Ok(FetchOutcome::AlreadyPresent) => return Ok(()),
                Ok(FetchOutcome::NotFoundOnPeer) => {
                    last_err = format!("blob not present on peer {peer_name:?}");
                }
                Err(e) => {
                    last_err = format!("peer {peer_name:?} heal failed: {e}");
                }
            }
        }
        Err(last_err)
    }

    pub async fn verify_and_heal_repo(
        &self,
        rk: &ObjectRepo,
        pack_target_size: u64,
        cancel: CancellationToken,
    ) -> Result<VerifyHealReport, StorageError> {
        let guard = self.storage.local().open_repo(rk, pack_target_size).await?;
        let (vrep, corrupt_ids) = guard.verify_with_corrupt_ids(cancel, None).await?;
        drop(guard);

        let mut report = VerifyHealReport {
            blobs_verified: vrep.blobs_verified,
            corrupt_found: corrupt_ids.len() as u64,
            blobs_healed: 0,
            heal_failures: Vec::new(),
        };
        for id in corrupt_ids {
            match self.heal_blob_from_peer(rk, &id, true).await {
                Ok(()) => report.blobs_healed += 1,
                Err(msg) => report.heal_failures.push(format!("{id:?}: {msg}")),
            }
        }
        Ok(report)
    }

    async fn send_seq_notify(
        &self,
        pt: &PeerTransport,
        peer_name: &str,
        repo_key: &ObjectRepo,
        max_local_seq: u64,
        ack_peer_pulled_seq: Option<u64>,
        soft_deleted: Option<bool>,
    ) -> Result<SeqNotifyAck, PeerError> {
        let Some(remote_group) = self.remote_group_for(peer_name, &repo_key.group) else {
            return Err(PeerError::Handshake("unauthorized group".to_string()));
        };
        let (mut send, mut recv) = pt.open_bi(peer_name).await?;
        let msg = SeqNotifyMessage {
            group: remote_group,
            repo: repo_key.repo.clone(),
            max_local_seq,
            ack_peer_pulled_seq,
            soft_deleted,
        };
        write_frame_header(&mut send, PeerOp::SeqNotify, &msg).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;
        Ok(read_typed_frame(&mut recv, PeerOp::SeqNotify).await?)
    }
}

// -----------------------------------------------------------------------------
// Outbound RPC helpers & blob streaming
// -----------------------------------------------------------------------------

pub(crate) async fn rpc_list_repos(
    pt: &PeerTransport,
    peer_name: &str,
    groups: Vec<String>,
) -> Result<ListReposResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    let req = ListReposRequest { groups };
    write_frame_header(&mut send, PeerOp::ListRepos, &req).await?;
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::ListRepos).await?)
}

pub(crate) async fn rpc_list_seq_since(
    pt: &PeerTransport,
    peer_name: &str,
    remote_group: &str,
    repo: &str,
    after_seq: u64,
    limit: usize,
) -> Result<ListSeqSinceResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    let req = ListSeqSinceRequest {
        group: remote_group.to_string(),
        repo: repo.to_string(),
        after_seq,
        limit,
    };
    write_frame_header(&mut send, PeerOp::ListSeqSince, &req).await?;
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::ListSeqSince).await?)
}

pub(crate) async fn rpc_list_kind_hashes(
    pt: &PeerTransport,
    peer_name: &str,
    remote_group: &str,
    repo: &str,
    kind: ObjectKind,
    after_hex: Option<&str>,
    limit: usize,
) -> Result<ListKindHashesResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    let req = ListKindHashesRequest {
        group: remote_group.to_string(),
        repo: repo.to_string(),
        kind: kind as u8,
        after_hex: after_hex.map(ToOwned::to_owned),
        limit,
    };
    write_frame_header(&mut send, PeerOp::ListKindHashes, &req).await?;
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::ListKindHashes).await?)
}

pub(crate) async fn rpc_config_push(
    pt: &PeerTransport,
    peer_name: &str,
    req: &ConfigPushRequest,
) -> Result<ConfigPushResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    write_frame_header(&mut send, PeerOp::ConfigPush, req).await?;
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::ConfigPush).await?)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_and_commit_blob_with_permit(
    pt: &Arc<PeerTransport>,
    peer_name: &str,
    peer_node_id: [u8; 16],
    remote_group: &str,
    storage: &Arc<StorageManager>,
    bandwidth: &Arc<TokenBucket>,
    pipeline: &Arc<PeerPipelineCounters>,
    cancel: &CancellationToken,
    guard: &Arc<RepoGuard>,
    _repo_key: &ObjectRepo,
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
    let (mut send, mut recv) = race_cancel(cancel, pt.open_bi(peer_name)).await??;
    let req = FetchBlobRequest {
        group: remote_group.to_string(),
        repo: _repo_key.repo.clone(),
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

    let peer_source = WriteSource::Peer(peer_node_id);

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
        telemetry::record_peer_replicated(peer_name, "in", 1, resp.payload_len);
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
            telemetry::record_peer_replicated(peer_name, "in", 1, expected_len);
            storage.note_local_bytes_written(expected_len);
            Ok(FetchOutcome::Written(expected_len))
        }
        Err(StorageError::AlreadyExists(_)) if !replace_corrupt => Ok(FetchOutcome::AlreadyPresent),
        Err(e) => Err(PeerError::Handshake(e.to_string())),
    }
}

fn update_peer_sync_sha(
    ps: &PeerStateStore,
    peer_node_id: [u8; 16],
    target: ConfigTarget,
    sha: [u8; 32],
) -> Result<(), StorageError> {
    let mut sync: PeerConfigSync = ps
        .get_peer_config_sync(peer_node_id)?
        .unwrap_or_default();
    match target {
        ConfigTarget::Config => sync.config_synced_sha256 = sha,
        ConfigTarget::UiUsers => sync.ui_users_synced_sha256 = sha,
    }
    sync.last_push_unix = unix_now_secs();
    ps.set_peer_config_sync(peer_node_id, &sync)
}

pub(crate) fn parse_wire_seq_object_id(entry: &WireSeqEntry) -> Result<ObjectId, PeerError> {
    parse_wire_object_id(entry.kind, entry.sha256_hex.as_deref()).map_err(PeerError::Handshake)
}

pub(crate) async fn race_cancel<F, T>(cancel: &CancellationToken, fut: F) -> Result<T, PeerError>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(PeerError::NotConnected),
        res = fut => Ok(res),
    }
}

pub(crate) fn parse_wire_object_id(kind_u8: u8, sha256_hex: Option<&str>) -> Result<ObjectId, String> {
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

pub(crate) fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
