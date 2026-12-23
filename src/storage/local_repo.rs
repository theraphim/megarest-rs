//! Local packed repository engine: concurrent staging, `writer_actor` group commit,
//! `Range` streaming reads, opt-in `FALLOC_FL_PUNCH_HOLE`, non-blocking compaction, and verification.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Notify, RwLock, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::cache::{CACHE_MAX_RANGE_BYTES, CacheKey, S3FifoCache};
use crate::config::{DurabilityMode, StorageConfig};
use crate::hash::{Sha256Hasher, sha256_bytes};

use super::fd_cache::{
    advise_dontneed_range, copy_file_range_to_offset, file_allocated_bytes, pread_exact,
    pread_exact_into, punch_hole_interior, pwrite_all_at, sync_dir, FdCache,
};
use super::pack_format::{
    pack_filename, scan_deletes_log, scan_pack_needles, write_pack_toc_and_footer_versioned,
    DeleteRecord, DeletesLogHeader, DeletesLogVersion, NeedleHeader, PackFileHeader, PackVersion,
    TocEntry, DELETES_LOG_HEADER_LEN_V1, DELETES_LOG_HEADER_LEN_V2, DELETE_RECORD_LEN_V2,
    NEEDLE_HEADER_LEN_V2, PACK_FILE_HEADER_LEN,
};
use super::redb_index::{
    encode_seq_value, encode_stats, intern_seq_origin, make_blob_key, recompute_stats_from_packs,
    BlobLocation, KindHashesPage, PackRecord, RebuildOutcome, RedbIndex, SeqEntry, SeqEntryOp,
    Watermark, WriteSource, META_MIN_RETAINED_DELETE_SEQ, META_STATS, META_WATERMARK,
};
use super::{
    unix_now_secs, BlobEntry, CompactOptions, CompactProgress, CompactReport, ObjectId,
    ObjectKind, ObjectRepo, PackSummary, RepoStats, StorageError, UploadTimings, VerifyProgress,
    VerifyReport,
};

const IO_BUF_BYTES: usize = 256 * 1024;
const STREAM_CHUNK_BYTES: usize = 512 * 1024;
const DEFAULT_READ_IO_CONCURRENCY: usize = 64;
const MAX_BATCH_COMMANDS: usize = 128;
const MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const REDB_DURABLE_FLUSH_INTERVAL: Duration = Duration::from_secs(30);
const DELETES_LOG_COMPACT_MIN_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct LocalRepoConfig {
    pub pack_target_size: u64,
    pub durability: DurabilityMode,
    pub group_commit_window: Duration,
    pub write_lanes: usize,
    pub stage_mem_limit: u64,
    pub max_upload_size: u64,
    pub punch_hole: bool,
    pub punch_hole_min_bytes: u64,
    pub tombstone_max_age: Duration,
    pub tombstone_max_entries: usize,
}

impl LocalRepoConfig {
    pub fn from_storage(storage: &StorageConfig, pack_target_size: u64) -> Self {
        Self {
            pack_target_size,
            durability: storage.durability,
            group_commit_window: storage.group_commit_window,
            write_lanes: storage.write_lanes.max(1),
            stage_mem_limit: storage.stage_mem_limit,
            max_upload_size: storage.max_upload_size,
            punch_hole: storage.punch_hole,
            punch_hole_min_bytes: storage.punch_hole_min_bytes,
            tombstone_max_age: storage.tombstone_max_age,
            tombstone_max_entries: storage.tombstone_max_entries,
        }
    }
}

#[derive(Debug)]
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("temp file guard still armed")
    }

    fn disarm(&mut self) -> Option<PathBuf> {
        self.path.take()
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

enum StagedPayload {
    Mem(Vec<u8>),
    File { guard: TempFileGuard, len: u64 },
}

impl StagedPayload {
    fn len(&self) -> u64 {
        match self {
            Self::Mem(v) => v.len() as u64,
            Self::File { len, .. } => *len,
        }
    }
}

/// Result of staging an upload into RAM or a temporary file along with its verified SHA-256.
pub struct StagedUpload {
    payload: StagedPayload,
    sha256: [u8; 32],
}

impl StagedUpload {
    pub fn len(&self) -> u64 {
        self.payload.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }
}

/// Incremental upload stager computing SHA-256 in a single pass while buffering in RAM up to
/// `stage_mem_limit` and spilling larger payloads via a 256 KiB `BufWriter` to `tmp/`.
pub struct UploadStager {
    repo_dir: PathBuf,
    stage_mem_limit: u64,
    max_upload_size: u64,
    hasher: Sha256Hasher,
    mem: Vec<u8>,
    tmp_guard: Option<TempFileGuard>,
    tmp_file: Option<tokio::io::BufWriter<tokio::fs::File>>,
    total_len: u64,
}

impl UploadStager {
    fn new(
        repo_dir: PathBuf,
        stage_mem_limit: u64,
        max_upload_size: u64,
        expected_len: Option<u64>,
    ) -> Self {
        let initial_cap = expected_len
            .filter(|&len| len <= stage_mem_limit)
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(0);
        Self {
            repo_dir,
            stage_mem_limit,
            max_upload_size,
            hasher: Sha256Hasher::new(),
            mem: Vec::with_capacity(initial_cap),
            tmp_guard: None,
            tmp_file: None,
            total_len: 0,
        }
    }

    pub async fn write_chunk(&mut self, slice: &[u8]) -> Result<(), StorageError> {
        if slice.is_empty() {
            return Ok(());
        }
        self.total_len = self
            .total_len
            .checked_add(slice.len() as u64)
            .ok_or(StorageError::PayloadTooLarge(u64::MAX))?;
        if self.total_len > self.max_upload_size {
            return Err(StorageError::PayloadTooLarge(self.total_len));
        }
        self.hasher.update(slice);

        if let Some(f) = self.tmp_file.as_mut() {
            f.write_all(slice).await?;
        } else if (self.mem.len() as u64) + (slice.len() as u64) <= self.stage_mem_limit {
            self.mem.extend_from_slice(slice);
        } else {
            let tmp_dir = self.repo_dir.join("tmp");
            tokio::fs::create_dir_all(&tmp_dir).await?;
            let tmp_path = tmp_dir.join(format!("up-{}", Uuid::new_v4()));
            let guard = TempFileGuard::new(tmp_path.clone());
            let file = tokio::fs::File::create(&tmp_path).await?;
            let mut f = tokio::io::BufWriter::with_capacity(IO_BUF_BYTES, file);
            if !self.mem.is_empty() {
                f.write_all(&self.mem).await?;
                self.mem.clear();
                self.mem.shrink_to_fit();
            }
            f.write_all(slice).await?;
            self.tmp_guard = Some(guard);
            self.tmp_file = Some(f);
        }
        Ok(())
    }

    pub async fn finish(self) -> Result<StagedUpload, StorageError> {
        let sha256 = self.hasher.finalize();
        if let Some(mut f) = self.tmp_file {
            f.flush().await?;
            let mut inner = f.into_inner();
            inner.flush().await?;
            drop(inner);
            let guard = self.tmp_guard.expect("guard present with file");
            Ok(StagedUpload {
                payload: StagedPayload::File {
                    guard,
                    len: self.total_len,
                },
                sha256,
            })
        } else {
            Ok(StagedUpload {
                payload: StagedPayload::Mem(self.mem),
                sha256,
            })
        }
    }
}

#[derive(Debug, Clone)]
struct CopiedNeedle {
    key: Vec<u8>,
    new_offset: u64,
    old_vol_id: u64,
    old_offset: u64,
    payload_len: u64,
    seq: u64,
}

struct PendingPut {
    id: ObjectId,
    payload: StagedPayload,
    actual_sha256: [u8; 32],
    source: WriteSource,
    replace_corrupt: bool,
    reply: oneshot::Sender<Result<(), StorageError>>,
}

struct CommittedPackItem {
    id: ObjectId,
    key: Vec<u8>,
    needle_offset: u64,
    payload_len: u64,
    seq: u64,
    source: WriteSource,
    replace_corrupt: bool,
    reply: oneshot::Sender<Result<(), StorageError>>,
}

#[derive(Debug, Clone, Copy)]
struct SealedPackInfo {
    vol_id: u64,
    apparent_bytes: u64,
    allocated_bytes: u64,
    sealed_unix: u64,
}

#[derive(Debug, Clone, Copy)]
struct CreatedPackInfo {
    vol_id: u64,
    apparent_bytes: u64,
    allocated_bytes: u64,
    created_unix: u64,
}

#[derive(Debug, Clone, Copy)]
struct UnsealedPackBytes {
    vol_id: u64,
    apparent_bytes: u64,
    allocated_bytes: u64,
}

enum CommitCmd {
    PackBatchCommitted {
        ticket: u64,
        vol_id: u64,
        apparent_bytes: u64,
        allocated_bytes: u64,
        sealed_pack: Option<SealedPackInfo>,
        created_pack: Option<CreatedPackInfo>,
        items: Vec<CommittedPackItem>,
    },
    PackBatchFailed {
        ticket: u64,
        sealed_pack: Option<SealedPackInfo>,
        created_pack: Option<CreatedPackInfo>,
        error: String,
        replies: Vec<oneshot::Sender<Result<(), StorageError>>>,
    },
    DeleteBlob {
        id: ObjectId,
        source: WriteSource,
        reply: oneshot::Sender<Result<u64, StorageError>>,
    },
    PutLock {
        id: [u8; 32],
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    DeleteLock {
        id: [u8; 32],
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    PacksSealed {
        sealed_packs: Vec<SealedPackInfo>,
        reply: oneshot::Sender<Result<Option<u64>, StorageError>>,
    },
    DropEmptySealedPacks {
        vol_ids: Vec<u64>,
        reply: oneshot::Sender<Result<(u64, u64), StorageError>>,
    },
    CompactSwap {
        old_vol_ids: Vec<u64>,
        new_vol_id: u64,
        tmp_path: PathBuf,
        copied: Vec<CopiedNeedle>,
        apparent_bytes: u64,
        allocated_bytes: u64,
        reply: oneshot::Sender<Result<u64, StorageError>>,
    },
    Reindex {
        preserve_locks: bool,
        reply: oneshot::Sender<Result<RebuildOutcome, StorageError>>,
    },
    CompactDeletesLog {
        min_bytes: u64,
        reply: oneshot::Sender<Result<bool, StorageError>>,
    },
    FlushNow {
        unsealed_updates: Vec<UnsealedPackBytes>,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    Shutdown {
        sealed_packs: Vec<SealedPackInfo>,
        unsealed_updates: Vec<UnsealedPackBytes>,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
}

/// Per-key async serialization gate ensuring duplicate uploads, `config` overwrites,
/// and concurrent `Put`/`Delete` on the same object key never race across lanes.
#[derive(Default)]
struct InFlightKeys {
    active: parking_lot::Mutex<HashMap<Vec<u8>, Arc<Notify>>>,
}

struct InFlightKeyGuard {
    key: Vec<u8>,
    notify: Arc<Notify>,
    table: Arc<InFlightKeys>,
}

impl Drop for InFlightKeyGuard {
    fn drop(&mut self) {
        let mut map = self.table.active.lock();
        if let Some(cur) = map.get(&self.key)
            && Arc::ptr_eq(cur, &self.notify)
        {
            map.remove(&self.key);
        }
        drop(map);
        self.notify.notify_waiters();
    }
}

impl InFlightKeys {
    async fn acquire(self: &Arc<Self>, key: Vec<u8>) -> InFlightKeyGuard {
        loop {
            let existing = {
                let mut map = self.active.lock();
                if let Some(n) = map.get(&key) {
                    Arc::clone(n)
                } else {
                    let notify = Arc::new(Notify::new());
                    map.insert(key.clone(), Arc::clone(&notify));
                    return InFlightKeyGuard {
                        key,
                        notify,
                        table: Arc::clone(self),
                    };
                }
            };
            let notified = existing.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let map = self.active.lock();
                if !map.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &existing)) {
                    continue;
                }
            }
            notified.await;
        }
    }
}

/// Monotonic allocator coordinating contiguous `seq` ranges and commit-ordering tickets
/// across concurrent Stage A write lanes and Stage B delete tombstones.
struct SeqAllocator {
    inner: parking_lot::Mutex<(u64, u64)>, // (next_seq, next_ticket)
}

impl SeqAllocator {
    fn new(next_seq: u64) -> Self {
        Self {
            inner: parking_lot::Mutex::new((next_seq.max(1), 0)),
        }
    }

    fn reserve_pack_batch(&self, count: u64) -> (u64, u64) {
        let mut g = self.inner.lock();
        let start_seq = g.0;
        let ticket = g.1;
        g.0 = g.0.saturating_add(count);
        g.1 = g.1.saturating_add(1);
        (ticket, start_seq)
    }

    fn alloc_delete_seq(&self) -> u64 {
        let mut g = self.inner.lock();
        let seq = g.0;
        g.0 = g.0.saturating_add(1);
        seq
    }

    fn peek_next_seq(&self) -> u64 {
        self.inner.lock().0
    }

    fn reset_next_seq(&self, next_seq: u64) {
        self.inner.lock().0 = next_seq.max(1);
    }
}

struct WriteLaneState {
    vol_id: u64,
    file: Option<File>,
    offset: u64,
    toc: Option<Vec<TocEntry>>,
    dirty_sync: bool,
}

impl WriteLaneState {
    fn empty() -> Self {
        Self {
            vol_id: 0,
            file: None,
            offset: 0,
            toc: None,
            dirty_sync: false,
        }
    }
}

struct LaneSchedulerState {
    lanes: Vec<Arc<parking_lot::Mutex<WriteLaneState>>>,
    idle_lanes: Vec<usize>,
    active_drivers: usize,
    coalescing_drivers: usize,
    pending: VecDeque<PendingPut>,
    draining_for_barrier: bool,
    barrier_notify: Arc<Notify>,
    pending_notify: Arc<Notify>,
}

#[derive(Clone)]
struct LaneDriverCtx {
    repo_dir: PathBuf,
    cfg: LocalRepoConfig,
    scheduler: Arc<parking_lot::Mutex<LaneSchedulerState>>,
    seq_allocator: Arc<SeqAllocator>,
    next_vol_id: Arc<AtomicU64>,
    commit_tx: mpsc::UnboundedSender<CommitCmd>,
}

struct LaneDriverGuard {
    lane_idx: usize,
    scheduler: Arc<parking_lot::Mutex<LaneSchedulerState>>,
}

impl Drop for LaneDriverGuard {
    fn drop(&mut self) {
        let barrier_notify = {
            let mut st = self.scheduler.lock();
            st.idle_lanes.push(self.lane_idx);
            st.active_drivers = st.active_drivers.saturating_sub(1);
            Arc::clone(&st.barrier_notify)
        };
        barrier_notify.notify_waiters();
    }
}

struct CoalesceGuard {
    scheduler: Arc<parking_lot::Mutex<LaneSchedulerState>>,
}

impl Drop for CoalesceGuard {
    fn drop(&mut self) {
        let mut st = self.scheduler.lock();
        st.coalescing_drivers = st.coalescing_drivers.saturating_sub(1);
    }
}

struct BarrierGuard<'a> {
    repo: &'a LocalRepo,
    _barrier_mutex: tokio::sync::MutexGuard<'a, ()>,
}

impl<'a> BarrierGuard<'a> {
    async fn acquire(repo: &'a LocalRepo) -> Self {
        let barrier_mutex = repo.barrier_lock.lock().await;
        loop {
            let (active, barrier_notify, pending_notify) = {
                let mut st = repo.scheduler.lock();
                st.draining_for_barrier = true;
                (
                    st.active_drivers,
                    Arc::clone(&st.barrier_notify),
                    Arc::clone(&st.pending_notify),
                )
            };
            pending_notify.notify_waiters();
            if active == 0 {
                break;
            }
            let notified = barrier_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let st = repo.scheduler.lock();
                if st.active_drivers == 0 {
                    break;
                }
            }
            notified.await;
        }
        Self {
            repo,
            _barrier_mutex: barrier_mutex,
        }
    }
}

impl Drop for BarrierGuard<'_> {
    fn drop(&mut self) {
        let mut to_spawn = Vec::new();
        let pending_notify = {
            let mut st = self.repo.scheduler.lock();
            st.draining_for_barrier = false;
            let closed = self.repo.closed.load(Ordering::Acquire);
            if !closed && !st.pending.is_empty() {
                let max_lanes = self.repo.cfg.write_lanes.max(1);
                let target = st.pending.len().min(max_lanes);
                while st.active_drivers < target {
                    let lane_idx = if let Some(idx) = st.idle_lanes.pop() {
                        idx
                    } else if st.lanes.len() < max_lanes {
                        let idx = st.lanes.len();
                        st.lanes
                            .push(Arc::new(parking_lot::Mutex::new(WriteLaneState::empty())));
                        idx
                    } else {
                        break;
                    };
                    st.active_drivers += 1;
                    to_spawn.push(lane_idx);
                }
            }
            Arc::clone(&st.pending_notify)
        };
        pending_notify.notify_waiters();
        for lane_idx in to_spawn {
            let ctx = self.repo.lane_ctx();
            tokio::spawn(async move {
                ctx.run_lane_driver(lane_idx).await;
            });
        }
    }
}

struct CompactionFlagGuard {
    stats: Arc<parking_lot::RwLock<RepoStats>>,
}

impl Drop for CompactionFlagGuard {
    fn drop(&mut self) {
        self.stats.write().compaction_in_progress = false;
    }
}

/// Tracks active streaming/verify readers per pack `vol_id` when `punch_hole` is enabled
/// so background hole punching defers rather than zeroing blocks underneath an in-flight reader.
#[derive(Default)]
struct ActiveVolPins {
    counts: parking_lot::Mutex<HashMap<u64, usize>>,
}

impl ActiveVolPins {
    fn pin(self: &Arc<Self>, vol_id: u64) -> VolReadPin {
        let mut guard = self.counts.lock();
        *guard.entry(vol_id).or_insert(0) += 1;
        VolReadPin {
            vol_id,
            pins: Arc::clone(self),
        }
    }

    fn is_pinned(&self, vol_id: u64) -> bool {
        self.counts.lock().contains_key(&vol_id)
    }
}

struct VolReadPin {
    vol_id: u64,
    pins: Arc<ActiveVolPins>,
}

impl Drop for VolReadPin {
    fn drop(&mut self) {
        let mut guard = self.pins.counts.lock();
        if let Some(cnt) = guard.get_mut(&self.vol_id) {
            if *cnt <= 1 {
                guard.remove(&self.vol_id);
            } else {
                *cnt -= 1;
            }
        }
    }
}

pub struct LocalRepo {
    repo_dir: PathBuf,
    cfg: LocalRepoConfig,
    index: Arc<RedbIndex>,
    fd_cache: Arc<FdCache>,
    cache: Option<Arc<S3FifoCache>>,
    repo_key: Option<Arc<ObjectRepo>>,
    io_lock: Arc<RwLock<()>>,
    active_vol_pins: Arc<ActiveVolPins>,
    read_io_sem: Arc<Semaphore>,
    in_flight_keys: Arc<InFlightKeys>,
    seq_allocator: Arc<SeqAllocator>,
    next_vol_id: Arc<AtomicU64>,
    scheduler: Arc<parking_lot::Mutex<LaneSchedulerState>>,
    barrier_lock: tokio::sync::Mutex<()>,
    compact_lock: tokio::sync::Mutex<()>,
    stats: Arc<parking_lot::RwLock<RepoStats>>,
    commit_tx: mpsc::UnboundedSender<CommitCmd>,
    commit_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    closed: AtomicBool,
}

impl LocalRepo {
    pub fn open(
        repo_dir: impl Into<PathBuf>,
        cfg: LocalRepoConfig,
        fd_cache: Arc<FdCache>,
    ) -> Result<Self, StorageError> {
        Self::open_with_cache(repo_dir, cfg, fd_cache, None, None)
    }

    pub fn open_with_cache(
        repo_dir: impl Into<PathBuf>,
        cfg: LocalRepoConfig,
        fd_cache: Arc<FdCache>,
        cache: Option<Arc<S3FifoCache>>,
        repo_key: Option<ObjectRepo>,
    ) -> Result<Self, StorageError> {
        Self::open_with_cache_and_read_sem(
            repo_dir,
            cfg,
            fd_cache,
            cache,
            repo_key,
            Arc::new(Semaphore::new(DEFAULT_READ_IO_CONCURRENCY)),
        )
    }

    pub fn open_with_cache_and_read_sem(
        repo_dir: impl Into<PathBuf>,
        mut cfg: LocalRepoConfig,
        fd_cache: Arc<FdCache>,
        cache: Option<Arc<S3FifoCache>>,
        repo_key: Option<ObjectRepo>,
        read_io_sem: Arc<Semaphore>,
    ) -> Result<Self, StorageError> {
        cfg.write_lanes = cfg.write_lanes.max(1);
        let repo_dir = repo_dir.into();
        let repo_key = repo_key.map(Arc::new);
        let open_res = RedbIndex::open_or_rebuild(&repo_dir)?;
        let index = Arc::new(open_res.index);
        let stats = Arc::new(parking_lot::RwLock::new(open_res.stats));
        let io_lock = Arc::new(RwLock::new(()));
        let active_vol_pins = Arc::new(ActiveVolPins::default());
        let in_flight_keys = Arc::new(InFlightKeys::default());
        let seq_allocator = Arc::new(SeqAllocator::new(open_res.watermark.next_seq));
        let next_vol_id = Arc::new(AtomicU64::new(open_res.max_vol_id.saturating_add(1).max(1)));

        let mut lanes = Vec::new();
        let mut idle_lanes = Vec::new();
        if open_res.watermark.active_vol_id != 0 {
            let p = repo_dir
                .join("packs")
                .join(pack_filename(open_res.watermark.active_vol_id));
            let f = OpenOptions::new().read(true).write(true).open(p)?;
            lanes.push(Arc::new(parking_lot::Mutex::new(WriteLaneState {
                vol_id: open_res.watermark.active_vol_id,
                file: Some(f),
                offset: open_res.watermark.active_vol_offset,
                toc: None,
                dirty_sync: false,
            })));
            idle_lanes.push(0);
        }

        let scheduler = Arc::new(parking_lot::Mutex::new(LaneSchedulerState {
            lanes,
            idle_lanes,
            active_drivers: 0,
            coalescing_drivers: 0,
            pending: VecDeque::new(),
            draining_for_barrier: false,
            barrier_notify: Arc::new(Notify::new()),
            pending_notify: Arc::new(Notify::new()),
        }));

        let actor_state = CommitActorState::open(
            repo_dir.clone(),
            cfg.clone(),
            Arc::clone(&index),
            Arc::clone(&fd_cache),
            cache.clone(),
            repo_key.clone(),
            Arc::clone(&io_lock),
            Arc::clone(&active_vol_pins),
            Arc::clone(&seq_allocator),
            Arc::clone(&stats),
            open_res.watermark,
            open_res.deletes_log_version,
            open_res.min_retained_delete_seq,
        )?;

        let (commit_tx, commit_rx) = mpsc::unbounded_channel();
        let commit_handle = tokio::task::spawn_blocking(move || {
            actor_state.run(commit_rx);
        });

        Ok(Self {
            repo_dir,
            cfg,
            index,
            fd_cache,
            cache,
            repo_key,
            io_lock,
            active_vol_pins,
            read_io_sem,
            in_flight_keys,
            seq_allocator,
            next_vol_id,
            scheduler,
            barrier_lock: tokio::sync::Mutex::new(()),
            compact_lock: tokio::sync::Mutex::new(()),
            stats,
            commit_tx,
            commit_handle: tokio::sync::Mutex::new(Some(commit_handle)),
            closed: AtomicBool::new(false),
        })
    }

    fn lane_ctx(&self) -> LaneDriverCtx {
        LaneDriverCtx {
            repo_dir: self.repo_dir.clone(),
            cfg: self.cfg.clone(),
            scheduler: Arc::clone(&self.scheduler),
            seq_allocator: Arc::clone(&self.seq_allocator),
            next_vol_id: Arc::clone(&self.next_vol_id),
            commit_tx: self.commit_tx.clone(),
        }
    }

    #[inline]
    pub(crate) fn reserve_vol_id(&self) -> u64 {
        self.next_vol_id.fetch_add(1, Ordering::AcqRel)
    }

    async fn submit_put_blob(
        &self,
        id: ObjectId,
        payload: StagedPayload,
        actual_sha256: [u8; 32],
        source: WriteSource,
        replace_corrupt: bool,
    ) -> Result<(), StorageError> {
        let (tx, rx) = oneshot::channel();
        let (spawn_lane, pending_notify) = {
            let mut st = self.scheduler.lock();
            if self.closed.load(Ordering::Acquire) {
                return Err(StorageError::Cancelled);
            }
            st.pending.push_back(PendingPut {
                id,
                payload,
                actual_sha256,
                source,
                replace_corrupt,
                reply: tx,
            });
            let mut spawn_lane = None;
            if !st.draining_for_barrier && st.coalescing_drivers == 0 {
                let max_lanes = self.cfg.write_lanes.max(1);
                if let Some(idx) = st.idle_lanes.pop() {
                    st.active_drivers += 1;
                    spawn_lane = Some(idx);
                } else if st.lanes.len() < max_lanes {
                    let idx = st.lanes.len();
                    st.lanes
                        .push(Arc::new(parking_lot::Mutex::new(WriteLaneState::empty())));
                    st.active_drivers += 1;
                    spawn_lane = Some(idx);
                }
            }
            (spawn_lane, Arc::clone(&st.pending_notify))
        };
        pending_notify.notify_waiters();
        if let Some(lane_idx) = spawn_lane {
            let ctx = self.lane_ctx();
            tokio::spawn(async move {
                ctx.run_lane_driver(lane_idx).await;
            });
        }
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    pub fn stats_snapshot(&self) -> RepoStats {
        self.stats.read().clone()
    }

    pub fn list_packs(&self) -> Result<Vec<PackSummary>, StorageError> {
        self.index.list_packs()
    }

    pub fn get_pack(&self, vol_id: u64) -> Result<Option<PackSummary>, StorageError> {
        Ok(self
            .index
            .get_pack(vol_id)?
            .map(|p| p.to_summary(vol_id)))
    }

    pub fn head_blob(&self, id: &ObjectId) -> Result<u64, StorageError> {
        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            return self
                .index
                .get_lock_size(&digest)?
                .ok_or_else(|| StorageError::NotFound(format!("lock {}", hex::encode(digest))));
        }
        let loc = self
            .index
            .get_blob(id)?
            .ok_or_else(|| StorageError::NotFound(format!("blob {id:?}")))?;
        Ok(loc.payload_len)
    }

    pub fn list_blobs(&self, kind: ObjectKind) -> Result<Vec<BlobEntry>, StorageError> {
        self.index.list_blobs(kind)
    }

    pub fn list_blobs_in_pack(
        &self,
        vol_id: u64,
    ) -> Result<Vec<(ObjectKind, Option<[u8; 32]>, BlobLocation)>, StorageError> {
        self.index.list_blobs_in_pack(vol_id)
    }

    pub fn lock_count(&self) -> Result<usize, StorageError> {
        Ok(self.index.list_locks()?.len())
    }

    pub fn deletes_log_bytes(&self) -> u64 {
        fs::metadata(self.repo_dir.join("deletes.log"))
            .map(|m| m.len())
            .unwrap_or(0)
    }

    pub fn read_watermark(&self) -> Result<Watermark, StorageError> {
        self.index.get_watermark()
    }

    pub fn max_seq(&self) -> Result<u64, StorageError> {
        self.index.max_seq()
    }

    pub fn max_local_seq(&self) -> Result<u64, StorageError> {
        self.index.max_local_seq()
    }

    pub fn min_retained_delete_seq(&self) -> u64 {
        self.index.min_retained_delete_seq()
    }

    pub fn list_seq_since(
        &self,
        after_seq: u64,
        limit: usize,
        local_only: bool,
    ) -> Result<(u64, Vec<SeqEntry>), StorageError> {
        self.index.list_seq_since(after_seq, limit, local_only)
    }

    pub fn list_local_seq_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<(u64, Vec<SeqEntry>, bool), StorageError> {
        self.index.list_local_seq_since(after_seq, limit)
    }

    pub fn list_seq_since_for_peer(
        &self,
        requester_node_id: Option<[u8; 16]>,
        after_seq: u64,
        limit: usize,
    ) -> Result<(u64, u64, Vec<SeqEntry>, bool), StorageError> {
        self.index
            .list_seq_since_for_peer(requester_node_id, after_seq, limit)
    }

    pub fn list_kind_hashes(
        &self,
        kind: ObjectKind,
        after_hex: Option<&str>,
        limit: usize,
    ) -> Result<KindHashesPage, StorageError> {
        self.index.list_kind_hashes(kind, after_hex, limit)
    }

    /// Atomically looks up `id` in `index.redb` and opens (or gets cached) the pack `Arc<File>`
    /// under a short `io_lock.read()` guard, optionally pinning `vol_id` when `punch_hole` is on.
    async fn open_blob_for_read(
        &self,
        id: &ObjectId,
    ) -> Result<(BlobLocation, Arc<File>, Option<VolReadPin>), StorageError> {
        let io_guard = Arc::clone(&self.io_lock).read_owned().await;
        let loc = self
            .index
            .get_blob(id)?
            .ok_or_else(|| StorageError::NotFound(format!("blob {id:?}")))?;
        let pack_path = self.repo_dir.join("packs").join(pack_filename(loc.vol_id));
        let file = if let Some(cached) = self.fd_cache.get_cached(&pack_path) {
            cached
        } else {
            let fd_cache = Arc::clone(&self.fd_cache);
            tokio::task::spawn_blocking(move || fd_cache.open_or_get(&pack_path))
                .await
                .map_err(|e| StorageError::Other(format!("open_or_get panicked: {e}")))??
        };
        let pin = if self.cfg.punch_hole {
            Some(self.active_vol_pins.pin(loc.vol_id))
        } else {
            None
        };
        drop(io_guard);
        Ok((loc, file, pin))
    }

    /// Reads the SHA-256 digest of a live blob (reading the needle header for `config`).
    pub async fn read_blob_sha256(&self, id: &ObjectId) -> Result<[u8; 32], StorageError> {
        if let Some(d) = id.id {
            let _ = self.head_blob(id)?;
            return Ok(d);
        }
        let (loc, file, pin) = self.open_blob_for_read(id).await?;
        let expected_kind = id.kind;
        tokio::task::spawn_blocking(move || {
            let _pin = pin;
            let hdr_len = loc.pack_version.needle_header_len() as usize;
            let mut hbuf = [0u8; NEEDLE_HEADER_LEN_V2];
            pread_exact_into(&file, loc.needle_offset, &mut hbuf[..hdr_len])?;
            let hdr = NeedleHeader::decode_versioned(loc.pack_version, &hbuf[..hdr_len])
                .map_err(|e| StorageError::Corrupt(format!("corrupt needle header: {e}")))?;
            if hdr.kind != expected_kind || hdr.payload_len != loc.payload_len {
                return Err(StorageError::Corrupt(
                    "needle header metadata mismatch".to_string(),
                ));
            }
            Ok(hdr.sha256)
        })
        .await
        .map_err(|e| StorageError::Other(format!("read_blob_sha256 panicked: {e}")))?
    }

    pub async fn put_blob_bytes(&self, id: ObjectId, data: &[u8]) -> Result<(), StorageError> {
        let cursor = std::io::Cursor::new(data);
        self.put_blob_from_reader_with_source(
            id,
            Some(data.len() as u64),
            cursor,
            WriteSource::Local,
            false,
        )
        .await
    }

    pub async fn put_replicated_blob_bytes(
        &self,
        id: ObjectId,
        data: &[u8],
        source: WriteSource,
    ) -> Result<(), StorageError> {
        let cursor = std::io::Cursor::new(data);
        self.put_blob_from_reader_with_source(id, Some(data.len() as u64), cursor, source, false)
            .await
    }

    pub async fn put_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
    ) -> Result<(), StorageError> {
        self.put_blob_from_reader_with_source(id, expected_len, reader, WriteSource::Local, false)
            .await
    }

    pub async fn put_blob_from_reader_timed<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
    ) -> (Result<(), StorageError>, UploadTimings) {
        self.put_blob_from_reader_with_source_timed(
            id,
            expected_len,
            reader,
            WriteSource::Local,
            false,
        )
        .await
    }

    pub async fn put_replicated_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
        source: WriteSource,
    ) -> Result<(), StorageError> {
        self.put_blob_from_reader_with_source(id, expected_len, reader, source, false)
            .await
    }

    /// Replaces a corrupt or missing pack blob from a verified replicated payload,
    /// appending a fresh needle, tombstoning the corrupt offset, and evicting caches.
    pub async fn heal_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
        source: WriteSource,
    ) -> Result<(), StorageError> {
        if id.kind == ObjectKind::Locks {
            return Err(StorageError::InvalidInput(
                "heal_blob_from_reader does not support locks".to_string(),
            ));
        }
        self.put_blob_from_reader_with_source(id, expected_len, reader, source, true)
            .await?;
        self.flush().await?;
        self.fd_cache.invalidate_prefix(&self.repo_dir);
        if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
            cache.invalidate_repo(rk);
        }
        Ok(())
    }

    pub async fn heal_blob_bytes(
        &self,
        id: ObjectId,
        data: &[u8],
        source: WriteSource,
    ) -> Result<(), StorageError> {
        let cursor = std::io::Cursor::new(data);
        self.heal_blob_from_reader(id, Some(data.len() as u64), cursor, source)
            .await
    }

    /// Starts an incremental single-pass upload stage (in RAM up to `stage_mem_limit`, then `tmp/`).
    pub fn begin_upload_stage(&self, expected_len: Option<u64>) -> UploadStager {
        UploadStager::new(
            self.repo_dir.clone(),
            self.cfg.stage_mem_limit,
            self.cfg.max_upload_size,
            expected_len,
        )
    }

    /// Commits an already-staged replicated non-lock blob without re-reading or re-hashing.
    pub async fn commit_staged_replicated_blob(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        staged: StagedUpload,
        replace_corrupt: bool,
        source: WriteSource,
    ) -> Result<(), StorageError> {
        if id.kind == ObjectKind::Locks {
            return Err(StorageError::InvalidInput(
                "commit_staged_replicated_blob does not support locks".to_string(),
            ));
        }
        self.commit_staged_non_lock_blob(id, expected_len, staged, source, replace_corrupt)
            .await?;
        if replace_corrupt {
            self.flush().await?;
            self.fd_cache.invalidate_prefix(&self.repo_dir);
            if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
                cache.invalidate_repo(rk);
            }
        }
        Ok(())
    }

    async fn commit_staged_non_lock_blob(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        staged: StagedUpload,
        source: WriteSource,
        replace_corrupt: bool,
    ) -> Result<(), StorageError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Cancelled);
        }
        if let Some(len) = expected_len
            && len > self.cfg.max_upload_size
        {
            return Err(StorageError::PayloadTooLarge(len));
        }
        if let Some(expected) = id.id
            && staged.sha256() != expected
        {
            return Err(StorageError::ChecksumMismatch);
        }
        if let Some(len) = expected_len
            && staged.len() != len
        {
            return Err(StorageError::InvalidInput(format!(
                "Content-Length {len} does not match read body length {}",
                staged.len()
            )));
        }

        let _key_guard = self.in_flight_keys.acquire(id.to_db_key()).await;
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Cancelled);
        }
        if !replace_corrupt && id.kind.is_immutable() && self.index.get_blob(&id)?.is_some() {
            return Err(StorageError::AlreadyExists(format!("{id:?}")));
        }

        let actual_sha = staged.sha256();
        self.submit_put_blob(id, staged.payload, actual_sha, source, replace_corrupt)
            .await
    }

    async fn put_blob_from_reader_with_source<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
        source: WriteSource,
        replace_corrupt: bool,
    ) -> Result<(), StorageError> {
        self.put_blob_from_reader_with_source_timed(id, expected_len, reader, source, replace_corrupt)
            .await
            .0
    }

    async fn put_blob_from_reader_with_source_timed<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        mut reader: R,
        source: WriteSource,
        replace_corrupt: bool,
    ) -> (Result<(), StorageError>, UploadTimings) {
        if self.closed.load(Ordering::Acquire) {
            return (Err(StorageError::Cancelled), UploadTimings::default());
        }
        if let Some(len) = expected_len
            && len > self.cfg.max_upload_size
        {
            return (Err(StorageError::PayloadTooLarge(len)), UploadTimings::default());
        }

        if id.kind == ObjectKind::Locks {
            let digest = match id.id {
                Some(d) => d,
                None => {
                    return (
                        Err(StorageError::InvalidInput("lock missing SHA-256 id".to_string())),
                        UploadTimings::default(),
                    );
                }
            };
            match self.index.get_lock_size(&digest) {
                Ok(Some(_)) => {
                    return (
                        Err(StorageError::AlreadyExists(format!(
                            "lock {}",
                            hex::encode(digest)
                        ))),
                        UploadTimings::default(),
                    );
                }
                Ok(None) => {}
                Err(e) => return (Err(e), UploadTimings::default()),
            }
            let t_read = Instant::now();
            let staged = match self.stage_upload(&mut reader, expected_len).await {
                Ok(s) => s,
                Err(e) => {
                    return (
                        Err(e),
                        UploadTimings {
                            body_read: t_read.elapsed(),
                            storage: Duration::ZERO,
                        },
                    );
                }
            };
            let body_read = t_read.elapsed();
            if staged.sha256() != digest {
                return (
                    Err(StorageError::ChecksumMismatch),
                    UploadTimings {
                        body_read,
                        storage: Duration::ZERO,
                    },
                );
            }
            let t_store = Instant::now();
            let data = match staged.payload {
                StagedPayload::Mem(v) => v,
                StagedPayload::File { guard, .. } => match fs::read(guard.path()) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            Err(StorageError::Io(e)),
                            UploadTimings {
                                body_read,
                                storage: t_store.elapsed(),
                            },
                        );
                    }
                },
            };
            let (tx, rx) = oneshot::channel();
            if self
                .commit_tx
                .send(CommitCmd::PutLock {
                    id: digest,
                    data,
                    reply: tx,
                })
                .is_err()
            {
                return (
                    Err(StorageError::Cancelled),
                    UploadTimings {
                        body_read,
                        storage: t_store.elapsed(),
                    },
                );
            }
            let res = rx.await.map_err(|_| StorageError::Cancelled).and_then(|r| r);
            return (
                res,
                UploadTimings {
                    body_read,
                    storage: t_store.elapsed(),
                },
            );
        }

        if !replace_corrupt && id.kind.is_immutable() {
            match self.index.get_blob(&id) {
                Ok(Some(_)) => {
                    return (
                        Err(StorageError::AlreadyExists(format!("{id:?}"))),
                        UploadTimings::default(),
                    );
                }
                Ok(None) => {}
                Err(e) => return (Err(e), UploadTimings::default()),
            }
        }

        let t_read = Instant::now();
        let staged = match self.stage_upload(&mut reader, expected_len).await {
            Ok(s) => s,
            Err(e) => {
                return (
                    Err(e),
                    UploadTimings {
                        body_read: t_read.elapsed(),
                        storage: Duration::ZERO,
                    },
                );
            }
        };
        let body_read = t_read.elapsed();

        let t_store = Instant::now();
        let res = self
            .commit_staged_non_lock_blob(id, expected_len, staged, source, replace_corrupt)
            .await;
        let storage = t_store.elapsed();
        (res, UploadTimings { body_read, storage })
    }

    async fn stage_upload<R: AsyncRead + Unpin>(
        &self,
        reader: &mut R,
        expected_len: Option<u64>,
    ) -> Result<StagedUpload, StorageError> {
        let mut stager = self.begin_upload_stage(expected_len);
        let mut buf = vec![0u8; IO_BUF_BYTES];

        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stager.write_chunk(&buf[..n]).await?;
        }

        stager.finish().await
    }

    pub async fn read_blob_range(
        &self,
        id: &ObjectId,
        start: u64,
        len: u64,
    ) -> Result<Bytes, StorageError> {
        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            let data = self
                .index
                .get_lock(&digest)?
                .ok_or_else(|| StorageError::NotFound(format!("lock {}", hex::encode(digest))))?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| StorageError::InvalidInput("range overflow".to_string()))?;
            if end > data.len() as u64 {
                return Err(StorageError::InvalidInput("range out of bounds".to_string()));
            }
            return Ok(Bytes::copy_from_slice(
                &data[start as usize..end as usize],
            ));
        }

        // Fast lock-free S3-FIFO cache probe before touching pack FDs or io_lock.
        let mut probed_cache_key: Option<CacheKey> = None;
        if len > 0
            && len <= CACHE_MAX_RANGE_BYTES
            && let Some((c, rk)) = self.cache.as_ref().zip(self.repo_key.as_ref())
            && let Some(loc_fast) = self.index.get_blob(id)?
        {
            let end = start
                .checked_add(len)
                .ok_or_else(|| StorageError::InvalidInput("range overflow".to_string()))?;
            if end > loc_fast.payload_len {
                return Err(StorageError::InvalidInput("range out of bounds".to_string()));
            }
            let abs_offset = loc_fast
                .needle_offset
                .checked_add(loc_fast.pack_version.needle_header_len())
                .and_then(|x| x.checked_add(start))
                .ok_or_else(|| StorageError::InvalidInput("offset overflow".to_string()))?;
            let key = CacheKey::local_slice(Arc::clone(rk), loc_fast.vol_id, abs_offset, len as u32);
            if let Some((cached, _)) = c.get(&key) {
                return Ok(cached);
            }
            probed_cache_key = Some(key);
        }

        let (loc, file, pin) = self.open_blob_for_read(id).await?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| StorageError::InvalidInput("range overflow".to_string()))?;
        if end > loc.payload_len {
            return Err(StorageError::InvalidInput("range out of bounds".to_string()));
        }
        if len == 0 {
            return Ok(Bytes::new());
        }
        let target = usize::try_from(len)
            .map_err(|_| StorageError::InvalidInput("read_blob_range length too large".to_string()))?;
        let hdr_len = loc.pack_version.needle_header_len() as usize;
        let abs_offset = loc
            .needle_offset
            .checked_add(hdr_len as u64)
            .and_then(|x| x.checked_add(start))
            .ok_or_else(|| StorageError::InvalidInput("offset overflow".to_string()))?;
        let cache_key = if len <= CACHE_MAX_RANGE_BYTES {
            self.cache.as_ref().zip(self.repo_key.as_ref()).map(|(c, rk)| {
                (
                    Arc::clone(c),
                    CacheKey::local_slice(Arc::clone(rk), loc.vol_id, abs_offset, target as u32),
                )
            })
        } else {
            None
        };
        if let Some((cache, key)) = &cache_key
            && probed_cache_key.as_ref() != Some(key)
            && let Some((cached, _)) = cache.get(key)
        {
            return Ok(cached);
        }

        let full_verified_read = start == 0 && len == loc.payload_len;
        let expected_kind = id.kind;
        let expected_id = id.id;
        let expected_len = loc.payload_len;
        let needle_offset = loc.needle_offset;
        let pack_version = loc.pack_version;

        let bytes = tokio::task::spawn_blocking(move || {
            let _pin = pin;
            if full_verified_read {
                let total = hdr_len
                    .checked_add(target)
                    .ok_or_else(|| StorageError::InvalidInput("read length overflow".to_string()))?;
                let raw = pread_exact(&file, needle_offset, total)?;
                let hdr = NeedleHeader::decode_versioned(pack_version, &raw[..hdr_len]).map_err(|e| {
                    StorageError::Corrupt(format!("corrupt needle header: {e}"))
                })?;
                if hdr.kind != expected_kind || hdr.payload_len != expected_len {
                    return Err(StorageError::Corrupt(
                        "needle header metadata mismatch".to_string(),
                    ));
                }
                if let Some(exp) = expected_id
                    && hdr.sha256 != exp
                {
                    return Err(StorageError::Corrupt(
                        "needle header sha256 mismatch".to_string(),
                    ));
                }
                let payload = raw.slice(hdr_len..);
                let actual = sha256_bytes(&payload);
                if actual != hdr.sha256 {
                    return Err(StorageError::Corrupt(
                        "needle payload sha256 mismatch".to_string(),
                    ));
                }
                Ok::<Bytes, StorageError>(payload)
            } else {
                let bytes = pread_exact(&file, abs_offset, target)?;
                Ok::<Bytes, StorageError>(bytes)
            }
        })
        .await
        .map_err(|e| StorageError::Other(format!("pread task panicked: {e}")))??;

        if let Some((cache, key)) = cache_key {
            cache.insert(key, bytes.clone());
        }
        Ok(bytes)
    }

    pub async fn stream_blob_range(
        &self,
        id: &ObjectId,
        start: u64,
        len: u64,
    ) -> Result<mpsc::Receiver<Result<Bytes, StorageError>>, StorageError> {
        if id.kind == ObjectKind::Locks || len <= CACHE_MAX_RANGE_BYTES {
            let data = self.read_blob_range(id, start, len).await?;
            let (tx, rx) = mpsc::channel(2);
            if !data.is_empty() {
                let _ = tx.send(Ok(data)).await;
            }
            return Ok(rx);
        }

        let (loc, file, pin) = self.open_blob_for_read(id).await?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| StorageError::InvalidInput("range overflow".to_string()))?;
        if end > loc.payload_len {
            return Err(StorageError::InvalidInput("range out of bounds".to_string()));
        }

        let hdr_len = loc.pack_version.needle_header_len() as usize;
        let abs_start = loc
            .needle_offset
            .checked_add(hdr_len as u64)
            .and_then(|x| x.checked_add(start))
            .ok_or_else(|| StorageError::InvalidInput("offset overflow".to_string()))?;
        let validate_hdr = start == 0;
        let expected_kind = id.kind;
        let expected_id = id.id;
        let expected_len = loc.payload_len;
        let needle_offset = loc.needle_offset;
        let pack_version = loc.pack_version;
        let first_len = len.min(IO_BUF_BYTES as u64) as usize;

        // Read/validate header and first chunk synchronously BEFORE returning Ok(rx) so missing/
        // corrupt pack files can be transparently healed before HTTP response headers are committed.
        let file_first = Arc::clone(&file);
        let first_chunk = tokio::task::spawn_blocking(move || -> Result<Bytes, StorageError> {
            if validate_hdr {
                let mut hbuf = [0u8; NEEDLE_HEADER_LEN_V2];
                pread_exact_into(&file_first, needle_offset, &mut hbuf[..hdr_len])?;
                let hdr = NeedleHeader::decode_versioned(pack_version, &hbuf[..hdr_len]).map_err(|e| {
                    StorageError::Corrupt(format!("corrupt needle header: {e}"))
                })?;
                if hdr.kind != expected_kind || hdr.payload_len != expected_len {
                    return Err(StorageError::Corrupt(
                        "needle header metadata mismatch".to_string(),
                    ));
                }
                if let Some(exp) = expected_id
                    && hdr.sha256 != exp
                {
                    return Err(StorageError::Corrupt(
                        "needle header sha256 mismatch".to_string(),
                    ));
                }
            }
            let chunk = pread_exact(&file_first, abs_start, first_len)?;
            Ok(chunk)
        })
        .await
        .map_err(|e| StorageError::Other(format!("stream pread init panicked: {e}")))??;

        let (tx, rx) = mpsc::channel(8);
        if tx.send(Ok(first_chunk)).await.is_err() {
            return Ok(rx);
        }

        let rem_total = len.saturating_sub(first_len as u64);
        if rem_total == 0 {
            if len >= 1024 * 1024 {
                let f = Arc::clone(&file);
                tokio::task::spawn_blocking(move || {
                    let _pin = pin;
                    advise_dontneed_range(&f, abs_start, len);
                });
            }
            return Ok(rx);
        }

        let rem_start = abs_start + first_len as u64;
        let read_sem = Arc::clone(&self.read_io_sem);

        tokio::spawn(async move {
            let _pin = pin;
            let mut cur = rem_start;
            let mut rem = rem_total;
            while rem > 0 {
                let chunk = rem.min(STREAM_CHUNK_BYTES as u64) as usize;
                let is_last = rem == chunk as u64;
                let Ok(permit) = Arc::clone(&read_sem).acquire_owned().await else {
                    return;
                };
                let f = Arc::clone(&file);
                let read_res = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let out = pread_exact(&f, cur, chunk);
                    if out.is_ok() && is_last && len >= 1024 * 1024 {
                        advise_dontneed_range(&f, abs_start, len);
                    }
                    out
                })
                .await;
                let bytes = match read_res {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        let _ = tx.send(Err(StorageError::Io(e))).await;
                        return;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(StorageError::Other(format!(
                                "stream pread panicked: {e}"
                            ))))
                            .await;
                        return;
                    }
                };
                if tx.send(Ok(bytes)).await.is_err() {
                    return;
                }
                cur += chunk as u64;
                rem -= chunk as u64;
            }
        });

        Ok(rx)
    }

    /// Streams an entire non-lock blob directly from pack storage without populating `S3FifoCache`
    /// or re-hashing payload bytes, validating the `NeedleHeader` up front.
    pub async fn stream_blob_uncached(
        &self,
        id: &ObjectId,
    ) -> Result<(u64, Bytes, Option<mpsc::Receiver<Result<Bytes, StorageError>>>), StorageError> {
        if id.kind == ObjectKind::Locks {
            return Err(StorageError::InvalidInput(
                "stream_blob_uncached does not support locks".to_string(),
            ));
        }

        let (loc, file, pin) = self.open_blob_for_read(id).await?;
        let first_len = loc.payload_len.min(IO_BUF_BYTES as u64) as usize;
        let expected_kind = id.kind;
        let expected_id = id.id;
        let expected_len = loc.payload_len;
        let needle_offset = loc.needle_offset;

        let hdr_len = loc.pack_version.needle_header_len() as usize;
        let pack_version = loc.pack_version;
        let file_first = Arc::clone(&file);
        let first_chunk = tokio::task::spawn_blocking(move || -> Result<Bytes, StorageError> {
            let total = hdr_len
                .checked_add(first_len)
                .ok_or_else(|| StorageError::InvalidInput("read length overflow".to_string()))?;
            let raw = pread_exact(&file_first, needle_offset, total)?;
            let hdr = NeedleHeader::decode_versioned(pack_version, &raw[..hdr_len])
                .map_err(|e| StorageError::Corrupt(format!("corrupt needle header: {e}")))?;
            if hdr.kind != expected_kind || hdr.payload_len != expected_len {
                return Err(StorageError::Corrupt(
                    "needle header metadata mismatch".to_string(),
                ));
            }
            if let Some(exp) = expected_id
                && hdr.sha256 != exp
            {
                return Err(StorageError::Corrupt(
                    "needle header sha256 mismatch".to_string(),
                ));
            }
            if first_len == 0 {
                Ok(Bytes::new())
            } else {
                Ok(raw.slice(hdr_len..))
            }
        })
        .await
        .map_err(|e| StorageError::Other(format!("stream_blob_uncached init panicked: {e}")))??;

        let rem_total = loc.payload_len.saturating_sub(first_len as u64);
        if rem_total == 0 {
            return Ok((loc.payload_len, first_chunk, None));
        }

        let abs_payload_start = loc
            .needle_offset
            .checked_add(hdr_len as u64)
            .ok_or_else(|| StorageError::InvalidInput("offset overflow".to_string()))?;
        let rem_start = abs_payload_start
            .checked_add(first_len as u64)
            .ok_or_else(|| StorageError::InvalidInput("offset overflow".to_string()))?;
        let (tx, rx) = mpsc::channel(8);
        let read_sem = Arc::clone(&self.read_io_sem);

        tokio::spawn(async move {
            let _pin = pin;
            let mut cur = rem_start;
            let mut rem = rem_total;
            while rem > 0 {
                let chunk = rem.min(STREAM_CHUNK_BYTES as u64) as usize;
                let is_last = rem == chunk as u64;
                let Ok(permit) = Arc::clone(&read_sem).acquire_owned().await else {
                    return;
                };
                let f = Arc::clone(&file);
                let read_res = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let out = pread_exact(&f, cur, chunk);
                    if out.is_ok() && is_last && expected_len >= 1024 * 1024 {
                        advise_dontneed_range(&f, abs_payload_start, expected_len);
                    }
                    out
                })
                .await;
                let bytes = match read_res {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        let _ = tx.send(Err(StorageError::Io(e))).await;
                        return;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(StorageError::Other(format!(
                                "stream_blob_uncached pread panicked: {e}"
                            ))))
                            .await;
                        return;
                    }
                };
                if tx.send(Ok(bytes)).await.is_err() {
                    return;
                }
                cur += chunk as u64;
                rem -= chunk as u64;
            }
        });

        Ok((loc.payload_len, first_chunk, Some(rx)))
    }

    pub async fn delete_blob(&self, id: &ObjectId) -> Result<u64, StorageError> {
        self.delete_blob_with_source(id, WriteSource::Local).await
    }

    pub async fn delete_blob_with_source(
        &self,
        id: &ObjectId,
        source: WriteSource,
    ) -> Result<u64, StorageError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Cancelled);
        }
        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            let (tx, rx) = oneshot::channel();
            self.commit_tx
                .send(CommitCmd::DeleteLock {
                    id: digest,
                    reply: tx,
                })
                .map_err(|_| StorageError::Cancelled)?;
            rx.await.map_err(|_| StorageError::Cancelled)??;
            return Ok(0);
        }

        let _key_guard = self.in_flight_keys.acquire(id.to_db_key()).await;
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Cancelled);
        }
        let (tx, rx) = oneshot::channel();
        self.commit_tx
            .send(CommitCmd::DeleteBlob {
                id: *id,
                source,
                reply: tx,
            })
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    pub(crate) async fn seal_if_dirty(&self) -> Result<Option<u64>, StorageError> {
        let _barrier = BarrierGuard::acquire(self).await;
        let lanes: Vec<Arc<parking_lot::Mutex<WriteLaneState>>> =
            self.scheduler.lock().lanes.clone();
        let packs_dir = self.repo_dir.join("packs");
        let sealed_packs = tokio::task::spawn_blocking(move || -> Result<Vec<SealedPackInfo>, StorageError> {
            let mut sealed = Vec::new();
            for lane_arc in lanes {
                let mut lane = lane_arc.lock();
                if let Some(info) = seal_lane_sync(&mut lane, &packs_dir)? {
                    sealed.push(info);
                }
            }
            Ok(sealed)
        })
        .await
        .map_err(|e| StorageError::Other(format!("seal_if_dirty panicked: {e}")))??;

        let highest = sealed_packs.iter().map(|s| s.vol_id).max();
        if sealed_packs.is_empty() {
            return Ok(None);
        }
        let (tx, rx) = oneshot::channel();
        self.commit_tx
            .send(CommitCmd::PacksSealed {
                sealed_packs,
                reply: tx,
            })
            .map_err(|_| StorageError::Cancelled)?;
        let res = rx.await.map_err(|_| StorageError::Cancelled)??;
        Ok(res.or(highest))
    }

    pub async fn flush(&self) -> Result<(), StorageError> {
        let _barrier = BarrierGuard::acquire(self).await;
        let lanes: Vec<Arc<parking_lot::Mutex<WriteLaneState>>> =
            self.scheduler.lock().lanes.clone();
        let unsealed_updates =
            tokio::task::spawn_blocking(move || -> Result<Vec<UnsealedPackBytes>, StorageError> {
                let mut updates = Vec::new();
                for lane_arc in lanes {
                    let mut lane = lane_arc.lock();
                    if lane.vol_id != 0 && lane.dirty_sync {
                        let meta_opt = if let Some(ref f) = lane.file {
                            let t = Instant::now();
                            f.sync_data()?;
                            crate::telemetry::record_writer_fdatasync(t.elapsed());
                            f.metadata().ok()
                        } else {
                            None
                        };
                        lane.dirty_sync = false;
                        if let Some(meta) = meta_opt {
                            updates.push(UnsealedPackBytes {
                                vol_id: lane.vol_id,
                                apparent_bytes: meta.len(),
                                allocated_bytes: file_allocated_bytes(&meta),
                            });
                        }
                    }
                }
                Ok(updates)
            })
            .await
            .map_err(|e| StorageError::Other(format!("flush lanes panicked: {e}")))??;

        let (tx, rx) = oneshot::channel();
        self.commit_tx
            .send(CommitCmd::FlushNow {
                unsealed_updates,
                reply: tx,
            })
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    pub async fn compact_deletes_log(&self, min_bytes: u64) -> Result<bool, StorageError> {
        let (tx, rx) = oneshot::channel();
        self.commit_tx
            .send(CommitCmd::CompactDeletesLog {
                min_bytes,
                reply: tx,
            })
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    /// Rebuilds `index.redb` cleanly from disk packs and `deletes.log` while preserving locks.
    pub async fn reindex(&self) -> Result<RebuildOutcome, StorageError> {
        let _compact_guard = self.compact_lock.lock().await;
        let _barrier = BarrierGuard::acquire(self).await;

        {
            let mut st = self.scheduler.lock();
            for lane_arc in st.lanes.drain(..) {
                let mut lane = lane_arc.lock();
                *lane = WriteLaneState::empty();
            }
            st.idle_lanes.clear();
        }

        let (tx, rx) = oneshot::channel();
        self.commit_tx
            .send(CommitCmd::Reindex {
                preserve_locks: true,
                reply: tx,
            })
            .map_err(|_| StorageError::Cancelled)?;
        let outcome = rx.await.map_err(|_| StorageError::Cancelled)??;

        self.seq_allocator.reset_next_seq(outcome.watermark.next_seq);
        self.next_vol_id
            .store(outcome.max_vol_id.saturating_add(1).max(1), Ordering::Release);

        if outcome.watermark.active_vol_id != 0 {
            let p = self
                .repo_dir
                .join("packs")
                .join(pack_filename(outcome.watermark.active_vol_id));
            let f = tokio::task::spawn_blocking(move || OpenOptions::new().read(true).write(true).open(p))
                .await
                .map_err(|e| StorageError::Other(format!("reindex lane open panicked: {e}")))??;
            let mut st = self.scheduler.lock();
            st.lanes.push(Arc::new(parking_lot::Mutex::new(WriteLaneState {
                vol_id: outcome.watermark.active_vol_id,
                file: Some(f),
                offset: outcome.watermark.active_vol_offset,
                toc: None,
                dirty_sync: false,
            })));
            st.idle_lanes.push(0);
        }

        Ok(outcome)
    }

    /// Non-blocking incremental compaction: copies live verified needles to `tmp/compact-*.mrpk`
    /// without stalling concurrent `POST`/`GET`/`DELETE`, then commits an atomic swap in `CommitActor`.
    pub async fn compact(
        &self,
        opts: CompactOptions,
        cancel: CancellationToken,
        mut progress: Option<Box<dyn FnMut(CompactProgress) + Send>>,
    ) -> Result<CompactReport, StorageError> {
        let _compact_guard = self.compact_lock.lock().await;
        if cancel.is_cancelled() {
            return Err(StorageError::Cancelled);
        }

        self.stats.write().compaction_in_progress = true;
        let _flag_guard = CompactionFlagGuard {
            stats: Arc::clone(&self.stats),
        };

        if opts.seal_active_if_dirty {
            let _ = self.seal_if_dirty().await?;
        }

        let all_packs = self.index.list_packs()?;
        let mut dead_vol_ids = Vec::new();
        let mut compact_candidates: Vec<PackSummary> = Vec::new();

        for p in all_packs {
            if !p.sealed {
                continue;
            }
            if let Some(target) = opts.target_vol_id {
                if p.vol_id == target {
                    if p.live_blobs == 0 {
                        dead_vol_ids.push(p.vol_id);
                    } else {
                        compact_candidates.push(p);
                    }
                }
                continue;
            }
            if p.live_blobs == 0 {
                dead_vol_ids.push(p.vol_id);
            } else {
                let ratio = if p.apparent_bytes > 0 {
                    p.reclaimable_bytes as f64 / p.apparent_bytes as f64
                } else {
                    0.0
                };
                if p.reclaimable_bytes >= opts.min_reclaimable_bytes
                    && ratio >= opts.dead_ratio_threshold
                {
                    compact_candidates.push(p);
                }
            }
        }

        let mut report = CompactReport::default();

        if !dead_vol_ids.is_empty() {
            let (tx, rx) = oneshot::channel();
            self.commit_tx
                .send(CommitCmd::DropEmptySealedPacks {
                    vol_ids: dead_vol_ids,
                    reply: tx,
                })
                .map_err(|_| StorageError::Cancelled)?;
            let (unlinked, reclaimed) = rx.await.map_err(|_| StorageError::Cancelled)??;
            report.packs_unlinked += unlinked;
            report.reclaimed_bytes += reclaimed;
        }

        if compact_candidates.is_empty() {
            return Ok(report);
        }

        let total_packs = compact_candidates.len() as u64;
        let total_bytes: u64 = compact_candidates.iter().map(|p| p.live_bytes).sum();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut bytes_done = 0u64;
        let mut needles_done = 0u64;

        for (idx, pack) in compact_candidates.into_iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(StorageError::Cancelled);
            }

            let src_path = self.repo_dir.join("packs").join(pack_filename(pack.vol_id));
            let io_guard = Arc::clone(&self.io_lock).read_owned().await;
            let entries = self.index.list_blobs_in_pack(pack.vol_id)?;
            if entries.is_empty() {
                drop(io_guard);
                if self.index.get_pack(pack.vol_id)?.is_some() {
                    let (tx, rx) = oneshot::channel();
                    self.commit_tx
                        .send(CommitCmd::DropEmptySealedPacks {
                            vol_ids: vec![pack.vol_id],
                            reply: tx,
                        })
                        .map_err(|_| StorageError::Cancelled)?;
                    let (unlinked, reclaimed) = rx.await.map_err(|_| StorageError::Cancelled)??;
                    report.packs_unlinked += unlinked;
                    report.reclaimed_bytes += reclaimed;
                }
                continue;
            }
            let src_file_res = if let Some(f) = self.fd_cache.get_cached(&src_path) {
                Ok(f)
            } else {
                let fd_cache = Arc::clone(&self.fd_cache);
                let p = src_path.clone();
                tokio::task::spawn_blocking(move || fd_cache.open_or_get(&p))
                    .await
                    .map_err(|e| StorageError::Other(format!("compact open_or_get panicked: {e}")))?
            };
            let src_file = match src_file_res {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    drop(io_guard);
                    continue;
                }
                Err(e) => return Err(StorageError::Io(e)),
            };
            let pin = if self.cfg.punch_hole {
                Some(self.active_vol_pins.pin(pack.vol_id))
            } else {
                None
            };
            drop(io_guard);

            let new_vol_id = self.reserve_vol_id();

            let tmp_dir = self.repo_dir.join("tmp");
            fs::create_dir_all(&tmp_dir)?;
            let tmp_path = tmp_dir.join(format!("compact-{new_vol_id:016x}.mrpk"));
            let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

            let cancel_copy = cancel.clone();
            let pack_vol_id = pack.vol_id;
            let pack_apparent = pack.apparent_bytes;

            // Single-pass verified copy into `tmp_path` without holding writer_actor or io_lock!
            let copy_res = tokio::task::spawn_blocking(move || -> Result<CopyPackOutcome, StorageError> {
                let _pin = pin;
                let mut out_file = BufWriter::with_capacity(
                    IO_BUF_BYTES,
                    OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .read(true)
                        .write(true)
                        .open(&tmp_path)?,
                );
                out_file.write_all(&PackFileHeader::new_v2(new_vol_id).encode())?;
                let mut write_off = PACK_FILE_HEADER_LEN as u64;

                let mut toc = Vec::new();
                let mut copied = Vec::new();
                let mut damaged = 0u64;
                let mut duplicates = 0u64;
                let mut copied_bytes = 0u64;
                let mut scratch = vec![0u8; IO_BUF_BYTES];

                for (kind, digest_opt, loc) in entries {
                    if cancel_copy.is_cancelled() {
                        return Err(StorageError::Cancelled);
                    }
                    let key = make_blob_key(
                        kind,
                        if kind == ObjectKind::Config { 0 } else { 32 },
                        &digest_opt.unwrap_or([0u8; 32]),
                    );
                    if seen.contains(&key) {
                        duplicates += 1;
                        continue;
                    }

                    let src_hdr_len = loc.pack_version.needle_header_len() as usize;
                    let mut hbuf = [0u8; NEEDLE_HEADER_LEN_V2];
                    if let Err(e) =
                        pread_exact_into(&src_file, loc.needle_offset, &mut hbuf[..src_hdr_len])
                    {
                        tracing::error!(vol_id = pack_vol_id, offset = loc.needle_offset, error = %e, "compact: unreadable needle header, dropping");
                        damaged += 1;
                        continue;
                    }
                    let Ok(hdr) = NeedleHeader::decode_versioned(loc.pack_version, &hbuf[..src_hdr_len])
                    else {
                        tracing::error!(vol_id = pack_vol_id, offset = loc.needle_offset, "compact: corrupt needle header, dropping");
                        damaged += 1;
                        continue;
                    };
                    if hdr.kind != kind || hdr.payload_len != loc.payload_len {
                        tracing::error!(vol_id = pack_vol_id, offset = loc.needle_offset, "compact: needle metadata mismatch, dropping");
                        damaged += 1;
                        continue;
                    }
                    if let Some(expected_id) = digest_opt
                        && hdr.sha256 != expected_id
                    {
                        tracing::error!(vol_id = pack_vol_id, offset = loc.needle_offset, "compact: header SHA-256 != key digest, dropping");
                        damaged += 1;
                        continue;
                    }

                    let header_pos = write_off;
                    let new_nh = NeedleHeader::new_with_source(
                        kind,
                        loc.seq,
                        hdr.payload_len,
                        hdr.sha256,
                        hdr.source_node_id,
                    )?;
                    out_file.write_all(&new_nh.encode_v2()?)?;

                    let mut hasher = Sha256Hasher::new();
                    let mut rem = hdr.payload_len;
                    let mut cur = loc.needle_offset + src_hdr_len as u64;
                    let mut read_ok = true;
                    while rem > 0 {
                        let chunk = rem.min(scratch.len() as u64) as usize;
                        if let Err(e) = pread_exact_into(&src_file, cur, &mut scratch[..chunk]) {
                            tracing::error!(vol_id = pack_vol_id, offset = loc.needle_offset, error = %e, "compact: unreadable payload, dropping");
                            read_ok = false;
                            break;
                        }
                        hasher.update(&scratch[..chunk]);
                        out_file.write_all(&scratch[..chunk])?;
                        cur += chunk as u64;
                        rem -= chunk as u64;
                    }
                    let actual_sha = hasher.finalize();
                    if !read_ok || actual_sha != hdr.sha256 {
                        if read_ok {
                            tracing::error!(vol_id = pack_vol_id, offset = loc.needle_offset, "compact: payload SHA-256 mismatch, dropping damaged needle without marking seen");
                        }
                        out_file.flush()?;
                        out_file.get_mut().set_len(header_pos)?;
                        out_file.seek(SeekFrom::Start(header_pos))?;
                        damaged += 1;
                        continue;
                    }

                    // Verified healthy: mark `seen` and record copied entry.
                    seen.insert(key.clone());
                    toc.push(TocEntry {
                        needle_offset: header_pos,
                        payload_len: hdr.payload_len,
                        seq: loc.seq,
                        kind,
                        id_len: new_nh.id_len,
                        sha256: actual_sha,
                        source_node_id: hdr.source_node_id,
                    });
                    copied.push(CopiedNeedle {
                        key,
                        new_offset: header_pos,
                        old_vol_id: pack_vol_id,
                        old_offset: loc.needle_offset,
                        payload_len: hdr.payload_len,
                        seq: loc.seq,
                    });
                    write_off = header_pos + NEEDLE_HEADER_LEN_V2 as u64 + hdr.payload_len;
                    copied_bytes += hdr.payload_len;
                }

                advise_dontneed_range(&src_file, 0, pack_apparent);

                if copied.is_empty() {
                    return Ok(CopyPackOutcome {
                        seen,
                        copied,
                        apparent_bytes: 0,
                        allocated_bytes: 0,
                        damaged,
                        duplicates,
                        copied_bytes: 0,
                    });
                }

                let inner_file = out_file
                    .into_inner()
                    .map_err(|e| StorageError::Io(e.into_error()))?;
                write_pack_toc_and_footer_versioned(&inner_file, PackVersion::V2, write_off, toc)?;
                inner_file.sync_data()?;
                let meta = inner_file.metadata()?;
                Ok(CopyPackOutcome {
                    seen,
                    copied,
                    apparent_bytes: meta.len(),
                    allocated_bytes: file_allocated_bytes(&meta),
                    damaged,
                    duplicates,
                    copied_bytes,
                })
            })
            .await
            .map_err(|e| StorageError::Other(format!("compact copy task panicked: {e}")))??;

            seen = copy_res.seen;
            report.damaged_dropped += copy_res.damaged;
            report.duplicates_dropped += copy_res.duplicates;
            report.needles_copied += copy_res.copied.len() as u64;
            bytes_done += copy_res.copied_bytes;
            needles_done += copy_res.copied.len() as u64;

            if copy_res.copied.is_empty() {
                drop(tmp_guard);
                let (tx, rx) = oneshot::channel();
                self.commit_tx
                    .send(CommitCmd::DropEmptySealedPacks {
                        vol_ids: vec![pack.vol_id],
                        reply: tx,
                    })
                    .map_err(|_| StorageError::Cancelled)?;
                let (unlinked, reclaimed) = rx.await.map_err(|_| StorageError::Cancelled)??;
                report.packs_unlinked += unlinked;
                report.reclaimed_bytes += reclaimed;
            } else {
                let final_tmp = tmp_guard.disarm().expect("armed guard");
                let (tx, rx) = oneshot::channel();
                self.commit_tx
                    .send(CommitCmd::CompactSwap {
                        old_vol_ids: vec![pack.vol_id],
                        new_vol_id,
                        tmp_path: final_tmp,
                        copied: copy_res.copied,
                        apparent_bytes: copy_res.apparent_bytes,
                        allocated_bytes: copy_res.allocated_bytes,
                        reply: tx,
                    })
                    .map_err(|_| StorageError::Cancelled)?;
                let reclaimed = rx.await.map_err(|_| StorageError::Cancelled)??;
                report.packs_compacted += 1;
                report.reclaimed_bytes += reclaimed;
            }

            if let Some(cb) = progress.as_mut() {
                cb(CompactProgress {
                    packs_done: (idx + 1) as u64,
                    packs_total: total_packs,
                    bytes_done,
                    bytes_total: total_bytes,
                    needles_done,
                    reclaimed_bytes: report.reclaimed_bytes,
                });
            }
        }

        Ok(report)
    }

    /// Verifies SHA-256 checksums of all live blobs (including `config`) and locks,
    /// bypassing cached file descriptors (`FdCache`).
    pub async fn verify(
        &self,
        cancel: CancellationToken,
        progress: Option<Box<dyn FnMut(VerifyProgress) + Send>>,
    ) -> Result<VerifyReport, StorageError> {
        let (report, _) = self.verify_with_corrupt_ids(cancel, progress).await?;
        Ok(report)
    }

    /// Like [`LocalRepo::verify`], additionally returning [`ObjectId`]s of corrupt pack blobs
    /// so replication can self-heal them from an online peer.
    pub async fn verify_with_corrupt_ids(
        &self,
        cancel: CancellationToken,
        mut progress: Option<Box<dyn FnMut(VerifyProgress) + Send>>,
    ) -> Result<(VerifyReport, Vec<ObjectId>), StorageError> {
        self.fd_cache.invalidate_prefix(&self.repo_dir);
        if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
            cache.invalidate_repo(rk);
        }

        let blobs = self.index.list_all_blobs()?;
        let locks = self.index.list_all_locks()?;
        let objects_total = (blobs.len() + locks.len()) as u64;

        let mut report = VerifyReport::default();
        let mut corrupt_ids = Vec::new();
        let mut done = 0u64;

        let packs_dir = self.repo_dir.join("packs");
        let mut pending_blobs = blobs;

        for pass in 0..2 {
            if pending_blobs.is_empty() {
                break;
            }
            let mut by_vol: BTreeMap<u64, Vec<_>> = BTreeMap::new();
            for item in std::mem::take(&mut pending_blobs) {
                by_vol.entry(item.2.vol_id).or_default().push(item);
            }

            for (vol_id, mut vol_blobs) in by_vol {
                if cancel.is_cancelled() {
                    return Err(StorageError::Cancelled);
                }
                vol_blobs.sort_by_key(|(_, _, loc)| loc.needle_offset);
                let pack_path = packs_dir.join(pack_filename(vol_id));

                let io_guard = Arc::clone(&self.io_lock).read_owned().await;
                let open_path = pack_path.clone();
                let open_res = tokio::task::spawn_blocking(move || File::open(&open_path))
                    .await
                    .map_err(|e| StorageError::Other(format!("verify open panicked: {e}")))?;

                let file = match open_res {
                    Ok(f) => Arc::new(f),
                    Err(e) => {
                        drop(io_guard);
                        let reason = format!("open {}: {e}", pack_path.display());
                        for (kind, expected_digest, loc) in vol_blobs {
                            if cancel.is_cancelled() {
                                return Err(StorageError::Cancelled);
                            }
                            let obj_id = match expected_digest {
                                Some(d) => ObjectId { kind, id: Some(d) },
                                None => ObjectId::config(),
                            };
                            if e.kind() == ErrorKind::NotFound {
                                match self.index.get_blob(&obj_id)? {
                                    None => {
                                        done += 1;
                                        continue;
                                    }
                                    Some(cur_loc)
                                        if (cur_loc.vol_id, cur_loc.needle_offset)
                                            != (loc.vol_id, loc.needle_offset) =>
                                    {
                                        if pass == 0 {
                                            pending_blobs.push((kind, expected_digest, cur_loc));
                                            continue;
                                        }
                                    }
                                    Some(_) => {}
                                }
                            }
                            let label = match expected_digest {
                                Some(d) => {
                                    corrupt_ids.push(ObjectId { kind, id: Some(d) });
                                    format!("{kind}/{}: {reason}", hex::encode(d))
                                }
                                None => {
                                    corrupt_ids.push(ObjectId::config());
                                    format!("{kind}: {reason}")
                                }
                            };
                            report.corrupt_items.push(label);
                            done += 1;
                            if let Some(cb) = progress.as_mut() {
                                cb(VerifyProgress {
                                    objects_done: done,
                                    objects_total,
                                    bytes_verified: report.bytes_verified,
                                    corrupt_count: report.corrupt_items.len() as u64,
                                });
                            }
                        }
                        continue;
                    }
                };
                let pin = if self.cfg.punch_hole {
                    Some(self.active_vol_pins.pin(vol_id))
                } else {
                    None
                };
                drop(io_guard);

                for (kind, expected_digest, loc) in vol_blobs {
                    if cancel.is_cancelled() {
                        return Err(StorageError::Cancelled);
                    }
                    let f = Arc::clone(&file);
                    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                        let hdr_len = loc.pack_version.needle_header_len() as usize;
                        let mut hbuf = [0u8; NEEDLE_HEADER_LEN_V2];
                        pread_exact_into(&f, loc.needle_offset, &mut hbuf[..hdr_len])
                            .map_err(|e| format!("read header at {}: {e}", loc.needle_offset))?;
                        let hdr = NeedleHeader::decode_versioned(loc.pack_version, &hbuf[..hdr_len])
                            .map_err(|e| format!("decode header: {e}"))?;
                        if hdr.kind != kind || hdr.payload_len != loc.payload_len {
                            return Err("needle header metadata mismatch".to_string());
                        }
                        if let Some(exp) = expected_digest
                            && hdr.sha256 != exp
                        {
                            return Err("header sha256 != key digest".to_string());
                        }
                        let mut hasher = Sha256Hasher::new();
                        let mut buf = vec![0u8; IO_BUF_BYTES];
                        let mut rem = hdr.payload_len;
                        let mut cur = loc.needle_offset + hdr_len as u64;
                        while rem > 0 {
                            let chunk = rem.min(buf.len() as u64) as usize;
                            pread_exact_into(&f, cur, &mut buf[..chunk])
                                .map_err(|e| format!("read payload at {cur}: {e}"))?;
                            hasher.update(&buf[..chunk]);
                            cur += chunk as u64;
                            rem -= chunk as u64;
                        }
                        let actual = hasher.finalize();
                        if actual != hdr.sha256 {
                            return Err("payload sha256 mismatch".to_string());
                        }
                        Ok(())
                    })
                    .await
                    .map_err(|e| StorageError::Other(format!("verify task panicked: {e}")))?;

                    match res {
                        Ok(()) => {
                            report.blobs_verified += 1;
                            report.bytes_verified += loc.payload_len;
                        }
                        Err(reason) => {
                            let obj_id = match expected_digest {
                                Some(d) => ObjectId { kind, id: Some(d) },
                                None => ObjectId::config(),
                            };
                            match self.index.get_blob(&obj_id)? {
                                None => {
                                    done += 1;
                                    continue;
                                }
                                Some(cur_loc)
                                    if (cur_loc.vol_id, cur_loc.needle_offset)
                                        != (loc.vol_id, loc.needle_offset) =>
                                {
                                    if pass == 0 {
                                        pending_blobs.push((kind, expected_digest, cur_loc));
                                        continue;
                                    }
                                    let label = match expected_digest {
                                        Some(d) => {
                                            corrupt_ids.push(ObjectId { kind, id: Some(d) });
                                            format!("{kind}/{}: {reason}", hex::encode(d))
                                        }
                                        None => {
                                            corrupt_ids.push(ObjectId::config());
                                            format!("{kind}: {reason}")
                                        }
                                    };
                                    report.corrupt_items.push(label);
                                }
                                Some(_) => {
                                    let label = match expected_digest {
                                        Some(d) => {
                                            corrupt_ids.push(ObjectId { kind, id: Some(d) });
                                            format!("{kind}/{}: {reason}", hex::encode(d))
                                        }
                                        None => {
                                            corrupt_ids.push(ObjectId::config());
                                            format!("{kind}: {reason}")
                                        }
                                    };
                                    report.corrupt_items.push(label);
                                }
                            }
                        }
                    }
                    done += 1;
                    if let Some(cb) = progress.as_mut() {
                        cb(VerifyProgress {
                            objects_done: done,
                            objects_total,
                            bytes_verified: report.bytes_verified,
                            corrupt_count: report.corrupt_items.len() as u64,
                        });
                    }
                }

                let f_adv = Arc::clone(&file);
                let _ = tokio::task::spawn_blocking(move || {
                    let _pin = pin;
                    if let Ok(meta) = f_adv.metadata() {
                        advise_dontneed_range(&f_adv, 0, meta.len());
                    }
                })
                .await;
            }
        }

        for (lock_id, payload) in locks {
            if cancel.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            let actual = sha256_bytes(&payload);
            if actual == lock_id {
                report.locks_verified += 1;
                report.bytes_verified += payload.len() as u64;
            } else {
                report.corrupt_items.push(format!(
                    "locks/{}: payload sha256 mismatch",
                    hex::encode(lock_id)
                ));
            }
            done += 1;
            if let Some(cb) = progress.as_mut() {
                cb(VerifyProgress {
                    objects_done: done,
                    objects_total,
                    bytes_verified: report.bytes_verified,
                    corrupt_count: report.corrupt_items.len() as u64,
                });
            }
        }

        Ok((report, corrupt_ids))
    }

    #[cfg(test)]
    pub(crate) fn debug_blob_disk_location(
        &self,
        id: &ObjectId,
    ) -> Option<(PathBuf, u64, u64)> {
        let loc = self.index.get_blob(id).ok().flatten()?;
        let pack_path = self.repo_dir.join("packs").join(pack_filename(loc.vol_id));
        Some((pack_path, loc.needle_offset, loc.payload_len))
    }

    pub async fn close(&self) -> Result<(), StorageError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let _barrier = BarrierGuard::acquire(self).await;

        let cancelled_pending: Vec<PendingPut> = {
            let mut st = self.scheduler.lock();
            st.pending.drain(..).collect()
        };
        for p in cancelled_pending {
            let _ = p.reply.send(Err(StorageError::Cancelled));
        }

        let lanes: Vec<Arc<parking_lot::Mutex<WriteLaneState>>> =
            self.scheduler.lock().lanes.clone();
        let packs_dir = self.repo_dir.join("packs");
        let (sealed_packs, unsealed_updates) = tokio::task::spawn_blocking(move || {
            let mut sealed = Vec::new();
            let mut updates = Vec::new();
            for (idx, lane_arc) in lanes.into_iter().enumerate() {
                let mut lane = lane_arc.lock();
                if idx > 0 {
                    if let Ok(Some(info)) = seal_lane_sync(&mut lane, &packs_dir) {
                        sealed.push(info);
                    }
                } else if lane.vol_id != 0
                    && let Some(f) = lane.file.take()
                {
                    if lane.dirty_sync {
                        let t = Instant::now();
                        let _ = f.sync_data();
                        crate::telemetry::record_writer_fdatasync(t.elapsed());
                        lane.dirty_sync = false;
                    }
                    if let Ok(meta) = f.metadata() {
                        updates.push(UnsealedPackBytes {
                            vol_id: lane.vol_id,
                            apparent_bytes: meta.len(),
                            allocated_bytes: file_allocated_bytes(&meta),
                        });
                    }
                }
            }
            (sealed, updates)
        })
        .await
        .map_err(|e| StorageError::Other(format!("close lanes panicked: {e}")))?;

        let (tx, rx) = oneshot::channel();
        if self
            .commit_tx
            .send(CommitCmd::Shutdown {
                sealed_packs,
                unsealed_updates,
                reply: tx,
            })
            .is_ok()
        {
            let _ = rx.await;
        }
        if let Some(handle) = self.commit_handle.lock().await.take() {
            let _ = handle.await;
        }
        self.fd_cache.invalidate_prefix(&self.repo_dir);
        if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
            cache.invalidate_repo(rk);
        }
        self.index.close_without_flush();
        Ok(())
    }
}

struct CopyPackOutcome {
    seen: HashSet<Vec<u8>>,
    copied: Vec<CopiedNeedle>,
    apparent_bytes: u64,
    allocated_bytes: u64,
    damaged: u64,
    duplicates: u64,
    copied_bytes: u64,
}

fn seal_lane_sync(
    lane: &mut WriteLaneState,
    packs_dir: &Path,
) -> Result<Option<SealedPackInfo>, StorageError> {
    let vid = lane.vol_id;
    if vid == 0 {
        return Ok(None);
    }
    let data_end = lane.offset;
    let mut f = lane
        .file
        .take()
        .ok_or_else(|| StorageError::Db("missing active lane file on seal".to_string()))?;

    let toc_opt = lane.toc.take();
    let res: Result<SealedPackInfo, StorageError> = (|| {
        let entries = match toc_opt {
            Some(toc) => toc,
            None => {
                let mut scanned = Vec::new();
                scan_pack_needles(
                    &mut f,
                    PackVersion::V2,
                    PACK_FILE_HEADER_LEN as u64,
                    data_end,
                    |off, nh| {
                        scanned.push(TocEntry {
                            needle_offset: off,
                            payload_len: nh.payload_len,
                            seq: nh.seq,
                            kind: nh.kind,
                            id_len: nh.id_len,
                            sha256: nh.sha256,
                            source_node_id: nh.source_node_id,
                        });
                    },
                )?;
                scanned
            }
        };
        f.seek(SeekFrom::Start(data_end))?;
        write_pack_toc_and_footer_versioned(&f, PackVersion::V2, data_end, entries)?;
        let t = Instant::now();
        f.sync_data()?;
        crate::telemetry::record_writer_fdatasync(t.elapsed());
        let meta = f.metadata()?;
        Ok(SealedPackInfo {
            vol_id: vid,
            apparent_bytes: meta.len(),
            allocated_bytes: file_allocated_bytes(&meta),
            sealed_unix: unix_now_secs(),
        })
    })();

    match res {
        Ok(info) => {
            drop(f);
            lane.vol_id = 0;
            lane.offset = 0;
            lane.dirty_sync = false;
            let _ = packs_dir;
            Ok(Some(info))
        }
        Err(e) => {
            let _ = f.set_len(data_end);
            lane.file = Some(f);
            Err(e)
        }
    }
}

impl LaneDriverCtx {
    async fn run_lane_driver(self, lane_idx: usize) {
        let _driver_guard = LaneDriverGuard {
            lane_idx,
            scheduler: Arc::clone(&self.scheduler),
        };
        let lane_arc = {
            let st = self.scheduler.lock();
            Arc::clone(&st.lanes[lane_idx])
        };

        loop {
            let should_coalesce = {
                let mut st = self.scheduler.lock();
                let total_bytes: u64 = st.pending.iter().map(|p| p.payload.len()).sum();
                let coalesce = !st.draining_for_barrier
                    && self.cfg.durability == DurabilityMode::GroupCommit
                    && !self.cfg.group_commit_window.is_zero()
                    && !st.pending.is_empty()
                    && st.pending.len() < MAX_BATCH_COMMANDS
                    && total_bytes < IO_BUF_BYTES as u64;
                if coalesce {
                    st.coalescing_drivers += 1;
                }
                coalesce
            };

            if should_coalesce {
                let _cg = CoalesceGuard {
                    scheduler: Arc::clone(&self.scheduler),
                };
                let deadline = tokio::time::Instant::now() + self.cfg.group_commit_window;
                loop {
                    let (done, notify) = {
                        let st = self.scheduler.lock();
                        let total_bytes: u64 = st.pending.iter().map(|p| p.payload.len()).sum();
                        let done = st.draining_for_barrier
                            || st.pending.is_empty()
                            || st.pending.len() >= MAX_BATCH_COMMANDS
                            || total_bytes >= IO_BUF_BYTES as u64;
                        (done, Arc::clone(&st.pending_notify))
                    };
                    if done {
                        break;
                    }
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    {
                        let st = self.scheduler.lock();
                        let total_bytes: u64 = st.pending.iter().map(|p| p.payload.len()).sum();
                        if st.draining_for_barrier
                            || st.pending.is_empty()
                            || st.pending.len() >= MAX_BATCH_COMMANDS
                            || total_bytes >= IO_BUF_BYTES as u64
                        {
                            break;
                        }
                    }
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        break;
                    }
                }
            }

            let batch: Vec<PendingPut> = {
                let mut st = self.scheduler.lock();
                if st.draining_for_barrier || st.pending.is_empty() {
                    break;
                }
                let mut batch = Vec::new();
                let mut batch_bytes = 0u64;
                while let Some(front) = st.pending.front() {
                    let item_len = front.payload.len();
                    if !batch.is_empty()
                        && (batch.len() >= MAX_BATCH_COMMANDS
                            || batch_bytes.saturating_add(item_len) > MAX_BATCH_BYTES)
                    {
                        break;
                    }
                    batch_bytes = batch_bytes.saturating_add(item_len);
                    batch.push(st.pending.pop_front().expect("checked front"));
                }
                batch
            };

            let ctx = self.clone();
            let lane_clone = Arc::clone(&lane_arc);
            let res = tokio::task::spawn_blocking(move || {
                ctx.execute_lane_batch(&lane_clone, batch);
            })
            .await;
            if let Err(e) = res {
                tracing::error!(error = %e, "write lane blocking task panicked");
                break;
            }
        }
    }

    fn execute_lane_batch(
        &self,
        lane_arc: &Arc<parking_lot::Mutex<WriteLaneState>>,
        mut batch: Vec<PendingPut>,
    ) {
        let mut lane = lane_arc.lock();
        let packs_dir = self.repo_dir.join("packs");
        let mut sealed_pack: Option<SealedPackInfo> = None;
        let mut created_pack: Option<CreatedPackInfo> = None;

        // Seal active lane pack BEFORE batch if item[0] would exceed `pack_target_size`.
        let first_needed = NEEDLE_HEADER_LEN_V2 as u64 + batch[0].payload.len();
        if lane.vol_id != 0
            && lane.offset > PACK_FILE_HEADER_LEN as u64
            && lane.offset.saturating_add(first_needed) > self.cfg.pack_target_size
        {
            match seal_lane_sync(&mut lane, &packs_dir) {
                Ok(info) => sealed_pack = info,
                Err(e) => {
                    let msg = e.to_string();
                    for item in batch {
                        let _ = item.reply.send(Err(StorageError::Other(msg.clone())));
                    }
                    return;
                }
            }
        }

        // Split batch before the first subsequent item that would overflow `pack_target_size`.
        let start_base = if lane.vol_id == 0 {
            PACK_FILE_HEADER_LEN as u64
        } else {
            lane.offset
        };
        let mut projected = start_base.saturating_add(first_needed);
        let mut split_at = batch.len();
        for (idx, item) in batch.iter().enumerate().skip(1) {
            let need = NEEDLE_HEADER_LEN_V2 as u64 + item.payload.len();
            if projected.saturating_add(need) > self.cfg.pack_target_size {
                split_at = idx;
                break;
            }
            projected = projected.saturating_add(need);
        }
        if split_at < batch.len() {
            let overflow = batch.split_off(split_at);
            let pending_notify = {
                let mut st = self.scheduler.lock();
                for item in overflow.into_iter().rev() {
                    st.pending.push_front(item);
                }
                Arc::clone(&st.pending_notify)
            };
            pending_notify.notify_waiters();
        }

        // Create a fresh MRPK0002 pack segment if lane is currently empty.
        if lane.vol_id == 0 {
            let vid = self.next_vol_id.fetch_add(1, Ordering::AcqRel);
            let pack_path = packs_dir.join(pack_filename(vid));
            let create_res: Result<(File, CreatedPackInfo), StorageError> = (|| {
                let mut f = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&pack_path)?;
                f.write_all(&PackFileHeader::new_v2(vid).encode())?;
                if self.cfg.durability == DurabilityMode::GroupCommit {
                    sync_dir(&packs_dir)?;
                }
                let meta = f.metadata()?;
                Ok((
                    f,
                    CreatedPackInfo {
                        vol_id: vid,
                        apparent_bytes: meta.len(),
                        allocated_bytes: file_allocated_bytes(&meta),
                        created_unix: unix_now_secs(),
                    },
                ))
            })();
            match create_res {
                Ok((f, cinfo)) => {
                    lane.vol_id = vid;
                    lane.file = Some(f);
                    lane.offset = PACK_FILE_HEADER_LEN as u64;
                    lane.toc = Some(Vec::new());
                    lane.dirty_sync = true;
                    created_pack = Some(cinfo);
                }
                Err(e) => {
                    let _ = fs::remove_file(&pack_path);
                    let msg = e.to_string();
                    let replies: Vec<_> = batch.into_iter().map(|b| b.reply).collect();
                    if sealed_pack.is_some() {
                        let (ticket, _) = self.seq_allocator.reserve_pack_batch(0);
                        let _ = self.commit_tx.send(CommitCmd::PackBatchFailed {
                            ticket,
                            sealed_pack,
                            created_pack: None,
                            error: msg,
                            replies,
                        });
                    } else {
                        for r in replies {
                            let _ = r.send(Err(StorageError::Other(msg.clone())));
                        }
                    }
                    return;
                }
            }
        }

        let vol_id = lane.vol_id;
        let batch_start_offset = lane.offset;
        let mut offsets = Vec::with_capacity(batch.len());
        let mut cur_off = batch_start_offset;
        for item in &batch {
            offsets.push(cur_off);
            cur_off += NEEDLE_HEADER_LEN_V2 as u64 + item.payload.len();
        }
        let batch_end_offset = cur_off;

        // Validate needle metadata BEFORE reserving seq numbers or writing payloads.
        for item in &batch {
            if let Err(e) = NeedleHeader::new_with_source(
                item.id.kind,
                0,
                item.payload.len(),
                item.actual_sha256,
                item.source.node_id(),
            ) {
                let msg = StorageError::Format(e).to_string();
                let replies: Vec<_> = batch.into_iter().map(|b| b.reply).collect();
                if sealed_pack.is_some() || created_pack.is_some() {
                    let (ticket, _) = self.seq_allocator.reserve_pack_batch(0);
                    let _ = self.commit_tx.send(CommitCmd::PackBatchFailed {
                        ticket,
                        sealed_pack,
                        created_pack,
                        error: msg,
                        replies,
                    });
                } else {
                    for r in replies {
                        let _ = r.send(Err(StorageError::Other(msg.clone())));
                    }
                }
                return;
            }
        }

        let Some(f) = lane.file.as_ref() else {
            let msg = "missing active lane file".to_string();
            let replies: Vec<_> = batch.into_iter().map(|b| b.reply).collect();
            if sealed_pack.is_some() || created_pack.is_some() {
                let (ticket, _) = self.seq_allocator.reserve_pack_batch(0);
                let _ = self.commit_tx.send(CommitCmd::PackBatchFailed {
                    ticket,
                    sealed_pack,
                    created_pack,
                    error: msg,
                    replies,
                });
            } else {
                for r in replies {
                    let _ = r.send(Err(StorageError::Other(msg.clone())));
                }
            }
            return;
        };

        // Phase 1: write payloads via pwrite / copy_file_range BEFORE reserving seq/ticket.
        let mut scratch: Vec<u8> = Vec::new();
        let phase1_res: Result<(), StorageError> = (|| {
            for (i, item) in batch.iter().enumerate() {
                let payload_off = offsets[i] + NEEDLE_HEADER_LEN_V2 as u64;
                match &item.payload {
                    StagedPayload::Mem(bytes) => {
                        pwrite_all_at(f, payload_off, bytes)?;
                    }
                    StagedPayload::File { guard, len } => {
                        if *len > 0 {
                            let src = File::open(guard.path())?;
                            if scratch.is_empty() {
                                scratch = vec![0u8; IO_BUF_BYTES];
                            }
                            copy_file_range_to_offset(&src, f, payload_off, *len, &mut scratch)?;
                        }
                    }
                }
            }
            Ok(())
        })();

        if let Err(e) = phase1_res {
            let _ = f.set_len(batch_start_offset);
            let msg = e.to_string();
            let replies: Vec<_> = batch.into_iter().map(|b| b.reply).collect();
            if sealed_pack.is_some() || created_pack.is_some() {
                let (ticket, _) = self.seq_allocator.reserve_pack_batch(0);
                let _ = self.commit_tx.send(CommitCmd::PackBatchFailed {
                    ticket,
                    sealed_pack,
                    created_pack,
                    error: msg,
                    replies,
                });
            } else {
                for r in replies {
                    let _ = r.send(Err(StorageError::Other(msg.clone())));
                }
            }
            return;
        }

        // Phase 2: reserve contiguous `(ticket, start_seq)`, pwrite 80B v2 headers, sync_data().
        let (ticket, start_seq) = self.seq_allocator.reserve_pack_batch(batch.len() as u64);
        let phase2_res: Result<(u64, u64), StorageError> = (|| {
            for (i, item) in batch.iter().enumerate() {
                let seq = start_seq + i as u64;
                let nh = NeedleHeader::new_with_source(
                    item.id.kind,
                    seq,
                    item.payload.len(),
                    item.actual_sha256,
                    item.source.node_id(),
                )?;
                let nh_bytes = nh.encode_v2()?;
                pwrite_all_at(f, offsets[i], &nh_bytes)?;
            }
            if self.cfg.durability == DurabilityMode::GroupCommit {
                let t = Instant::now();
                f.sync_data()?;
                crate::telemetry::record_writer_fdatasync(t.elapsed());
            }
            let meta = f.metadata()?;
            Ok((meta.len(), file_allocated_bytes(&meta)))
        })();

        match phase2_res {
            Ok((apparent_bytes, allocated_bytes)) => {
                lane.offset = batch_end_offset;
                lane.dirty_sync = self.cfg.durability != DurabilityMode::GroupCommit;

                if let Some(ref mut toc) = lane.toc {
                    for (i, item) in batch.iter().enumerate() {
                        let seq = start_seq + i as u64;
                        let id_len = if item.id.kind == ObjectKind::Config {
                            0
                        } else {
                            32
                        };
                        toc.push(TocEntry {
                            needle_offset: offsets[i],
                            payload_len: item.payload.len(),
                            seq,
                            kind: item.id.kind,
                            id_len,
                            sha256: item.actual_sha256,
                            source_node_id: item.source.node_id(),
                        });
                    }
                }

                let batch_len = batch.len();
                crate::telemetry::record_writer_batch_size(batch_len);

                let items = batch
                    .into_iter()
                    .enumerate()
                    .map(|(i, item)| {
                        let seq = start_seq + i as u64;
                        let key = item.id.to_db_key();
                        CommittedPackItem {
                            id: item.id,
                            key,
                            needle_offset: offsets[i],
                            payload_len: item.payload.len(),
                            seq,
                            source: item.source,
                            replace_corrupt: item.replace_corrupt,
                            reply: item.reply,
                        }
                    })
                    .collect();

                if let Err(err) = self.commit_tx.send(CommitCmd::PackBatchCommitted {
                    ticket,
                    vol_id,
                    apparent_bytes,
                    allocated_bytes,
                    sealed_pack,
                    created_pack,
                    items,
                }) && let CommitCmd::PackBatchCommitted { items, .. } = err.0
                {
                    for it in items {
                        let _ = it.reply.send(Err(StorageError::Cancelled));
                    }
                }
            }
            Err(e) => {
                let _ = f.set_len(batch_start_offset);
                let msg = e.to_string();
                let replies: Vec<_> = batch.into_iter().map(|b| b.reply).collect();
                let _ = self.commit_tx.send(CommitCmd::PackBatchFailed {
                    ticket,
                    sealed_pack,
                    created_pack,
                    error: msg,
                    replies,
                });
            }
        }
    }
}

enum PendingPackTicket {
    Committed {
        vol_id: u64,
        apparent_bytes: u64,
        allocated_bytes: u64,
        sealed_pack: Option<SealedPackInfo>,
        created_pack: Option<CreatedPackInfo>,
        items: Vec<CommittedPackItem>,
    },
    Failed {
        sealed_pack: Option<SealedPackInfo>,
        created_pack: Option<CreatedPackInfo>,
        error: String,
        replies: Vec<oneshot::Sender<Result<(), StorageError>>>,
    },
}

enum ImmediateCommitCmd {
    DeleteBlob {
        id: ObjectId,
        source: WriteSource,
        reply: oneshot::Sender<Result<u64, StorageError>>,
    },
    PutLock {
        id: [u8; 32],
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    DeleteLock {
        id: [u8; 32],
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
}

enum BarrierCommitCmd {
    PacksSealed {
        sealed_packs: Vec<SealedPackInfo>,
        reply: oneshot::Sender<Result<Option<u64>, StorageError>>,
    },
    DropEmptySealedPacks {
        vol_ids: Vec<u64>,
        reply: oneshot::Sender<Result<(u64, u64), StorageError>>,
    },
    CompactSwap {
        old_vol_ids: Vec<u64>,
        new_vol_id: u64,
        tmp_path: PathBuf,
        copied: Vec<CopiedNeedle>,
        apparent_bytes: u64,
        allocated_bytes: u64,
        reply: oneshot::Sender<Result<u64, StorageError>>,
    },
    Reindex {
        preserve_locks: bool,
        reply: oneshot::Sender<Result<RebuildOutcome, StorageError>>,
    },
    CompactDeletesLog {
        min_bytes: u64,
        reply: oneshot::Sender<Result<bool, StorageError>>,
    },
    FlushNow {
        unsealed_updates: Vec<UnsealedPackBytes>,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    Shutdown {
        sealed_packs: Vec<SealedPackInfo>,
        unsealed_updates: Vec<UnsealedPackBytes>,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
}

struct CommitActorState {
    repo_dir: PathBuf,
    cfg: LocalRepoConfig,
    index: Arc<RedbIndex>,
    fd_cache: Arc<FdCache>,
    cache: Option<Arc<S3FifoCache>>,
    repo_key: Option<Arc<ObjectRepo>>,
    io_lock: Arc<RwLock<()>>,
    active_vol_pins: Arc<ActiveVolPins>,
    seq_allocator: Arc<SeqAllocator>,
    stats: Arc<parking_lot::RwLock<RepoStats>>,
    packs_cache: BTreeMap<u64, PackRecord>,
    watermark: Watermark,
    deletes_log_version: DeletesLogVersion,
    min_retained_delete_seq: u64,
    deletes_file: File,
    expected_ticket: u64,
    reorder_buf: BTreeMap<u64, PendingPackTicket>,
    deferred_punches: Vec<(u64, u64, u64, u64)>, // (vol_id, needle_offset, needle_header_len, payload_len)
    dirty_redb: bool,
    last_durable_redb: Instant,
}

impl CommitActorState {
    #[allow(clippy::too_many_arguments)]
    fn open(
        repo_dir: PathBuf,
        cfg: LocalRepoConfig,
        index: Arc<RedbIndex>,
        fd_cache: Arc<FdCache>,
        cache: Option<Arc<S3FifoCache>>,
        repo_key: Option<Arc<ObjectRepo>>,
        io_lock: Arc<RwLock<()>>,
        active_vol_pins: Arc<ActiveVolPins>,
        seq_allocator: Arc<SeqAllocator>,
        stats: Arc<parking_lot::RwLock<RepoStats>>,
        watermark: Watermark,
        deletes_log_version: DeletesLogVersion,
        min_retained_delete_seq: u64,
    ) -> Result<Self, StorageError> {
        let packs_cache = Self::load_packs_map(&index)?;
        let del_path = repo_dir.join("deletes.log");
        let mut deletes_file = OpenOptions::new().read(true).write(true).open(del_path)?;
        deletes_file.seek(SeekFrom::Start(watermark.deletes_log_offset))?;

        Ok(Self {
            repo_dir,
            cfg,
            index,
            fd_cache,
            cache,
            repo_key,
            io_lock,
            active_vol_pins,
            seq_allocator,
            stats,
            packs_cache,
            watermark,
            deletes_log_version,
            min_retained_delete_seq,
            deletes_file,
            expected_ticket: 0,
            reorder_buf: BTreeMap::new(),
            deferred_punches: Vec::new(),
            dirty_redb: false,
            last_durable_redb: Instant::now(),
        })
    }

    fn load_packs_map(index: &RedbIndex) -> Result<BTreeMap<u64, PackRecord>, StorageError> {
        let mut out = BTreeMap::new();
        for s in index.list_packs()? {
            let pack_version = index
                .get_pack(s.vol_id)?
                .map(|p| p.pack_version)
                .unwrap_or(PackVersion::V2);
            out.insert(
                s.vol_id,
                PackRecord {
                    sealed: s.sealed,
                    pack_version,
                    live_blobs: s.live_blobs,
                    total_blobs: s.total_blobs,
                    live_bytes: s.live_bytes,
                    dead_bytes: s.dead_bytes,
                    punched_bytes: s.punched_bytes,
                    apparent_bytes: s.apparent_bytes,
                    allocated_bytes: s.allocated_bytes,
                    created_unix: s.created_unix,
                    sealed_unix: s.sealed_unix,
                },
            );
        }
        Ok(out)
    }

    fn classify_cmd(
        &mut self,
        cmd: CommitCmd,
        immediate: &mut Vec<ImmediateCommitCmd>,
        barrier: &mut Option<BarrierCommitCmd>,
    ) {
        match cmd {
            CommitCmd::PackBatchCommitted {
                ticket,
                vol_id,
                apparent_bytes,
                allocated_bytes,
                sealed_pack,
                created_pack,
                items,
            } => {
                self.reorder_buf.insert(
                    ticket,
                    PendingPackTicket::Committed {
                        vol_id,
                        apparent_bytes,
                        allocated_bytes,
                        sealed_pack,
                        created_pack,
                        items,
                    },
                );
            }
            CommitCmd::PackBatchFailed {
                ticket,
                sealed_pack,
                created_pack,
                error,
                replies,
            } => {
                self.reorder_buf.insert(
                    ticket,
                    PendingPackTicket::Failed {
                        sealed_pack,
                        created_pack,
                        error,
                        replies,
                    },
                );
            }
            CommitCmd::DeleteBlob { id, source, reply } => {
                immediate.push(ImmediateCommitCmd::DeleteBlob { id, source, reply });
            }
            CommitCmd::PutLock { id, data, reply } => {
                immediate.push(ImmediateCommitCmd::PutLock { id, data, reply });
            }
            CommitCmd::DeleteLock { id, reply } => {
                immediate.push(ImmediateCommitCmd::DeleteLock { id, reply });
            }
            CommitCmd::PacksSealed {
                sealed_packs,
                reply,
            } => {
                *barrier = Some(BarrierCommitCmd::PacksSealed {
                    sealed_packs,
                    reply,
                });
            }
            CommitCmd::DropEmptySealedPacks { vol_ids, reply } => {
                *barrier = Some(BarrierCommitCmd::DropEmptySealedPacks { vol_ids, reply });
            }
            CommitCmd::CompactSwap {
                old_vol_ids,
                new_vol_id,
                tmp_path,
                copied,
                apparent_bytes,
                allocated_bytes,
                reply,
            } => {
                *barrier = Some(BarrierCommitCmd::CompactSwap {
                    old_vol_ids,
                    new_vol_id,
                    tmp_path,
                    copied,
                    apparent_bytes,
                    allocated_bytes,
                    reply,
                });
            }
            CommitCmd::Reindex {
                preserve_locks,
                reply,
            } => {
                *barrier = Some(BarrierCommitCmd::Reindex {
                    preserve_locks,
                    reply,
                });
            }
            CommitCmd::CompactDeletesLog { min_bytes, reply } => {
                *barrier = Some(BarrierCommitCmd::CompactDeletesLog { min_bytes, reply });
            }
            CommitCmd::FlushNow {
                unsealed_updates,
                reply,
            } => {
                *barrier = Some(BarrierCommitCmd::FlushNow {
                    unsealed_updates,
                    reply,
                });
            }
            CommitCmd::Shutdown {
                sealed_packs,
                unsealed_updates,
                reply,
            } => {
                *barrier = Some(BarrierCommitCmd::Shutdown {
                    sealed_packs,
                    unsealed_updates,
                    reply,
                });
            }
        }
    }

    fn drain_ready_tickets(&mut self) -> Vec<PendingPackTicket> {
        let mut ready = Vec::new();
        while let Some(t) = self.reorder_buf.remove(&self.expected_ticket) {
            self.expected_ticket = self.expected_ticket.saturating_add(1);
            ready.push(t);
        }
        ready
    }

    fn refresh_watermark_active(&mut self) {
        if let Some((&vid, prec)) = self.packs_cache.iter().rev().find(|(_, p)| !p.sealed) {
            self.watermark.active_vol_id = vid;
            self.watermark.active_vol_offset = prec.apparent_bytes;
        } else {
            self.watermark.active_vol_id = 0;
            self.watermark.active_vol_offset = 0;
        }
        self.watermark.next_seq = self.seq_allocator.peek_next_seq();
    }

    fn run(mut self, mut rx: mpsc::UnboundedReceiver<CommitCmd>) {
        while let Some(first) = rx.blocking_recv() {
            let mut immediate = Vec::new();
            let mut barrier = None;

            self.classify_cmd(first, &mut immediate, &mut barrier);
            while barrier.is_none() && immediate.len() < MAX_BATCH_COMMANDS {
                match rx.try_recv() {
                    Ok(cmd) => self.classify_cmd(cmd, &mut immediate, &mut barrier),
                    Err(_) => break,
                }
            }

            let ready_tickets = self.drain_ready_tickets();
            if !ready_tickets.is_empty() || !immediate.is_empty() {
                self.commit_cycle(ready_tickets, immediate);
            }

            if self.dirty_redb
                && self.last_durable_redb.elapsed() >= REDB_DURABLE_FLUSH_INTERVAL
                && self.index.flush_durable().is_ok()
            {
                self.dirty_redb = false;
                self.last_durable_redb = Instant::now();
            }

            if let Some(bcmd) = barrier
                && self.handle_barrier_cmd(bcmd)
            {
                break;
            }
        }

        if self.dirty_redb {
            let _ = self.index.flush_durable();
        }
        let _ = self.deletes_file.sync_data();
    }

    fn handle_barrier_cmd(&mut self, bcmd: BarrierCommitCmd) -> bool {
        // Ensure any remaining tickets (if any arrived alongside a barrier) are flushed cleanly.
        let leftover = self.drain_ready_tickets();
        if !leftover.is_empty() {
            self.commit_cycle(leftover, Vec::new());
        }

        match bcmd {
            BarrierCommitCmd::PacksSealed {
                sealed_packs,
                reply,
            } => {
                let res = self.apply_sealed_packs(&sealed_packs);
                let highest = sealed_packs.iter().map(|s| s.vol_id).max();
                let _ = reply.send(res.map(|()| highest));
                false
            }
            BarrierCommitCmd::DropEmptySealedPacks { vol_ids, reply } => {
                let _ = reply.send(self.drop_empty_sealed_packs(&vol_ids));
                false
            }
            BarrierCommitCmd::CompactSwap {
                old_vol_ids,
                new_vol_id,
                tmp_path,
                copied,
                apparent_bytes,
                allocated_bytes,
                reply,
            } => {
                let _ = reply.send(self.compact_swap(
                    &old_vol_ids,
                    new_vol_id,
                    &tmp_path,
                    copied,
                    apparent_bytes,
                    allocated_bytes,
                ));
                false
            }
            BarrierCommitCmd::Reindex {
                preserve_locks,
                reply,
            } => {
                let _ = reply.send(self.reindex(preserve_locks));
                false
            }
            BarrierCommitCmd::CompactDeletesLog { min_bytes, reply } => {
                let _ = reply.send(self.compact_deletes_log_if_needed(min_bytes));
                false
            }
            BarrierCommitCmd::FlushNow {
                unsealed_updates,
                reply,
            } => {
                let res = self.flush_all_durable(&[], &unsealed_updates);
                let _ = reply.send(res);
                false
            }
            BarrierCommitCmd::Shutdown {
                sealed_packs,
                unsealed_updates,
                reply,
            } => {
                let res = self.flush_all_durable(&sealed_packs, &unsealed_updates);
                let _ = reply.send(res);
                true
            }
        }
    }

    fn apply_sealed_packs(&mut self, sealed_packs: &[SealedPackInfo]) -> Result<(), StorageError> {
        if sealed_packs.is_empty() {
            return Ok(());
        }
        let mut dirty_vols: HashSet<u64> = HashSet::new();
        let mut dead_sealed_vols: Vec<u64> = Vec::new();
        for s in sealed_packs {
            let prec = self.packs_cache.entry(s.vol_id).or_default();
            prec.sealed = true;
            if prec.sealed_unix == 0 {
                prec.sealed_unix = s.sealed_unix;
            }
            prec.apparent_bytes = s.apparent_bytes;
            prec.allocated_bytes = s.allocated_bytes;
            if prec.live_blobs == 0 {
                dead_sealed_vols.push(s.vol_id);
            } else {
                dirty_vols.insert(s.vol_id);
            }
        }
        for vid in &dead_sealed_vols {
            self.packs_cache.remove(vid);
        }

        self.refresh_watermark_active();
        let mut stats = self.stats.read().clone();
        recompute_stats_from_packs(&mut stats, &self.packs_cache);

        self.index.write_txn(true, |_, packs_tbl, _, meta_tbl, _, _| {
            for &vid in &dead_sealed_vols {
                packs_tbl
                    .remove(vid)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            for &vid in &dirty_vols {
                if let Some(prec) = self.packs_cache.get(&vid) {
                    packs_tbl
                        .insert(vid, prec.encode().as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }
            meta_tbl
                .insert(META_WATERMARK, self.watermark.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta_tbl
                .insert(META_STATS, encode_stats(&stats).as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        })?;
        *self.stats.write() = stats;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();

        if !dead_sealed_vols.is_empty() {
            let dead_set: HashSet<u64> = dead_sealed_vols.iter().copied().collect();
            self.deferred_punches
                .retain(|(v, _, _, _)| !dead_set.contains(v));
            let packs_dir = self.repo_dir.join("packs");
            {
                let _wg = self.io_lock.blocking_write();
                for vid in &dead_sealed_vols {
                    let p = packs_dir.join(pack_filename(*vid));
                    self.fd_cache.invalidate(&p);
                    if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
                        cache.invalidate_vol(rk, *vid);
                    }
                    let _ = fs::remove_file(&p);
                }
            }
            let _ = sync_dir(&packs_dir);
        }
        Ok(())
    }

    fn flush_all_durable(
        &mut self,
        sealed_packs: &[SealedPackInfo],
        unsealed_updates: &[UnsealedPackBytes],
    ) -> Result<(), StorageError> {
        let mut dirty_vols: HashSet<u64> = HashSet::new();
        let mut dead_sealed_vols: Vec<u64> = Vec::new();

        for s in sealed_packs {
            let prec = self.packs_cache.entry(s.vol_id).or_default();
            prec.sealed = true;
            if prec.sealed_unix == 0 {
                prec.sealed_unix = s.sealed_unix;
            }
            prec.apparent_bytes = s.apparent_bytes;
            prec.allocated_bytes = s.allocated_bytes;
            if prec.live_blobs == 0 {
                dead_sealed_vols.push(s.vol_id);
            } else {
                dirty_vols.insert(s.vol_id);
            }
        }
        for u in unsealed_updates {
            if let Some(prec) = self.packs_cache.get_mut(&u.vol_id) {
                prec.apparent_bytes = u.apparent_bytes;
                prec.allocated_bytes = u.allocated_bytes;
                dirty_vols.insert(u.vol_id);
            }
        }
        for vid in &dead_sealed_vols {
            self.packs_cache.remove(vid);
        }

        let td = Instant::now();
        self.deletes_file.sync_data()?;
        crate::telemetry::record_writer_fdatasync(td.elapsed());

        if !dirty_vols.is_empty() || !dead_sealed_vols.is_empty() {
            self.refresh_watermark_active();
            let mut stats = self.stats.read().clone();
            recompute_stats_from_packs(&mut stats, &self.packs_cache);
            self.index.write_txn(true, |_, packs_tbl, _, meta_tbl, _, _| {
                for &vid in &dead_sealed_vols {
                    packs_tbl
                        .remove(vid)
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
                for &vid in &dirty_vols {
                    if let Some(prec) = self.packs_cache.get(&vid) {
                        packs_tbl
                            .insert(vid, prec.encode().as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                }
                meta_tbl
                    .insert(META_WATERMARK, self.watermark.encode().as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                meta_tbl
                    .insert(META_STATS, encode_stats(&stats).as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                Ok(())
            })?;
            *self.stats.write() = stats;
            self.dirty_redb = false;
            self.last_durable_redb = Instant::now();
        }

        if !dead_sealed_vols.is_empty() {
            let dead_set: HashSet<u64> = dead_sealed_vols.iter().copied().collect();
            self.deferred_punches
                .retain(|(v, _, _, _)| !dead_set.contains(v));
            let packs_dir = self.repo_dir.join("packs");
            {
                let _wg = self.io_lock.blocking_write();
                for vid in &dead_sealed_vols {
                    let p = packs_dir.join(pack_filename(*vid));
                    self.fd_cache.invalidate(&p);
                    if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
                        cache.invalidate_vol(rk, *vid);
                    }
                    let _ = fs::remove_file(&p);
                }
            }
            let _ = sync_dir(&packs_dir);
        }

        if self.cfg.punch_hole && !self.deferred_punches.is_empty() {
            let mut packs_clone = self.packs_cache.clone();
            let mut stats = self.stats.read().clone();
            if self
                .process_deferred_punches(Vec::new(), &mut packs_clone, &mut stats)
                .is_ok()
            {
                self.packs_cache = packs_clone;
            }
        }

        if self.dirty_redb || (dirty_vols.is_empty() && dead_sealed_vols.is_empty()) {
            self.index.flush_durable()?;
            self.dirty_redb = false;
            self.last_durable_redb = Instant::now();
        }
        Ok(())
    }

    fn commit_cycle(
        &mut self,
        ready_tickets: Vec<PendingPackTicket>,
        immediate_cmds: Vec<ImmediateCommitCmd>,
    ) {
        let mut replies: Vec<BatchReply> = Vec::new();
        let mut blob_keys_to_lookup: Vec<Vec<u8>> = Vec::new();
        let mut lock_ids_to_lookup: Vec<[u8; 32]> = Vec::new();

        for ticket in &ready_tickets {
            if let PendingPackTicket::Committed { items, .. } = ticket {
                for it in items {
                    blob_keys_to_lookup.push(it.key.clone());
                }
            }
        }
        for cmd in &immediate_cmds {
            match cmd {
                ImmediateCommitCmd::DeleteBlob { id, .. } => {
                    blob_keys_to_lookup.push(id.to_db_key());
                }
                ImmediateCommitCmd::PutLock { id, .. }
                | ImmediateCommitCmd::DeleteLock { id, .. } => {
                    lock_ids_to_lookup.push(*id);
                }
            }
        }

        let (blobs_map, locks_map) =
            match self.index.lookup_batch_state(&blob_keys_to_lookup, &lock_ids_to_lookup) {
                Ok(maps) => maps,
                Err(e) => {
                    let msg = e.to_string();
                    for t in ready_tickets {
                        match t {
                            PendingPackTicket::Committed { items, .. } => {
                                for it in items {
                                    let _ = it.reply.send(Err(StorageError::Other(msg.clone())));
                                }
                            }
                            PendingPackTicket::Failed { replies: rs, .. } => {
                                for r in rs {
                                    let _ = r.send(Err(StorageError::Other(msg.clone())));
                                }
                            }
                        }
                    }
                    for cmd in immediate_cmds {
                        match cmd {
                            ImmediateCommitCmd::DeleteBlob { reply, .. } => {
                                let _ = reply.send(Err(StorageError::Other(msg.clone())));
                            }
                            ImmediateCommitCmd::PutLock { reply, .. }
                            | ImmediateCommitCmd::DeleteLock { reply, .. } => {
                                let _ = reply.send(Err(StorageError::Other(msg.clone())));
                            }
                        }
                    }
                    return;
                }
            };

        let mut blob_put_ops: Vec<(Vec<u8>, BlobLocation)> = Vec::new();
        let mut blob_del_ops: Vec<Vec<u8>> = Vec::new();
        let mut seq_put_ops: Vec<(u64, SeqEntryOp, WriteSource, ObjectKind, Option<[u8; 32]>)> =
            Vec::new();
        let mut seq_del_ops: Vec<u64> = Vec::new();
        let mut lock_put_ops: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        let mut lock_del_ops: Vec<[u8; 32]> = Vec::new();
        let mut pending_deletes: Vec<(u64, u64, u64, u64)> = Vec::new();
        let mut overlay_blobs: HashMap<Vec<u8>, Option<BlobLocation>> = HashMap::new();
        let mut overlay_locks: HashMap<[u8; 32], bool> = HashMap::new();
        let mut dirty_vols: HashSet<u64> = HashSet::new();
        let mut wrote_deletes = false;
        let mut dirty_redb_local = false;
        let mut stats = self.stats.read().clone();
        let now = unix_now_secs();

        let apply_pack_events =
            |sealed: Option<SealedPackInfo>,
             created: Option<CreatedPackInfo>,
             packs_cache: &mut BTreeMap<u64, PackRecord>,
             dirty_vols: &mut HashSet<u64>,
             dirty_redb_local: &mut bool| {
                if let Some(s) = sealed {
                    let prec = packs_cache.entry(s.vol_id).or_default();
                    prec.sealed = true;
                    if prec.sealed_unix == 0 {
                        prec.sealed_unix = s.sealed_unix;
                    }
                    prec.apparent_bytes = s.apparent_bytes;
                    prec.allocated_bytes = s.allocated_bytes;
                    dirty_vols.insert(s.vol_id);
                    *dirty_redb_local = true;
                }
                if let Some(c) = created {
                    packs_cache.entry(c.vol_id).or_insert(PackRecord {
                        sealed: false,
                        pack_version: PackVersion::V2,
                        apparent_bytes: c.apparent_bytes,
                        allocated_bytes: c.allocated_bytes,
                        created_unix: c.created_unix,
                        ..Default::default()
                    });
                    dirty_vols.insert(c.vol_id);
                    *dirty_redb_local = true;
                }
            };

        for ticket in ready_tickets {
            match ticket {
                PendingPackTicket::Failed {
                    sealed_pack,
                    created_pack,
                    error,
                    replies: rs,
                } => {
                    apply_pack_events(
                        sealed_pack,
                        created_pack,
                        &mut self.packs_cache,
                        &mut dirty_vols,
                        &mut dirty_redb_local,
                    );
                    for r in rs {
                        replies.push(BatchReply::Unit(r, Err(StorageError::Other(error.clone()))));
                    }
                }
                PendingPackTicket::Committed {
                    vol_id,
                    apparent_bytes,
                    allocated_bytes,
                    sealed_pack,
                    created_pack,
                    items,
                } => {
                    apply_pack_events(
                        sealed_pack,
                        created_pack,
                        &mut self.packs_cache,
                        &mut dirty_vols,
                        &mut dirty_redb_local,
                    );
                    if let Some(p) = self.packs_cache.get_mut(&vol_id) {
                        p.apparent_bytes = apparent_bytes;
                        p.allocated_bytes = allocated_bytes;
                    }
                    dirty_vols.insert(vol_id);

                    for item in items {
                        let cur_loc = if let Some(opt) = overlay_blobs.get(&item.key) {
                            *opt
                        } else {
                            blobs_map.get(&item.key).copied()
                        };

                        if cur_loc.is_some() && item.id.kind.is_immutable() && !item.replace_corrupt
                        {
                            // Site 1: Duplicate immutable needle race -> physical-only tombstone, NO SeqEntry::Delete.
                            let rec = DeleteRecord::physical_only(
                                vol_id,
                                item.needle_offset,
                                item.seq,
                            );
                            if let Err(e) = self.append_delete_record(rec) {
                                replies.push(BatchReply::Unit(item.reply, Err(e)));
                                continue;
                            }
                            wrote_deletes = true;
                            dirty_redb_local = true;
                            if let Some(p) = self.packs_cache.get_mut(&vol_id) {
                                p.total_blobs += 1;
                                p.dead_bytes += item.payload_len;
                            }
                            pending_deletes.push((
                                vol_id,
                                item.needle_offset,
                                NEEDLE_HEADER_LEN_V2 as u64,
                                item.payload_len,
                            ));
                            replies.push(BatchReply::Unit(
                                item.reply,
                                Err(StorageError::AlreadyExists(format!("{:?}", item.id))),
                            ));
                            continue;
                        }

                        if let Some(prev) = cur_loc {
                            // Site 2: Config / replace_corrupt overwrite -> physical-only tombstone, NO SeqEntry::Delete.
                            let rec = DeleteRecord::physical_only(
                                prev.vol_id,
                                prev.needle_offset,
                                prev.seq,
                            );
                            if let Err(e) = self.append_delete_record(rec) {
                                replies.push(BatchReply::Unit(item.reply, Err(e)));
                                continue;
                            }
                            wrote_deletes = true;
                            if let Some(old_p) = self.packs_cache.get_mut(&prev.vol_id) {
                                old_p.live_blobs = old_p.live_blobs.saturating_sub(1);
                                old_p.live_bytes = old_p.live_bytes.saturating_sub(prev.payload_len);
                                old_p.dead_bytes += prev.payload_len;
                                dirty_vols.insert(prev.vol_id);
                            }
                            seq_del_ops.push(prev.seq);
                            pending_deletes.push((
                                prev.vol_id,
                                prev.needle_offset,
                                prev.pack_version.needle_header_len(),
                                prev.payload_len,
                            ));
                        } else if item.id.kind == ObjectKind::Snapshots {
                            stats.snapshot_count += 1;
                        }

                        dirty_redb_local = true;
                        let new_loc = BlobLocation {
                            vol_id,
                            needle_offset: item.needle_offset,
                            payload_len: item.payload_len,
                            seq: item.seq,
                            pack_version: PackVersion::V2,
                        };
                        if let Some(p) = self.packs_cache.get_mut(&vol_id) {
                            p.total_blobs += 1;
                            p.live_blobs += 1;
                            p.live_bytes += item.payload_len;
                        }
                        overlay_blobs.insert(item.key.clone(), Some(new_loc));
                        blob_put_ops.push((item.key, new_loc));
                        seq_put_ops.push((
                            item.seq,
                            SeqEntryOp::Put,
                            item.source,
                            item.id.kind,
                            item.id.id,
                        ));
                        stats.last_modified_unix = now;
                        replies.push(BatchReply::Unit(item.reply, Ok(())));
                    }
                }
            }
        }

        for cmd in immediate_cmds {
            match cmd {
                ImmediateCommitCmd::PutLock { id, data, reply } => {
                    let exists = if let Some(&present) = overlay_locks.get(&id) {
                        present
                    } else {
                        locks_map.contains_key(&id)
                    };
                    if exists {
                        replies.push(BatchReply::Unit(
                            reply,
                            Err(StorageError::AlreadyExists(format!(
                                "lock {}",
                                hex::encode(id)
                            ))),
                        ));
                        continue;
                    }
                    overlay_locks.insert(id, true);
                    lock_put_ops.push((id, data));
                    stats.last_modified_unix = now;
                    dirty_redb_local = true;
                    replies.push(BatchReply::Unit(reply, Ok(())));
                }
                ImmediateCommitCmd::DeleteLock { id, reply } => {
                    let exists = if let Some(&present) = overlay_locks.get(&id) {
                        present
                    } else {
                        locks_map.contains_key(&id)
                    };
                    if !exists {
                        replies.push(BatchReply::Unit(
                            reply,
                            Err(StorageError::NotFound(format!("lock {}", hex::encode(id)))),
                        ));
                        continue;
                    }
                    overlay_locks.insert(id, false);
                    lock_del_ops.push(id);
                    dirty_redb_local = true;
                    replies.push(BatchReply::Unit(reply, Ok(())));
                }
                ImmediateCommitCmd::DeleteBlob { id, source, reply } => {
                    let key = id.to_db_key();
                    let cur_loc = if let Some(opt) = overlay_blobs.get(&key) {
                        *opt
                    } else {
                        blobs_map.get(&key).copied()
                    };
                    let Some(loc) = cur_loc else {
                        replies.push(BatchReply::Size(
                            reply,
                            Err(StorageError::NotFound(format!("blob {id:?}"))),
                        ));
                        continue;
                    };
                    // Site 3: Explicit DeleteBlob -> logical MRDEL002 + SeqEntryOp::Delete in same txn.
                    let delete_seq = self.seq_allocator.alloc_delete_seq();
                    let rec = match DeleteRecord::logical(
                        loc.vol_id,
                        loc.needle_offset,
                        loc.seq,
                        delete_seq,
                        id.kind,
                        id.id,
                        source.node_id(),
                        now,
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            replies.push(BatchReply::Size(reply, Err(StorageError::Format(e))));
                            continue;
                        }
                    };
                    if let Err(e) = self.append_delete_record(rec) {
                        replies.push(BatchReply::Size(reply, Err(e)));
                        continue;
                    }
                    wrote_deletes = true;
                    dirty_redb_local = true;
                    if let Some(p) = self.packs_cache.get_mut(&loc.vol_id) {
                        p.live_blobs = p.live_blobs.saturating_sub(1);
                        p.live_bytes = p.live_bytes.saturating_sub(loc.payload_len);
                        p.dead_bytes += loc.payload_len;
                        dirty_vols.insert(loc.vol_id);
                    }
                    if id.kind == ObjectKind::Snapshots {
                        stats.snapshot_count = stats.snapshot_count.saturating_sub(1);
                    }
                    stats.deletes_since_compaction += 1;
                    overlay_blobs.insert(key.clone(), None);
                    blob_del_ops.push(key);
                    seq_del_ops.push(loc.seq);
                    seq_put_ops.push((
                        delete_seq,
                        SeqEntryOp::Delete,
                        source,
                        id.kind,
                        id.id,
                    ));
                    pending_deletes.push((
                        loc.vol_id,
                        loc.needle_offset,
                        loc.pack_version.needle_header_len(),
                        loc.payload_len,
                    ));
                    replies.push(BatchReply::Size(reply, Ok(loc.payload_len)));
                }
            }
        }

        if self.cfg.durability == DurabilityMode::GroupCommit && wrote_deletes {
            let t = Instant::now();
            if let Err(e) = self.deletes_file.sync_data() {
                fail_replies(replies, &e.to_string());
                return;
            }
            crate::telemetry::record_writer_fdatasync(t.elapsed());
        }

        let mut dead_sealed_vols = Vec::new();
        for (&vid, prec) in &self.packs_cache {
            if prec.sealed && prec.live_blobs == 0 {
                dead_sealed_vols.push(vid);
            }
        }
        for vid in &dead_sealed_vols {
            self.packs_cache.remove(vid);
            dirty_vols.remove(vid);
        }
        let need_immediate_redb = !dead_sealed_vols.is_empty();

        self.refresh_watermark_active();
        recompute_stats_from_packs(&mut stats, &self.packs_cache);

        if dirty_redb_local || need_immediate_redb || !dirty_vols.is_empty() {
            let commit_res = self.index.write_txn(
                need_immediate_redb,
                |blobs_tbl, packs_tbl, locks_tbl, meta_tbl, seq_tbl, origins_tbl| {
                    for k in &blob_del_ops {
                        blobs_tbl
                            .remove(k.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for (k, loc) in &blob_put_ops {
                        blobs_tbl
                            .insert(k.as_slice(), loc.encode().as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for seq in &seq_del_ops {
                        seq_tbl
                            .remove(*seq)
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for &(seq, op, source, kind, sha) in &seq_put_ops {
                        let source_slot = intern_seq_origin(origins_tbl, seq_tbl, source)?;
                        let val = encode_seq_value(op, source_slot, kind, sha);
                        seq_tbl
                            .insert(seq, val.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for k in &lock_del_ops {
                        locks_tbl
                            .remove(k.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for (k, v) in &lock_put_ops {
                        locks_tbl
                            .insert(k.as_slice(), v.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for vid in &dead_sealed_vols {
                        packs_tbl
                            .remove(*vid)
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for vid in &dirty_vols {
                        if let Some(prec) = self.packs_cache.get(vid) {
                            packs_tbl
                                .insert(*vid, prec.encode().as_slice())
                                .map_err(|e| StorageError::Db(e.to_string()))?;
                        }
                    }
                    meta_tbl
                        .insert(META_WATERMARK, self.watermark.encode().as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                    meta_tbl
                        .insert(META_STATS, encode_stats(&stats).as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                    Ok(())
                },
            );
            if let Err(e) = commit_res {
                fail_replies(replies, &e.to_string());
                return;
            }
            if need_immediate_redb {
                self.dirty_redb = false;
                self.last_durable_redb = Instant::now();
            } else {
                self.dirty_redb = true;
            }
        }

        *self.stats.write() = stats.clone();

        if !dead_sealed_vols.is_empty() {
            let dead_set: HashSet<u64> = dead_sealed_vols.iter().copied().collect();
            self.deferred_punches
                .retain(|(v, _, _, _)| !dead_set.contains(v));
            let packs_dir = self.repo_dir.join("packs");
            {
                let _wg = self.io_lock.blocking_write();
                for vid in &dead_sealed_vols {
                    let p = packs_dir.join(pack_filename(*vid));
                    self.fd_cache.invalidate(&p);
                    if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
                        cache.invalidate_vol(rk, *vid);
                    }
                    let _ = fs::remove_file(&p);
                }
            }
            let _ = sync_dir(&packs_dir);
            let _ = self.compact_deletes_log_if_needed(DELETES_LOG_COMPACT_MIN_BYTES);
        }

        // Optional interior hole punching strictly AFTER deletes.log fdatasync AND redb commit!
        if self.cfg.punch_hole {
            let mut packs_clone = self.packs_cache.clone();
            if self
                .process_deferred_punches(pending_deletes, &mut packs_clone, &mut stats)
                .is_ok()
            {
                self.packs_cache = packs_clone;
            }
        }

        for r in replies {
            r.send();
        }
    }

    fn process_deferred_punches(
        &mut self,
        new_deletes: Vec<(u64, u64, u64, u64)>,
        packs_cache: &mut BTreeMap<u64, PackRecord>,
        stats: &mut RepoStats,
    ) -> Result<(), StorageError> {
        let mut candidates = std::mem::take(&mut self.deferred_punches);
        candidates.extend(new_deletes);
        if candidates.is_empty() {
            return Ok(());
        }

        let mut pinned_cache: HashMap<u64, bool> = HashMap::new();
        let mut touched_vols: HashSet<u64> = HashSet::new();
        let mut still_deferred: Vec<(u64, u64, u64, u64)> = Vec::new();

        for (vid, off, hdr_len, plen) in candidates {
            if plen < self.cfg.punch_hole_min_bytes || !packs_cache.contains_key(&vid) {
                continue;
            }
            let is_pinned = *pinned_cache.entry(vid).or_insert_with(|| {
                let _wg = self.io_lock.blocking_write();
                self.active_vol_pins.is_pinned(vid)
            });
            if is_pinned {
                still_deferred.push((vid, off, hdr_len, plen));
                continue;
            }
            let punched = self.punch_needle_hole_unpinned(vid, off, hdr_len, plen);
            if punched > 0
                && let Some(p) = packs_cache.get_mut(&vid)
            {
                p.punched_bytes += punched;
                touched_vols.insert(vid);
                crate::telemetry::record_punch_hole_reclaimed(punched);
            }
        }

        self.deferred_punches = still_deferred;
        if touched_vols.is_empty() {
            return Ok(());
        }

        for &vid in &touched_vols {
            let pack_path = self.repo_dir.join("packs").join(pack_filename(vid));
            if let Ok(meta) = fs::metadata(&pack_path)
                && let Some(p) = packs_cache.get_mut(&vid)
            {
                p.apparent_bytes = meta.len();
                p.allocated_bytes = file_allocated_bytes(&meta);
            }
        }

        recompute_stats_from_packs(stats, packs_cache);
        self.index.write_txn(false, |_, packs_tbl, _, meta_tbl, _, _| {
            for &vid in &touched_vols {
                if let Some(p) = packs_cache.get(&vid) {
                    packs_tbl
                        .insert(vid, p.encode().as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }
            meta_tbl
                .insert(META_STATS, encode_stats(stats).as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        })?;
        self.dirty_redb = true;
        *self.stats.write() = stats.clone();
        Ok(())
    }

    fn upgrade_deletes_log_to_v2(&mut self) -> Result<(), StorageError> {
        if self.deletes_log_version == DeletesLogVersion::V2 {
            return Ok(());
        }
        let cur_len = self.watermark.deletes_log_offset;
        let mut upgraded: Vec<DeleteRecord> = Vec::new();
        if cur_len > DELETES_LOG_HEADER_LEN_V1 as u64 {
            scan_deletes_log(
                &mut self.deletes_file,
                DeletesLogVersion::V1,
                DELETES_LOG_HEADER_LEN_V1 as u64,
                cur_len,
                |rec| {
                    upgraded.push(DeleteRecord::physical_only(
                        rec.vol_id,
                        rec.needle_offset,
                        rec.target_seq,
                    ));
                },
            )?;
        }

        let tmp_dir = self.repo_dir.join("tmp");
        fs::create_dir_all(&tmp_dir)?;
        let tmp_path = tmp_dir.join("deletes.log.tmp");
        let new_gen = self.watermark.deletes_log_gen.saturating_add(1);
        let new_offset = {
            let f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&tmp_path)?;
            let mut bw = BufWriter::with_capacity(IO_BUF_BYTES, f);
            bw.write_all(&DeletesLogHeader::new_v2(new_gen, self.min_retained_delete_seq).encode_v2())?;
            for rec in &upgraded {
                bw.write_all(&rec.encode_v2()?)?;
            }
            let inner = bw
                .into_inner()
                .map_err(|e| StorageError::Io(e.into_error()))?;
            inner.sync_data()?;
            DELETES_LOG_HEADER_LEN_V2 as u64 + (upgraded.len() as u64) * DELETE_RECORD_LEN_V2 as u64
        };

        let final_path = self.repo_dir.join("deletes.log");
        fs::rename(&tmp_path, &final_path)?;
        sync_dir(&self.repo_dir)?;

        let mut reopened = OpenOptions::new().read(true).write(true).open(&final_path)?;
        reopened.seek(SeekFrom::Start(new_offset))?;
        self.deletes_file = reopened;
        self.deletes_log_version = DeletesLogVersion::V2;
        self.watermark.deletes_log_gen = new_gen;
        self.watermark.deletes_log_offset = new_offset;

        self.index.write_txn(true, |_, _, _, meta_tbl, _, _| {
            meta_tbl
                .insert(META_WATERMARK, self.watermark.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta_tbl
                .insert(
                    META_MIN_RETAINED_DELETE_SEQ,
                    self.min_retained_delete_seq.to_le_bytes().as_slice(),
                )
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        })?;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();
        Ok(())
    }

    fn append_delete_record(&mut self, rec: DeleteRecord) -> Result<(), StorageError> {
        if self.deletes_log_version == DeletesLogVersion::V1 {
            self.upgrade_deletes_log_to_v2()?;
        }
        let encoded = rec.encode_v2()?;
        self.deletes_file
            .seek(SeekFrom::Start(self.watermark.deletes_log_offset))?;
        self.deletes_file.write_all(&encoded)?;
        self.watermark.deletes_log_offset += encoded.len() as u64;
        Ok(())
    }

    fn punch_needle_hole_unpinned(
        &self,
        vol_id: u64,
        needle_offset: u64,
        needle_header_len: u64,
        payload_len: u64,
    ) -> u64 {
        let pack_path = self.repo_dir.join("packs").join(pack_filename(vol_id));
        let Ok(f) = OpenOptions::new().read(true).write(true).open(&pack_path) else {
            return 0;
        };
        punch_hole_interior(&f, needle_offset, needle_header_len, payload_len).unwrap_or(0)
    }

    fn drop_empty_sealed_packs(&mut self, vol_ids: &[u64]) -> Result<(u64, u64), StorageError> {
        let mut to_remove = Vec::new();
        let mut reclaimed = 0u64;
        for &vid in vol_ids {
            if let Some(prec) = self.packs_cache.get(&vid)
                && prec.sealed
                && prec.live_blobs == 0
            {
                reclaimed += prec.apparent_bytes;
                to_remove.push(vid);
            }
        }
        if to_remove.is_empty() {
            return Ok((0, 0));
        }

        for &vid in &to_remove {
            self.packs_cache.remove(&vid);
        }

        let mut st = self.stats.read().clone();
        st.last_compaction_unix = unix_now_secs();
        st.deletes_since_compaction = 0;
        recompute_stats_from_packs(&mut st, &self.packs_cache);

        self.index.write_txn(true, |_, packs_tbl, _, meta_tbl, _, _| {
            for &vid in &to_remove {
                packs_tbl
                    .remove(vid)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            meta_tbl
                .insert(META_STATS, encode_stats(&st).as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        })?;
        *self.stats.write() = st;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();

        let packs_dir = self.repo_dir.join("packs");
        let rm_set: HashSet<u64> = to_remove.iter().copied().collect();
        self.deferred_punches
            .retain(|(v, _, _, _)| !rm_set.contains(v));
        {
            let _wg = self.io_lock.blocking_write();
            for &vid in &to_remove {
                let p = packs_dir.join(pack_filename(vid));
                self.fd_cache.invalidate(&p);
                if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
                    cache.invalidate_vol(rk, vid);
                }
                let _ = fs::remove_file(&p);
            }
        }
        let _ = sync_dir(&packs_dir);
        let _ = self.compact_deletes_log_if_needed(DELETES_LOG_COMPACT_MIN_BYTES);
        Ok((to_remove.len() as u64, reclaimed))
    }

    fn compact_swap(
        &mut self,
        old_vol_ids: &[u64],
        new_vol_id: u64,
        tmp_path: &Path,
        copied: Vec<CopiedNeedle>,
        apparent_bytes: u64,
        allocated_bytes: u64,
    ) -> Result<u64, StorageError> {
        let packs_dir = self.repo_dir.join("packs");
        let new_pack_path = packs_dir.join(pack_filename(new_vol_id));
        fs::rename(tmp_path, &new_pack_path)?;
        sync_dir(&packs_dir)?;

        let now = unix_now_secs();
        let mut old_allocated_sum = 0u64;
        for &vid in old_vol_ids {
            if let Some(p) = self.packs_cache.get(&vid) {
                old_allocated_sum += p.allocated_bytes;
            }
        }

        // Check every copied entry against current `redb` blobs table in ONE read txn so
        // concurrent DELETEs during the copy phase are NOT resurrected!
        let lookup_keys: Vec<Vec<u8>> = copied.iter().map(|c| c.key.clone()).collect();
        let (blobs_map, _) = self.index.lookup_batch_state(&lookup_keys, &[])?;

        let mut live_remaps = Vec::new();
        let mut tombstones = Vec::new();
        let mut new_prec = PackRecord {
            sealed: true,
            pack_version: PackVersion::V2,
            total_blobs: copied.len() as u64,
            apparent_bytes,
            allocated_bytes,
            created_unix: now,
            sealed_unix: now,
            ..Default::default()
        };

        for c in copied {
            if let Some(loc) = blobs_map.get(&c.key)
                && loc.vol_id == c.old_vol_id
                && loc.needle_offset == c.old_offset
            {
                live_remaps.push((
                    c.key,
                    BlobLocation {
                        vol_id: new_vol_id,
                        needle_offset: c.new_offset,
                        payload_len: c.payload_len,
                        seq: c.seq,
                        pack_version: PackVersion::V2,
                    },
                ));
                new_prec.live_blobs += 1;
                new_prec.live_bytes += c.payload_len;
            } else {
                // Site 4: mid-compaction delete forwarding -> physical-only tombstone, NO SeqEntry::Delete.
                tombstones.push(DeleteRecord::physical_only(
                    new_vol_id,
                    c.new_offset,
                    c.seq,
                ));
                new_prec.dead_bytes += c.payload_len;
            }
        }

        for t in tombstones {
            self.append_delete_record(t)?;
        }
        let td = Instant::now();
        self.deletes_file.sync_data()?;
        crate::telemetry::record_writer_fdatasync(td.elapsed());

        let new_is_empty = new_prec.live_blobs == 0;
        for &old_vid in old_vol_ids {
            self.packs_cache.remove(&old_vid);
        }
        if !new_is_empty {
            self.packs_cache.insert(new_vol_id, new_prec);
        }
        self.refresh_watermark_active();

        let mut st = self.stats.read().clone();
        st.last_compaction_unix = now;
        st.deletes_since_compaction = 0;
        recompute_stats_from_packs(&mut st, &self.packs_cache);

        self.index.write_txn(true, |blobs_tbl, packs_tbl, _, meta_tbl, _, _| {
            for (k, loc) in &live_remaps {
                blobs_tbl
                    .insert(k.as_slice(), loc.encode().as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            for &old_vid in old_vol_ids {
                packs_tbl
                    .remove(old_vid)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            if !new_is_empty {
                packs_tbl
                    .insert(new_vol_id, new_prec.encode().as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            meta_tbl
                .insert(META_WATERMARK, self.watermark.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta_tbl
                .insert(META_STATS, encode_stats(&st).as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        })?;
        *self.stats.write() = st;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();

        let old_set: HashSet<u64> = old_vol_ids.iter().copied().collect();
        self.deferred_punches
            .retain(|(v, _, _, _)| !old_set.contains(v));
        {
            let _wg = self.io_lock.blocking_write();
            for &old_vid in old_vol_ids {
                let p = packs_dir.join(pack_filename(old_vid));
                self.fd_cache.invalidate(&p);
                if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
                    cache.invalidate_vol(rk, old_vid);
                }
                let _ = fs::remove_file(&p);
            }
            if new_is_empty {
                self.fd_cache.invalidate(&new_pack_path);
                let _ = fs::remove_file(&new_pack_path);
            }
        }
        let _ = sync_dir(&packs_dir);

        let _ = self.compact_deletes_log_if_needed(DELETES_LOG_COMPACT_MIN_BYTES);
        let new_alloc = if new_is_empty { 0 } else { allocated_bytes };
        Ok(old_allocated_sum.saturating_sub(new_alloc))
    }

    fn compact_deletes_log_if_needed(&mut self, min_bytes: u64) -> Result<bool, StorageError> {
        let cur_len = self.watermark.deletes_log_offset;
        let cur_hdr_len = self.deletes_log_version.header_len();
        if cur_len <= cur_hdr_len || cur_len < min_bytes {
            return Ok(false);
        }

        let upgraded_from_v1 = self.deletes_log_version == DeletesLogVersion::V1;
        let live_vols: HashSet<u64> = self.packs_cache.keys().copied().collect();
        let now = unix_now_secs();
        let max_age_secs = self.cfg.tombstone_max_age.as_secs();

        let mut total = 0u64;
        let mut kept_live_phys: Vec<DeleteRecord> = Vec::new();
        let mut logical_candidates: Vec<DeleteRecord> = Vec::new();
        let mut converted_to_logical = 0u64;
        let mut dropped_max_delete_seq = 0u64;
        let mut dropped_delete_seqs: Vec<u64> = Vec::new();

        scan_deletes_log(
            &mut self.deletes_file,
            self.deletes_log_version,
            cur_hdr_len,
            cur_len,
            |mut rec| {
                total += 1;
                if rec.vol_id != 0 && live_vols.contains(&rec.vol_id) {
                    kept_live_phys.push(if upgraded_from_v1 {
                        DeleteRecord::physical_only(rec.vol_id, rec.needle_offset, rec.target_seq)
                    } else {
                        rec
                    });
                } else if rec.is_logical() {
                    if rec.vol_id != 0 || rec.needle_offset != 0 || rec.target_seq != 0 {
                        rec.vol_id = 0;
                        rec.needle_offset = 0;
                        rec.target_seq = 0;
                        converted_to_logical += 1;
                    }
                    if now.saturating_sub(rec.created_unix) > max_age_secs {
                        dropped_max_delete_seq = dropped_max_delete_seq.max(rec.delete_seq);
                        dropped_delete_seqs.push(rec.delete_seq);
                    } else {
                        logical_candidates.push(rec);
                    }
                }
            },
        )?;

        // Enforce per-repo tombstone count cap (never drop live-pack physical records).
        let live_logical_count = kept_live_phys.iter().filter(|r| r.is_logical()).count();
        let max_logical_candidates = self
            .cfg
            .tombstone_max_entries
            .saturating_sub(live_logical_count);
        if logical_candidates.len() > max_logical_candidates {
            logical_candidates.sort_by_key(|r| r.delete_seq);
            let drop_count = logical_candidates.len() - max_logical_candidates;
            for rec in logical_candidates.drain(..drop_count) {
                dropped_max_delete_seq = dropped_max_delete_seq.max(rec.delete_seq);
                dropped_delete_seqs.push(rec.delete_seq);
            }
        }

        // Keep `min_retained_delete_seq` strictly contiguous if clock skew aged out a newer seq.
        if dropped_max_delete_seq > 0 {
            let mut remaining = Vec::with_capacity(logical_candidates.len());
            for rec in logical_candidates {
                if rec.delete_seq <= dropped_max_delete_seq {
                    dropped_delete_seqs.push(rec.delete_seq);
                } else {
                    remaining.push(rec);
                }
            }
            logical_candidates = remaining;
        }

        let mut kept = kept_live_phys;
        kept.extend(logical_candidates);

        let should_rewrite = (kept.len() as u64) * 2 < total
            || dropped_max_delete_seq > 0
            || upgraded_from_v1
            || converted_to_logical > 0;
        if !should_rewrite {
            self.deletes_file
                .seek(SeekFrom::Start(self.watermark.deletes_log_offset))?;
            return Ok(false);
        }

        let new_min_retained = self.min_retained_delete_seq.max(dropped_max_delete_seq);
        let tmp_dir = self.repo_dir.join("tmp");
        fs::create_dir_all(&tmp_dir)?;
        let tmp_path = tmp_dir.join("deletes.log.tmp");
        let new_gen = self.watermark.deletes_log_gen.saturating_add(1);
        let new_offset = {
            let f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&tmp_path)?;
            let mut bw = BufWriter::with_capacity(IO_BUF_BYTES, f);
            bw.write_all(&DeletesLogHeader::new_v2(new_gen, new_min_retained).encode_v2())?;
            for rec in &kept {
                bw.write_all(&rec.encode_v2()?)?;
            }
            let inner = bw
                .into_inner()
                .map_err(|e| StorageError::Io(e.into_error()))?;
            inner.sync_data()?;
            DELETES_LOG_HEADER_LEN_V2 as u64 + (kept.len() as u64) * DELETE_RECORD_LEN_V2 as u64
        };

        let final_path = self.repo_dir.join("deletes.log");
        fs::rename(&tmp_path, &final_path)?;
        sync_dir(&self.repo_dir)?;

        let mut reopened = OpenOptions::new().read(true).write(true).open(&final_path)?;
        reopened.seek(SeekFrom::Start(new_offset))?;
        self.deletes_file = reopened;
        self.deletes_log_version = DeletesLogVersion::V2;
        self.min_retained_delete_seq = new_min_retained;
        self.watermark.deletes_log_gen = new_gen;
        self.watermark.deletes_log_offset = new_offset;

        self.index.write_txn(true, |_, _, _, meta_tbl, seq_tbl, _| {
            for &dseq in &dropped_delete_seqs {
                seq_tbl
                    .remove(dseq)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            meta_tbl
                .insert(META_WATERMARK, self.watermark.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta_tbl
                .insert(
                    META_MIN_RETAINED_DELETE_SEQ,
                    new_min_retained.to_le_bytes().as_slice(),
                )
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        })?;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();
        Ok(true)
    }

    fn reindex(&mut self, preserve_locks: bool) -> Result<RebuildOutcome, StorageError> {
        let _ = self.deletes_file.sync_data();
        self.deferred_punches.clear();

        let _wg = self.io_lock.blocking_write();
        self.fd_cache.invalidate_prefix(&self.repo_dir);
        if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
            cache.invalidate_repo(rk);
        }

        let outcome = self.index.rebuild_exclusive(preserve_locks)?;
        self.watermark = outcome.watermark;
        self.min_retained_delete_seq = outcome.min_retained_delete_seq;
        self.deletes_log_version = outcome.deletes_log_version;
        self.packs_cache = Self::load_packs_map(&self.index)?;

        let mut del_f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.repo_dir.join("deletes.log"))?;
        del_f.seek(SeekFrom::Start(self.watermark.deletes_log_offset))?;
        self.deletes_file = del_f;

        *self.stats.write() = outcome.stats.clone();
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();
        Ok(outcome)
    }
}

enum BatchReply {
    Unit(oneshot::Sender<Result<(), StorageError>>, Result<(), StorageError>),
    Size(oneshot::Sender<Result<u64, StorageError>>, Result<u64, StorageError>),
}

impl BatchReply {
    fn send(self) {
        match self {
            Self::Unit(tx, res) => {
                let _ = tx.send(res);
            }
            Self::Size(tx, res) => {
                let _ = tx.send(res);
            }
        }
    }
}

fn fail_replies(replies: Vec<BatchReply>, msg: &str) {
    for r in replies {
        match r {
            BatchReply::Unit(tx, _) => {
                let _ = tx.send(Err(StorageError::Other(msg.to_string())));
            }
            BatchReply::Size(tx, _) => {
                let _ = tx.send(Err(StorageError::Other(msg.to_string())));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::pack_format::PACK_FILE_HEADER_LEN;
    use std::io::Read;

    fn test_cfg(pack_target_size: u64) -> LocalRepoConfig {
        LocalRepoConfig {
            pack_target_size,
            durability: DurabilityMode::GroupCommit,
            group_commit_window: Duration::ZERO,
            write_lanes: 4,
            stage_mem_limit: 64 * 1024,
            max_upload_size: 64 * 1024 * 1024,
            punch_hole: false,
            punch_hole_min_bytes: 1024 * 1024,
            tombstone_max_age: crate::config::DEFAULT_TOMBSTONE_MAX_AGE,
            tombstone_max_entries: crate::config::DEFAULT_TOMBSTONE_MAX_ENTRIES,
        }
    }

    fn make_empty_repo(dir: &Path) {
        fs::create_dir_all(dir.join("packs")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();
    }

    fn data_id(data: &[u8]) -> (ObjectId, [u8; 32]) {
        let d = sha256_bytes(data);
        (ObjectId::with_digest(ObjectKind::Data, d).unwrap(), d)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn crud_config_overwrite_locks_range_and_staged_file() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo1");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        let repo = LocalRepo::open(&repo_dir, test_cfg(1024 * 1024), Arc::clone(&fd_cache)).unwrap();

        // Empty list returns [] not error
        assert!(repo.list_blobs(ObjectKind::Data).unwrap().is_empty());
        assert!(matches!(repo.head_blob(&ObjectId::config()), Err(StorageError::NotFound(_))));

        // Config overwrite + delete
        repo.put_blob_bytes(ObjectId::config(), b"v1-config").await.unwrap();
        assert_eq!(repo.head_blob(&ObjectId::config()).unwrap(), 9);
        repo.put_blob_bytes(ObjectId::config(), b"v2-config-longer").await.unwrap();
        assert_eq!(
            repo.read_blob_range(&ObjectId::config(), 3, 6).await.unwrap(),
            Bytes::from_static(b"config")
        );

        // Staged > stage_mem_limit (128 KiB > 64 KiB)
        let big = vec![0x5Au8; 128 * 1024];
        let (big_id, _) = data_id(&big);
        repo.put_blob_bytes(big_id, &big).await.unwrap();
        // Temp dir must be empty after staged upload completes
        assert_eq!(fs::read_dir(repo_dir.join("tmp")).unwrap().count(), 0);

        // Streamed sub-range read matches exact slice
        let mut rx = repo.stream_blob_range(&big_id, 1000, 5000).await.unwrap();
        let mut streamed = Vec::new();
        while let Some(chunk) = rx.recv().await {
            streamed.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(streamed, big[1000..6000]);

        // Immutable overwrite -> AlreadyExists (403)
        assert!(matches!(
            repo.put_blob_bytes(big_id, &big).await,
            Err(StorageError::AlreadyExists(_))
        ));

        // Bad SHA-256 -> ChecksumMismatch (400), never written
        let (wrong_id, _) = data_id(b"expected");
        assert!(matches!(
            repo.put_blob_bytes(wrong_id, b"actual").await,
            Err(StorageError::ChecksumMismatch)
        ));

        // Locks CRUD + missing lock -> NotFound (404)
        let lock_bytes = br#"{"lock":"1"}"#;
        let lock_sha = sha256_bytes(lock_bytes);
        let lock_id = ObjectId::with_digest(ObjectKind::Locks, lock_sha).unwrap();
        assert!(matches!(repo.head_blob(&lock_id), Err(StorageError::NotFound(_))));
        repo.put_blob_bytes(lock_id, lock_bytes).await.unwrap();
        assert_eq!(repo.head_blob(&lock_id).unwrap(), lock_bytes.len() as u64);
        assert_eq!(repo.list_blobs(ObjectKind::Locks).unwrap().len(), 1);
        repo.delete_blob(&lock_id).await.unwrap();
        assert!(matches!(repo.head_blob(&lock_id), Err(StorageError::NotFound(_))));

        // Delete config -> must NOT resurrect v1-config after full rebuild!
        repo.delete_blob(&ObjectId::config()).await.unwrap();
        repo.close().await.unwrap();

        fs::remove_file(repo_dir.join("index.redb")).unwrap();
        let reopened = LocalRepo::open(&repo_dir, test_cfg(1024 * 1024), fd_cache).unwrap();
        assert!(matches!(reopened.head_blob(&ObjectId::config()), Err(StorageError::NotFound(_))));
        assert_eq!(reopened.head_blob(&big_id).unwrap(), big.len() as u64);
        reopened.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pack_rolling_dead_unlink_and_disposable_db_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo_roll");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        // Small pack target size so writes roll across multiple packs cleanly.
        let cfg = test_cfg(4096);
        let repo = LocalRepo::open(&repo_dir, cfg.clone(), Arc::clone(&fd_cache)).unwrap();

        let p1 = vec![0x11u8; 3000];
        let p2 = vec![0x22u8; 3000];
        let p3 = vec![0x33u8; 3000];
        let (id1, _) = data_id(&p1);
        let (id2, _) = data_id(&p2);
        let (id3, _) = data_id(&p3);

        repo.put_blob_bytes(id1, &p1).await.unwrap();
        repo.put_blob_bytes(id2, &p2).await.unwrap(); // rolls pack 1 -> pack 2
        repo.put_blob_bytes(id3, &p3).await.unwrap(); // rolls pack 2 -> pack 3

        let packs = repo.list_packs().unwrap();
        assert_eq!(packs.len(), 3);
        assert!(packs[0].sealed);
        assert!(packs[1].sealed);
        assert!(!packs[2].sealed);

        // Delete id1 -> sealed pack 1 becomes empty and is O(1) unlinked automatically!
        repo.delete_blob(&id1).await.unwrap();
        assert!(!repo_dir.join("packs").join(pack_filename(packs[0].vol_id)).exists());
        assert_eq!(repo.list_packs().unwrap().len(), 2);

        // Delete id2 -> pack 2 also unlinked!
        repo.delete_blob(&id2).await.unwrap();
        assert_eq!(repo.list_packs().unwrap().len(), 1);
        // Compact deletes.log (tombstones from unlinked packs 1 & 2 exceed 50%)
        assert!(repo.compact_deletes_log(1).await.unwrap());

        // Now test watermark incremental catch-up:
        // Save a copy of index.redb while pack 3 has only id3, then write id4 and delete id3,
        // flush files, close, restore older index.redb snapshot -> fast catch-up must replay both!
        repo.flush().await.unwrap();
        let old_db_bytes = fs::read(repo_dir.join("index.redb")).unwrap();

        let p4 = vec![0x44u8; 1500];
        let (id4, _) = data_id(&p4);
        repo.put_blob_bytes(id4, &p4).await.unwrap();
        repo.delete_blob(&id3).await.unwrap();
        repo.close().await.unwrap();

        // Roll back index.redb to pre-(id4/del id3) watermark
        fs::write(repo_dir.join("index.redb"), &old_db_bytes).unwrap();
        let caught_up = LocalRepo::open(&repo_dir, cfg.clone(), Arc::clone(&fd_cache)).unwrap();
        assert!(matches!(caught_up.head_blob(&id3), Err(StorageError::NotFound(_))));
        assert_eq!(caught_up.head_blob(&id4).unwrap(), 1500);
        assert_eq!(caught_up.read_blob_range(&id4, 0, 1500).await.unwrap(), Bytes::from(p4.clone()));
        caught_up.close().await.unwrap();

        // Corrupt index.redb -> auto full rebuild heals!
        fs::write(repo_dir.join("index.redb"), b"corrupt garbage bytes").unwrap();
        let rebuilt = LocalRepo::open(&repo_dir, cfg.clone(), Arc::clone(&fd_cache)).unwrap();
        assert!(matches!(rebuilt.head_blob(&id3), Err(StorageError::NotFound(_))));
        assert_eq!(rebuilt.head_blob(&id4).unwrap(), 1500);
        let vr = rebuilt.verify(CancellationToken::new(), None).await.unwrap();
        assert!(vr.corrupt_items.is_empty());
        assert_eq!(vr.blobs_verified, 1);
        rebuilt.close().await.unwrap();

        // Append torn needle tail to active pack and torn delete record to deletes.log -> open heals!
        let active_pack = fs::read_dir(repo_dir.join("packs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let clean_pack_len = fs::metadata(&active_pack).unwrap().len();
        {
            let mut f = OpenOptions::new().append(true).open(&active_pack).unwrap();
            f.write_all(&crate::storage::pack_format::TOC_MARKER_V2).unwrap();
            f.write_all(&[0xDEu8; 17]).unwrap();
        }
        let clean_del_len = fs::metadata(repo_dir.join("deletes.log")).unwrap().len();
        {
            let mut df = OpenOptions::new()
                .append(true)
                .open(repo_dir.join("deletes.log"))
                .unwrap();
            df.write_all(&[0xAAu8; 11]).unwrap();
        }
        let healed = LocalRepo::open(&repo_dir, cfg, fd_cache).unwrap();
        assert_eq!(fs::metadata(&active_pack).unwrap().len(), clean_pack_len);
        assert_eq!(
            fs::metadata(repo_dir.join("deletes.log")).unwrap().len(),
            clean_del_len
        );
        assert_eq!(healed.head_blob(&id4).unwrap(), 1500);
        healed.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn punch_hole_and_nonblocking_compaction_and_verify_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo_punch");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        let mut cfg = test_cfg(64 * 1024 * 1024);
        cfg.punch_hole = true;
        cfg.punch_hole_min_bytes = 1024 * 1024;

        let repo = LocalRepo::open(&repo_dir, cfg.clone(), Arc::clone(&fd_cache)).unwrap();

        let small_a = vec![0xAAu8; 8192];
        let big_b = vec![0xBBu8; 2 * 1024 * 1024];
        let small_c = vec![0xCCu8; 8192];
        let (id_a, _) = data_id(&small_a);
        let (id_b, _) = data_id(&big_b);
        let (id_c, _) = data_id(&small_c);

        repo.put_blob_bytes(id_a, &small_a).await.unwrap();
        repo.put_blob_bytes(id_b, &big_b).await.unwrap();
        repo.put_blob_bytes(id_c, &small_c).await.unwrap();

        // Delete big_b -> punches interior hole without corrupting small_a or small_c!
        repo.delete_blob(&id_b).await.unwrap();
        assert_eq!(repo.read_blob_range(&id_a, 0, 8192).await.unwrap(), Bytes::from(small_a.clone()));
        assert_eq!(repo.read_blob_range(&id_c, 0, 8192).await.unwrap(), Bytes::from(small_c.clone()));
        let vr = repo.verify(CancellationToken::new(), None).await.unwrap();
        assert!(vr.corrupt_items.is_empty());
        assert_eq!(vr.blobs_verified, 2);

        // Seal active pack first.
        let sealed_vid = repo.seal_if_dirty().await.unwrap().unwrap();
        let pstat = repo.get_pack(sealed_vid).unwrap().unwrap();
        if pstat.punched_bytes > 0 {
            assert!(pstat.reclaimable_bytes < 16 * 1024);
            assert!(pstat.allocated_bytes < pstat.apparent_bytes);
        }

        // Targeted compaction compacts the pack regardless of ratio.
        let crep = repo
            .compact(
                CompactOptions {
                    target_vol_id: Some(sealed_vid),
                    dead_ratio_threshold: 0.50,
                    min_reclaimable_bytes: 0,
                    seal_active_if_dirty: false,
                },
                CancellationToken::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(crep.packs_compacted, 1);
        assert_eq!(crep.needles_copied, 2);

        // Verify reindex preserves compacted state
        let rb = repo.reindex().await.unwrap();
        assert_eq!(rb.stats.pack_count, 1);
        assert_eq!(rb.stats.logical_bytes, 16384);

        // Flip a byte inside small_a's payload on disk and verify verify() detects bit-rot!
        let loc_a = repo.index.get_blob(&id_a).unwrap().unwrap();
        let pack_p = repo_dir.join("packs").join(pack_filename(loc_a.vol_id));
        {
            let mut pf = OpenOptions::new().read(true).write(true).open(&pack_p).unwrap();
            let target = loc_a.needle_offset + NEEDLE_HEADER_LEN_V2 as u64 + 10;
            pf.seek(SeekFrom::Start(target)).unwrap();
            let mut b = [0u8; 1];
            pf.read_exact(&mut b).unwrap();
            pf.seek(SeekFrom::Start(target)).unwrap();
            pf.write_all(&[b[0] ^ 0xFF]).unwrap();
            pf.sync_data().unwrap();
        }
        let vr2 = repo.verify(CancellationToken::new(), None).await.unwrap();
        assert_eq!(vr2.corrupt_items.len(), 1);
        assert_eq!(vr2.blobs_verified, 1);
        repo.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_group_commit_and_mid_compaction_delete_stays_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo_conc");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        let mut cfg = test_cfg(64 * 1024 * 1024);
        cfg.group_commit_window = Duration::from_millis(5);
        let repo = Arc::new(LocalRepo::open(&repo_dir, cfg.clone(), Arc::clone(&fd_cache)).unwrap());

        // Concurrent PUTs coalesce cleanly under group commit.
        let mut futs = Vec::new();
        let mut ids = Vec::new();
        for i in 0u32..16 {
            let payload = vec![(i as u8).wrapping_add(1); 1024];
            let (id, _) = data_id(&payload);
            ids.push((id, payload.clone()));
            let r = Arc::clone(&repo);
            futs.push(tokio::spawn(async move {
                r.put_blob_bytes(id, &payload).await.unwrap();
            }));
        }
        for f in futs {
            f.await.unwrap();
        }
        assert_eq!(repo.list_blobs(ObjectKind::Data).unwrap().len(), 16);

        // Seal active pack and test direct CompactSwap mid-compaction delete forwarding:
        let old_vid = repo.seal_if_dirty().await.unwrap().unwrap();

        // Simulate copy phase snapshot BEFORE delete arrives:
        let entries = repo.index.list_blobs_in_pack(old_vid).unwrap();
        let new_vid = repo.reserve_vol_id();

        let tmp_path = repo_dir.join("tmp").join(format!("compact-{new_vid:016x}.mrpk"));
        let mut out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .unwrap();
        out_file.write_all(&PackFileHeader::new_v2(new_vid).encode()).unwrap();
        let mut write_off = PACK_FILE_HEADER_LEN as u64;
        let mut toc = Vec::new();
        let mut copied = Vec::new();
        for (kind, dig_opt, loc) in entries {
            let dig = dig_opt.unwrap();
            let nh = NeedleHeader::new(kind, loc.seq, loc.payload_len, dig).unwrap();
            let payload = repo
                .read_blob_range(&ObjectId::with_digest(kind, dig).unwrap(), 0, loc.payload_len)
                .await
                .unwrap();
            out_file.write_all(&nh.encode_v2().unwrap()).unwrap();
            out_file.write_all(&payload).unwrap();
            toc.push(TocEntry {
                needle_offset: write_off,
                payload_len: loc.payload_len,
                seq: loc.seq,
                kind,
                id_len: nh.id_len,
                sha256: dig,
                source_node_id: nh.source_node_id,
            });
            copied.push(CopiedNeedle {
                key: make_blob_key(kind, nh.id_len, &dig),
                new_offset: write_off,
                old_vol_id: old_vid,
                old_offset: loc.needle_offset,
                payload_len: loc.payload_len,
                seq: loc.seq,
            });
            write_off += NEEDLE_HEADER_LEN_V2 as u64 + loc.payload_len;
        }
        write_pack_toc_and_footer_versioned(&out_file, PackVersion::V2, write_off, toc).unwrap();
        out_file.sync_data().unwrap();
        let meta = out_file.metadata().unwrap();

        // Delete item[0] concurrently BEFORE CompactSwap runs!
        repo.delete_blob(&ids[0].0).await.unwrap();

        let (tx_swap, rx_swap) = oneshot::channel();
        repo.commit_tx
            .send(CommitCmd::CompactSwap {
                old_vol_ids: vec![old_vid],
                new_vol_id: new_vid,
                tmp_path,
                copied,
                apparent_bytes: meta.len(),
                allocated_bytes: file_allocated_bytes(&meta),
                reply: tx_swap,
            })
            .unwrap();
        rx_swap.await.unwrap().unwrap();

        // item[0] MUST remain deleted both now and after full reindex!
        assert!(matches!(repo.head_blob(&ids[0].0), Err(StorageError::NotFound(_))));
        assert_eq!(repo.list_blobs(ObjectKind::Data).unwrap().len(), 15);
        repo.reindex().await.unwrap();
        assert!(matches!(repo.head_blob(&ids[0].0), Err(StorageError::NotFound(_))));
        assert_eq!(repo.list_blobs(ObjectKind::Data).unwrap().len(), 15);

        repo.close().await.unwrap();
    }

    #[tokio::test]
    async fn s3fifo_cache_caches_small_ranges_bypasses_large_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("cache-repo");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(32));
        let s3fifo = Arc::new(S3FifoCache::new(4 * 1024 * 1024));
        let rk = ObjectRepo {
            group: "grp".to_string(),
            repo: "repo".to_string(),
        };
        let repo = LocalRepo::open_with_cache(
            &repo_dir,
            test_cfg(64 * 1024 * 1024),
            fd_cache,
            Some(Arc::clone(&s3fifo)),
            Some(rk.clone()),
        )
        .unwrap();

        let small_data = vec![0x42u8; 4096];
        let small_sha = sha256_bytes(&small_data);
        let small_id = ObjectId::with_digest(ObjectKind::Index, small_sha).unwrap();
        repo.put_blob_bytes(small_id, &small_data).await.unwrap();

        let large_data = vec![0x99u8; 300 * 1024];
        let large_sha = sha256_bytes(&large_data);
        let large_id = ObjectId::with_digest(ObjectKind::Data, large_sha).unwrap();
        repo.put_blob_bytes(large_id, &large_data).await.unwrap();

        // First read misses and inserts <= 256KiB slice.
        assert_eq!(
            repo.read_blob_range(&small_id, 0, small_data.len() as u64)
                .await
                .unwrap()
                .as_ref(),
            &small_data[..]
        );
        let st1 = s3fifo.detailed_stats();
        assert_eq!(st1.misses, 1);
        assert_eq!(st1.entries, 1);

        // Second read (via stream_blob_range too) hits Small queue!
        let mut rx = repo
            .stream_blob_range(&small_id, 0, small_data.len() as u64)
            .await
            .unwrap();
        let streamed = rx.recv().await.unwrap().unwrap();
        assert_eq!(streamed.as_ref(), &small_data[..]);
        let st2 = s3fifo.detailed_stats();
        assert_eq!(st2.hits_small, 1);

        // Reading > 256KiB bypasses S3FifoCache completely.
        let mut lrx = repo
            .stream_blob_range(&large_id, 0, large_data.len() as u64)
            .await
            .unwrap();
        let mut got_large = Vec::new();
        while let Some(chunk) = lrx.recv().await {
            got_large.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got_large, large_data);
        let st3 = s3fifo.detailed_stats();
        assert_eq!(st3.entries, 1);
        assert_eq!(st3.misses, 1);

        // Verify bypasses cache and invalidates cached repo entries.
        let report = repo.verify(CancellationToken::new(), None).await.unwrap();
        assert_eq!(report.corrupt_count(), 0);
        assert_eq!(s3fifo.detailed_stats().entries, 0);

        repo.close().await.unwrap();
    }

    #[tokio::test]
    async fn seq_index_origins_deletes_compaction_and_v2_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("seq-repo");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(32));

        let peer_id = [0x77u8; 16];
        let peer_source = WriteSource::Peer(peer_id);
        let repo = LocalRepo::open(&repo_dir, test_cfg(4096), Arc::clone(&fd_cache)).unwrap();
        // seq 1: local config
        repo.put_blob_bytes(ObjectId::config(), b"cfg-v1").await.unwrap();

        let d1 = vec![0xA1u8; 2500];
        let d1_id = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(&d1)).unwrap();
        let d2 = vec![0xB2u8; 2500];
        let d2_id = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(&d2)).unwrap();
        let d3 = vec![0xC3u8; 512];
        let d3_id = ObjectId::with_digest(ObjectKind::Snapshots, sha256_bytes(&d3)).unwrap();

        // seq 2: local data d1
        repo.put_blob_bytes(d1_id, &d1).await.unwrap();
        // seq 3: replicated data d2 (rolls pack 1 -> sealed!)
        repo.put_replicated_blob_bytes(d2_id, &d2, peer_source)
            .await
            .unwrap();
        // seq 4: local snapshot d3
        repo.put_blob_bytes(d3_id, &d3).await.unwrap();
        // seq 5: local config overwrite (physical-only tombstone for seq 1, NO SeqEntry::Delete)
        repo.put_blob_bytes(ObjectId::config(), b"cfg-v2").await.unwrap();

        // local_only=true skips peer_source d2 and displaced seq 1.
        let (max_s, local_entries) = repo.list_seq_since(0, 100, true).unwrap();
        assert_eq!(max_s, repo.max_seq().unwrap());
        let local_kinds: Vec<ObjectKind> = local_entries.iter().map(|e| e.kind).collect();
        assert_eq!(
            local_kinds,
            vec![ObjectKind::Data, ObjectKind::Snapshots, ObjectKind::Config]
        );
        assert_eq!(local_entries[0].sha256, d1_id.id);
        assert_eq!(local_entries[1].sha256, d3_id.id);
        assert_eq!(local_entries[2].source, WriteSource::Local);

        // local_only=false returns peer-origin d2 too.
        let (_, all_entries) = repo.list_seq_since(0, 100, false).unwrap();
        assert_eq!(all_entries.len(), 4);
        assert_eq!(all_entries[1].source, peer_source);
        assert_eq!(all_entries[1].sha256, d2_id.id);

        // Delete d1 -> emits logical Delete entry at delete_seq; compaction preserves Put origins
        // AND retains the logical Delete tombstone!
        repo.delete_blob(&d1_id).await.unwrap();
        let (_, after_del) = repo.list_seq_since(0, 100, true).unwrap();
        assert_eq!(after_del.len(), 3);
        assert_eq!(after_del[2].op, SeqEntryOp::Delete);
        assert_eq!(after_del[2].sha256, d1_id.id);
        assert_eq!(after_del[2].source, WriteSource::Local);
        let pre_compact_seqs: Vec<u64> = after_del.iter().map(|e| e.seq).collect();

        repo.compact(
            CompactOptions {
                dead_ratio_threshold: 0.1,
                min_reclaimable_bytes: 1,
                seal_active_if_dirty: true,
                ..Default::default()
            },
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();

        let (_, after_compact) = repo.list_seq_since(0, 100, true).unwrap();
        assert_eq!(
            after_compact.iter().map(|e| e.seq).collect::<Vec<_>>(),
            pre_compact_seqs
        );

        // Downgrade META_SCHEMA_VERSION to 2 and reopen -> automatic TOC rebuild restores exact
        // peer_source Put origin AND retained Delete entry!
        repo.index
            .write_txn(true, |_, _, _, meta_tbl, _, _| {
                meta_tbl
                    .insert(
                        crate::storage::redb_index::META_SCHEMA_VERSION,
                        2u32.to_le_bytes().as_slice(),
                    )
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                Ok(())
            })
            .unwrap();
        repo.close().await.unwrap();

        let reopened_idx = RedbIndex::open_or_rebuild(&repo_dir).unwrap();
        assert!(reopened_idx.rebuilt);
        let (_, _, rebuilt_all, _) = reopened_idx
            .index
            .list_seq_since_for_peer(None, 0, 100)
            .unwrap();
        assert_eq!(rebuilt_all.len(), 4); // d2 (Peer), d3 (Local), config (Local), Delete d1 (Local)
        assert!(rebuilt_all
            .iter()
            .any(|e| e.op == SeqEntryOp::Put && e.sha256 == d2_id.id && e.source == peer_source));
        assert!(rebuilt_all
            .iter()
            .any(|e| e.op == SeqEntryOp::Put && e.sha256 == d3_id.id && e.source == WriteSource::Local));
        assert!(rebuilt_all
            .iter()
            .any(|e| e.op == SeqEntryOp::Put && e.kind == ObjectKind::Config));
        assert!(rebuilt_all
            .iter()
            .any(|e| e.op == SeqEntryOp::Delete && e.sha256 == d1_id.id && e.source == WriteSource::Local));
        // Excluding peer_id filters out d2 but keeps Local entries including Delete d1.
        let (_, _, for_peer, _) = reopened_idx
            .index
            .list_seq_since_for_peer(Some(peer_id), 0, 100)
            .unwrap();
        assert!(!for_peer.iter().any(|e| e.sha256 == d2_id.id));
        assert_eq!(for_peer.len(), 3);
        reopened_idx.index.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deletes_log_v1_auto_upgrades_and_tombstone_compaction_advances_floor() {
        use crate::storage::pack_format::{read_deletes_log_header, DELETES_LOG_HEADER_LEN_V1};
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("del-upgrade-repo");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(32));

        // Seed a legacy MRDEL001 deletes.log before opening LocalRepo.
        let mut df = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(repo_dir.join("deletes.log"))
            .unwrap();
        df.write_all(&DeletesLogHeader::new_v1(1).encode_v1())
            .unwrap();
        df.sync_data().unwrap();
        assert_eq!(
            fs::metadata(repo_dir.join("deletes.log")).unwrap().len(),
            DELETES_LOG_HEADER_LEN_V1 as u64
        );

        let mut cfg = test_cfg(4096);
        cfg.write_lanes = 1; // deterministic pack rolling for packs 1 and 2
        cfg.tombstone_max_entries = 1; // keep only 1 logical tombstone after pack reclaim
        let repo = LocalRepo::open(&repo_dir, cfg, Arc::clone(&fd_cache)).unwrap();

        let p1 = vec![0x11u8; 3000];
        let p2 = vec![0x22u8; 3000];
        let p3 = vec![0x33u8; 3000];
        let (id1, _) = data_id(&p1);
        let (id2, _) = data_id(&p2);
        let (id3, _) = data_id(&p3);
        let peer_id = [0x44u8; 16];

        repo.put_blob_bytes(id1, &p1).await.unwrap();
        repo.put_blob_bytes(id2, &p2).await.unwrap();
        repo.put_blob_bytes(id3, &p3).await.unwrap();

        // Deleting id1 auto-upgrades MRDEL001 -> MRDEL002 and unlinks empty sealed pack 1.
        repo.delete_blob(&id1).await.unwrap();
        let mut f_check = File::open(repo_dir.join("deletes.log")).unwrap();
        assert_eq!(
            read_deletes_log_header(&mut f_check).unwrap().version,
            DeletesLogVersion::V2
        );
        // Deleting id2 with peer source unlinks pack 2, creating a 2nd logical-only tombstone.
        repo.delete_blob_with_source(&id2, WriteSource::Peer(peer_id))
            .await
            .unwrap();

        // Compaction converts reclaimed records to logical-only and prunes the lowest delete_seq
        // to honor tombstone_max_entries = 1, advancing min_retained_delete_seq!
        assert!(repo.compact_deletes_log(1).await.unwrap());
        let min_ret = repo.min_retained_delete_seq();
        assert!(min_ret > 0, "expected min_retained_delete_seq to advance");

        let mut f_after = File::open(repo_dir.join("deletes.log")).unwrap();
        let hdr_after = read_deletes_log_header(&mut f_after).unwrap();
        assert_eq!(hdr_after.version, DeletesLogVersion::V2);
        assert_eq!(hdr_after.min_retained_delete_seq, min_ret);

        // Only the newer Delete (id2) remains in seq_index; older Delete (id1) was pruned.
        let (_, ret_after, entries, _) = repo.list_seq_since_for_peer(None, 0, 100).unwrap();
        assert_eq!(ret_after, min_ret);
        assert!(!entries.iter().any(|e| e.op == SeqEntryOp::Delete && e.sha256 == id1.id));
        assert!(entries.iter().any(|e| {
            e.op == SeqEntryOp::Delete
                && e.sha256 == id2.id
                && e.source == WriteSource::Peer(peer_id)
        }));
        repo.close().await.unwrap();
    }

    #[tokio::test]
    async fn stream_blob_uncached_bypasses_s3fifo_for_small_and_large_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("uncached-stream-repo");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(32));
        let s3fifo = Arc::new(S3FifoCache::new(16 * 1024 * 1024));
        let rk = ObjectRepo {
            group: "friends".to_string(),
            repo: "laptop".to_string(),
        };

        let repo = LocalRepo::open_with_cache(
            &repo_dir,
            test_cfg(1024 * 1024),
            Arc::clone(&fd_cache),
            Some(Arc::clone(&s3fifo)),
            Some(rk),
        )
        .unwrap();

        let small_data = vec![0x42u8; 4096];
        let (small_id, _) = data_id(&small_data);
        repo.put_blob_bytes(small_id, &small_data).await.unwrap();

        let large_data = vec![0x99u8; 600 * 1024];
        let (large_id, _) = data_id(&large_data);
        repo.put_blob_bytes(large_id, &large_data).await.unwrap();

        let (small_len, small_first, small_rx) = repo.stream_blob_uncached(&small_id).await.unwrap();
        assert_eq!(small_len, small_data.len() as u64);
        assert!(small_rx.is_none());
        assert_eq!(small_first.as_ref(), &small_data[..]);

        let (large_len, large_first, large_rx) = repo.stream_blob_uncached(&large_id).await.unwrap();
        assert_eq!(large_len, large_data.len() as u64);
        let mut got_large = large_first.to_vec();
        let mut rx = large_rx.expect("large blob should stream remainder");
        while let Some(chunk) = rx.recv().await {
            got_large.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got_large, large_data);

        let st = s3fifo.detailed_stats();
        assert_eq!(st.entries, 0);
        assert_eq!(st.misses, 0);
        assert_eq!(st.hits_small, 0);
        assert_eq!(st.hits_main, 0);

        // Corrupt the small blob's needle header magic and verify stream_blob_uncached rejects it.
        let (pack_path, needle_off, _) = repo.debug_blob_disk_location(&small_id).unwrap();
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pack_path)
                .unwrap();
            f.seek(SeekFrom::Start(needle_off)).unwrap();
            f.write_all(b"BAD!").unwrap();
            f.flush().unwrap();
        }
        fd_cache.invalidate_prefix(&repo_dir);
        assert!(matches!(
            repo.stream_blob_uncached(&small_id).await,
            Err(StorageError::Corrupt(_))
        ));

        repo.close().await.unwrap();
    }

    #[tokio::test]
    async fn upload_stager_and_commit_replicated_blob_mem_spill_and_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("stager-repo");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(32));
        // stage_mem_limit = 64 KiB
        let repo = LocalRepo::open(&repo_dir, test_cfg(1024 * 1024), Arc::clone(&fd_cache)).unwrap();

        // In-memory staging (<= 64 KiB)
        let small = vec![0x31u8; 16 * 1024];
        let (small_id, small_sha) = data_id(&small);
        let mut stager_mem = repo.begin_upload_stage(Some(small.len() as u64));
        stager_mem.write_chunk(&small[..4096]).await.unwrap();
        stager_mem.write_chunk(&small[4096..]).await.unwrap();
        let staged_mem = stager_mem.finish().await.unwrap();
        assert_eq!(staged_mem.len(), small.len() as u64);
        assert_eq!(staged_mem.sha256(), small_sha);
        assert!(matches!(staged_mem.payload, StagedPayload::Mem(_)));
        repo.commit_staged_replicated_blob(
            small_id,
            Some(small.len() as u64),
            staged_mem,
            false,
            WriteSource::Peer([0x11u8; 16]),
        )
        .await
        .unwrap();
        assert_eq!(
            repo.read_blob_range(&small_id, 0, small.len() as u64)
                .await
                .unwrap()
                .as_ref(),
            &small[..]
        );

        // Duplicate immutable commit returns AlreadyExists
        let mut stager_dup = repo.begin_upload_stage(Some(small.len() as u64));
        stager_dup.write_chunk(&small).await.unwrap();
        let staged_dup = stager_dup.finish().await.unwrap();
        assert!(matches!(
            repo.commit_staged_replicated_blob(
                small_id,
                Some(small.len() as u64),
                staged_dup,
                false,
                WriteSource::Peer([0x11u8; 16]),
            )
            .await,
            Err(StorageError::AlreadyExists(_))
        ));

        // Checksum mismatch is rejected
        let (wrong_id, _) = data_id(b"different");
        let mut stager_bad = repo.begin_upload_stage(Some(5));
        stager_bad.write_chunk(b"hello").await.unwrap();
        let staged_bad = stager_bad.finish().await.unwrap();
        assert!(matches!(
            repo.commit_staged_replicated_blob(
                wrong_id,
                Some(5),
                staged_bad,
                false,
                WriteSource::Peer([0x11u8; 16]),
            )
            .await,
            Err(StorageError::ChecksumMismatch)
        ));

        // Spilled staging (> 64 KiB)
        let big = vec![0x7Au8; 150 * 1024];
        let (big_id, big_sha) = data_id(&big);
        let mut stager_file = repo.begin_upload_stage(Some(big.len() as u64));
        for chunk in big.chunks(32 * 1024) {
            stager_file.write_chunk(chunk).await.unwrap();
        }
        let staged_file = stager_file.finish().await.unwrap();
        assert_eq!(staged_file.len(), big.len() as u64);
        assert_eq!(staged_file.sha256(), big_sha);
        assert!(matches!(staged_file.payload, StagedPayload::File { .. }));
        repo.commit_staged_replicated_blob(
            big_id,
            Some(big.len() as u64),
            staged_file,
            false,
            WriteSource::Peer([0x11u8; 16]),
        )
        .await
        .unwrap();
        assert_eq!(fs::read_dir(repo_dir.join("tmp")).unwrap().count(), 0);
        assert_eq!(
            repo.read_blob_range(&big_id, 0, big.len() as u64)
                .await
                .unwrap()
                .as_ref(),
            &big[..]
        );

        repo.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn slow_streaming_read_does_not_block_writes_or_pack_unlink() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("slow-read-vs-write");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        // Small pack target so large_a and sealable_b live in separate packs.
        let repo = Arc::new(
            LocalRepo::open(&repo_dir, test_cfg(600 * 1024), Arc::clone(&fd_cache)).unwrap(),
        );
        let mut large_a = vec![0u8; 700 * 1024];
        for (i, b) in large_a.iter_mut().enumerate() {
            *b = (i.wrapping_mul(17) & 0xff) as u8;
        }
        let (id_a, _) = data_id(&large_a);
        repo.put_blob_bytes(id_a, &large_a).await.unwrap();
        repo.seal_if_dirty().await.unwrap();

        let sealable_b = vec![0x55u8; 1024];
        let (id_b, _) = data_id(&sealable_b);
        repo.put_blob_bytes(id_b, &sealable_b).await.unwrap();
        let pack_b_vid = repo.seal_if_dirty().await.unwrap().unwrap();

        // Start a streaming read of >256 KiB and DO NOT drain `rx` yet (simulates stalled client).
        let mut rx = repo
            .stream_blob_range(&id_a, 0, large_a.len() as u64)
            .await
            .unwrap();
        let first_chunk = rx.recv().await.unwrap().unwrap();
        let mut got = first_chunk.to_vec();

        // Delete sealed pack_b (triggers `io_lock.blocking_write()` + unlink) and perform new PUTs
        // while `rx` stays paused mid-stream!
        let start = Instant::now();
        repo.delete_blob(&id_b).await.unwrap();
        assert!(
            !repo_dir
                .join("packs")
                .join(pack_filename(pack_b_vid))
                .exists()
        );
        for i in 0u8..8 {
            let p = vec![0xA0 + i; 2048];
            let (id, _) = data_id(&p);
            repo.put_blob_bytes(id, &p).await.unwrap();
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "writes took too long while streaming read was paused: {:?}",
            start.elapsed()
        );

        // Resume and drain paused stream -> all bytes must remain intact.
        while let Some(chunk) = rx.recv().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, large_a);
        repo.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_multi_lane_writes_and_crash_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("multi-lane-repo");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        let mut cfg = test_cfg(64 * 1024 * 1024);
        cfg.write_lanes = 4;
        cfg.stage_mem_limit = 64 * 1024; // >64 KiB spills to tmp/ and exercises copy_file_range
        let repo = Arc::new(LocalRepo::open(&repo_dir, cfg.clone(), Arc::clone(&fd_cache)).unwrap());

        let seed = b"seed-blob";
        let (seed_id, _) = data_id(seed);
        repo.put_blob_bytes(seed_id, seed).await.unwrap();
        repo.flush().await.unwrap();
        let old_db_bytes = fs::read(repo_dir.join("index.redb")).unwrap();

        // Launch 16 concurrent writes: 12 unique blobs (6 spilled >64 KiB + 6 in-mem) + 4 duplicates.
        let mut unique_items = Vec::new();
        for i in 0u8..12 {
            let len = if i < 6 { 128 * 1024 + i as usize * 31 } else { 4096 + i as usize * 13 };
            let payload = vec![0x30 + i; len];
            let (id, _) = data_id(&payload);
            unique_items.push((id, payload));
        }

        let mut futs = Vec::new();
        for (i, (id, payload)) in unique_items.iter().enumerate() {
            let r = Arc::clone(&repo);
            let id = *id;
            let p1 = payload.clone();
            futs.push(tokio::spawn(async move {
                let res = r.put_blob_bytes(id, &p1).await;
                (i, false, res)
            }));
            if i < 4 {
                let r2 = Arc::clone(&repo);
                let p2 = payload.clone();
                futs.push(tokio::spawn(async move {
                    let res = r2.put_blob_bytes(id, &p2).await;
                    (i, true, res)
                }));
            }
        }
        let mut ok_per_unique = [0usize; 12];
        for f in futs {
            let (idx, _is_dup_task, res) = f.await.unwrap();
            match res {
                Ok(()) => ok_per_unique[idx] += 1,
                Err(StorageError::AlreadyExists(_)) => {}
                Err(e) => panic!("unexpected error on concurrent write: {e}"),
            }
        }
        assert!(ok_per_unique.iter().all(|&c| c == 1));
        assert_eq!(repo.list_blobs(ObjectKind::Data).unwrap().len(), 13);
        let lanes_used = repo.scheduler.lock().lanes.len();
        assert!(
            lanes_used > 1,
            "expected >1 write lane under contention, got {lanes_used}"
        );

        // Verify contiguous strictly increasing unique seqs in SEQ_INDEX_TABLE.
        let (max_local, entries, has_more) = repo.list_local_seq_since(0, 1000).unwrap();
        assert!(!has_more);
        assert_eq!(entries.len(), 13);
        let mut prev_seq = 0;
        let mut seen_seqs = HashSet::new();
        for e in &entries {
            assert!(e.seq > prev_seq);
            assert!(seen_seqs.insert(e.seq));
            prev_seq = e.seq;
        }
        assert_eq!(prev_seq, max_local);

        let vr = repo.verify(CancellationToken::new(), None).await.unwrap();
        assert!(vr.corrupt_items.is_empty());
        assert_eq!(vr.blobs_verified, 13);

        // Simulate abrupt crash BEFORE close() seals extra lanes: copy flushed multi-lane packs +
        // older index.redb snapshot into `crash_dir` and reopen to verify fast catch-up!
        repo.flush().await.unwrap();
        let crash_dir = dir.path().join("crash-copy");
        make_empty_repo(&crash_dir);
        for ent in fs::read_dir(repo_dir.join("packs")).unwrap() {
            let ent = ent.unwrap();
            fs::copy(ent.path(), crash_dir.join("packs").join(ent.file_name())).unwrap();
        }
        fs::copy(repo_dir.join("deletes.log"), crash_dir.join("deletes.log")).unwrap();
        fs::write(crash_dir.join("index.redb"), &old_db_bytes).unwrap();

        repo.close().await.unwrap();

        let idx_res = RedbIndex::open_or_rebuild(&crash_dir).unwrap();
        assert!(!idx_res.rebuilt, "multi-lane crash recovery must use incremental catch-up");
        assert_eq!(idx_res.caught_up_needles, 12);
        idx_res.index.close_without_flush();

        let recovered = LocalRepo::open(&crash_dir, cfg, fd_cache).unwrap();
        assert_eq!(recovered.list_blobs(ObjectKind::Data).unwrap().len(), 13);
        let vr_rec = recovered.verify(CancellationToken::new(), None).await.unwrap();
        assert!(vr_rec.corrupt_items.is_empty());
        assert_eq!(vr_rec.blobs_verified, 13);
        recovered.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mid_batch_pack_rotation_preserves_all_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("mid-batch-rotate");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        // 1 lane + group_commit_window forces multiple pack-overflowing blobs into the same
        // pending batch, exercising batch splitting and pre-batch sealing.
        let mut cfg = test_cfg(4096);
        cfg.write_lanes = 1;
        cfg.group_commit_window = Duration::from_millis(15);
        let repo = Arc::new(LocalRepo::open(&repo_dir, cfg, fd_cache).unwrap());

        let mut items = Vec::new();
        for i in 0u8..4 {
            let p = vec![0x60 + i; 3000];
            let (id, _) = data_id(&p);
            items.push((id, p));
        }

        let mut futs = Vec::new();
        for (id, p) in &items {
            let r = Arc::clone(&repo);
            let id = *id;
            let p = p.clone();
            futs.push(tokio::spawn(async move {
                r.put_blob_bytes(id, &p).await.unwrap();
            }));
        }
        for f in futs {
            f.await.unwrap();
        }

        assert_eq!(repo.list_blobs(ObjectKind::Data).unwrap().len(), 4);
        let packs = repo.list_packs().unwrap();
        assert_eq!(packs.len(), 4);
        assert!(packs[0].sealed);
        assert!(packs[1].sealed);
        assert!(packs[2].sealed);
        assert!(!packs[3].sealed);

        let vr = repo.verify(CancellationToken::new(), None).await.unwrap();
        assert!(vr.corrupt_items.is_empty());
        assert_eq!(vr.blobs_verified, 4);
        repo.close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn punch_hole_defers_while_streaming_reader_active() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("punch-defer");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(64));

        let mut cfg = test_cfg(64 * 1024 * 1024);
        cfg.punch_hole = true;
        cfg.punch_hole_min_bytes = 512 * 1024;
        let repo = LocalRepo::open(&repo_dir, cfg, fd_cache).unwrap();

        let mut big = vec![0u8; 6 * 1024 * 1024];
        for (i, b) in big.iter_mut().enumerate() {
            *b = ((i * 29 + 3) & 0xff) as u8;
        }
        let (big_id, _) = data_id(&big);
        repo.put_blob_bytes(big_id, &big).await.unwrap();

        let keep = vec![0x7Eu8; 8192];
        let (keep_id, _) = data_id(&keep);
        repo.put_blob_bytes(keep_id, &keep).await.unwrap();

        // Open a streaming read on `big_id` and pause after receiving the first chunk.
        let mut rx = repo
            .stream_blob_range(&big_id, 0, big.len() as u64)
            .await
            .unwrap();
        let mut got = rx.recv().await.unwrap().unwrap().to_vec();

        // Delete `big_id` while the streaming reader holds a VolReadPin -> hole punch must defer!
        repo.delete_blob(&big_id).await.unwrap();
        let packs_mid = repo.list_packs().unwrap();
        assert_eq!(packs_mid[0].punched_bytes, 0);

        // Drain the rest of the stream: NO zeroed blocks!
        while let Some(chunk) = rx.recv().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, big);

        // Once the stream dropped its pin, flush() drains `deferred_punches` and punches the hole.
        repo.flush().await.unwrap();
        let packs_after = repo.list_packs().unwrap();
        // On filesystems supporting FALLOC_FL_PUNCH_HOLE, punched_bytes > 0; on unsupported FS it's 0.
        assert!(packs_after[0].allocated_bytes <= packs_after[0].apparent_bytes);

        let vr = repo.verify(CancellationToken::new(), None).await.unwrap();
        assert!(vr.corrupt_items.is_empty());
        assert_eq!(vr.blobs_verified, 1);
        repo.close().await.unwrap();
    }
}
