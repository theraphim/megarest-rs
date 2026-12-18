//! Local packed repository engine: concurrent staging, `writer_actor` group commit,
//! `Range` streaming reads, opt-in `FALLOC_FL_PUNCH_HOLE`, non-blocking compaction, and verification.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use redb::ReadableTable;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, RwLock, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::cache::{CACHE_MAX_RANGE_BYTES, CacheKey, S3FifoCache};
use crate::config::{DurabilityMode, StorageConfig};
use crate::hash::{Sha256Hasher, sha256_bytes};

use super::fd_cache::{
    advise_dontneed_range, file_allocated_bytes, pread_exact, pread_exact_into,
    punch_hole_interior, sync_dir, FdCache,
};
use super::pack_format::{
    pack_filename, scan_deletes_log, scan_pack_needles, write_pack_toc_and_footer, DeleteRecord,
    DeletesLogHeader, NeedleHeader, PackFileHeader, TocEntry, DELETES_LOG_HEADER_LEN,
    NEEDLE_HEADER_LEN, PACK_FILE_HEADER_LEN,
};
use super::redb_index::{
    encode_seq_value, encode_stats, make_blob_key, recompute_stats_from_packs, BlobLocation,
    KindHashesPage, PackRecord, RebuildOutcome, RedbIndex, SeqEntry, Watermark, WriteOrigin,
    META_STATS, META_WATERMARK,
};
use super::{
    unix_now_secs, BlobEntry, CompactOptions, CompactProgress, CompactReport, ObjectId,
    ObjectKind, ObjectRepo, PackSummary, RepoStats, StorageError, VerifyProgress, VerifyReport,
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
    pub stage_mem_limit: u64,
    pub max_upload_size: u64,
    pub punch_hole: bool,
    pub punch_hole_min_bytes: u64,
}

impl LocalRepoConfig {
    pub fn from_storage(storage: &StorageConfig, pack_target_size: u64) -> Self {
        Self {
            pack_target_size,
            durability: storage.durability,
            group_commit_window: storage.group_commit_window,
            stage_mem_limit: storage.stage_mem_limit,
            max_upload_size: storage.max_upload_size,
            punch_hole: storage.punch_hole,
            punch_hole_min_bytes: storage.punch_hole_min_bytes,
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
    kind: ObjectKind,
    new_offset: u64,
    old_vol_id: u64,
    old_offset: u64,
    payload_len: u64,
    seq: u64,
}

enum WriterCmd {
    PutBlob {
        id: ObjectId,
        payload: StagedPayload,
        actual_sha256: [u8; 32],
        origin: WriteOrigin,
        replace_corrupt: bool,
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    DeleteBlob {
        id: ObjectId,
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
    ReserveVolId {
        reply: oneshot::Sender<u64>,
    },
    SealIfDirty {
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
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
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
    compact_lock: tokio::sync::Mutex<()>,
    stats: Arc<parking_lot::RwLock<RepoStats>>,
    writer_tx: mpsc::Sender<WriterCmd>,
    writer_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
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
        cfg: LocalRepoConfig,
        fd_cache: Arc<FdCache>,
        cache: Option<Arc<S3FifoCache>>,
        repo_key: Option<ObjectRepo>,
        read_io_sem: Arc<Semaphore>,
    ) -> Result<Self, StorageError> {
        let repo_dir = repo_dir.into();
        let repo_key = repo_key.map(Arc::new);
        let open_res = RedbIndex::open_or_rebuild(&repo_dir)?;
        let index = Arc::new(open_res.index);
        let stats = Arc::new(parking_lot::RwLock::new(open_res.stats));
        let io_lock = Arc::new(RwLock::new(()));
        let active_vol_pins = Arc::new(ActiveVolPins::default());

        let actor_state = WriterActorState::open(
            repo_dir.clone(),
            cfg.clone(),
            Arc::clone(&index),
            Arc::clone(&fd_cache),
            cache.clone(),
            repo_key.clone(),
            Arc::clone(&io_lock),
            Arc::clone(&active_vol_pins),
            Arc::clone(&stats),
            open_res.watermark,
            open_res.max_vol_id,
        )?;

        let (writer_tx, writer_rx) = mpsc::channel(256);
        let writer_handle = tokio::task::spawn_blocking(move || {
            actor_state.run(writer_rx);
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
            compact_lock: tokio::sync::Mutex::new(()),
            stats,
            writer_tx,
            writer_handle: tokio::sync::Mutex::new(Some(writer_handle)),
            closed: AtomicBool::new(false),
        })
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
            let mut hbuf = [0u8; NEEDLE_HEADER_LEN];
            pread_exact_into(&file, loc.needle_offset, &mut hbuf)?;
            let hdr = NeedleHeader::decode(&hbuf)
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
        self.put_blob_from_reader_with_origin(
            id,
            Some(data.len() as u64),
            cursor,
            WriteOrigin::Local,
            false,
        )
        .await
    }

    pub async fn put_replicated_blob_bytes(
        &self,
        id: ObjectId,
        data: &[u8],
    ) -> Result<(), StorageError> {
        let cursor = std::io::Cursor::new(data);
        self.put_blob_from_reader_with_origin(
            id,
            Some(data.len() as u64),
            cursor,
            WriteOrigin::Replicated,
            false,
        )
        .await
    }

    pub async fn put_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
    ) -> Result<(), StorageError> {
        self.put_blob_from_reader_with_origin(id, expected_len, reader, WriteOrigin::Local, false)
            .await
    }

    pub async fn put_replicated_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
    ) -> Result<(), StorageError> {
        self.put_blob_from_reader_with_origin(
            id,
            expected_len,
            reader,
            WriteOrigin::Replicated,
            false,
        )
        .await
    }

    /// Replaces a corrupt or missing pack blob from a verified replicated payload,
    /// appending a fresh needle, tombstoning the corrupt offset, and evicting caches.
    pub async fn heal_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        reader: R,
    ) -> Result<(), StorageError> {
        if id.kind == ObjectKind::Locks {
            return Err(StorageError::InvalidInput(
                "heal_blob_from_reader does not support locks".to_string(),
            ));
        }
        self.put_blob_from_reader_with_origin(
            id,
            expected_len,
            reader,
            WriteOrigin::Replicated,
            true,
        )
        .await?;
        self.flush().await?;
        self.fd_cache.invalidate_prefix(&self.repo_dir);
        if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
            cache.invalidate_repo(rk);
        }
        Ok(())
    }

    pub async fn heal_blob_bytes(&self, id: ObjectId, data: &[u8]) -> Result<(), StorageError> {
        let cursor = std::io::Cursor::new(data);
        self.heal_blob_from_reader(id, Some(data.len() as u64), cursor)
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
    ) -> Result<(), StorageError> {
        if id.kind == ObjectKind::Locks {
            return Err(StorageError::InvalidInput(
                "commit_staged_replicated_blob does not support locks".to_string(),
            ));
        }
        self.commit_staged_non_lock_blob(
            id,
            expected_len,
            staged,
            WriteOrigin::Replicated,
            replace_corrupt,
        )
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
        origin: WriteOrigin,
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
        if !replace_corrupt && id.kind.is_immutable() && self.index.get_blob(&id)?.is_some() {
            return Err(StorageError::AlreadyExists(format!("{id:?}")));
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

        let actual_sha = staged.sha256();
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriterCmd::PutBlob {
                id,
                payload: staged.payload,
                actual_sha256: actual_sha,
                origin,
                replace_corrupt,
                reply: tx,
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    async fn put_blob_from_reader_with_origin<R: AsyncRead + Unpin>(
        &self,
        id: ObjectId,
        expected_len: Option<u64>,
        mut reader: R,
        origin: WriteOrigin,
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

        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            if self.index.get_lock_size(&digest)?.is_some() {
                return Err(StorageError::AlreadyExists(format!(
                    "lock {}",
                    hex::encode(digest)
                )));
            }
            let staged = self.stage_upload(&mut reader, expected_len).await?;
            if staged.sha256() != digest {
                return Err(StorageError::ChecksumMismatch);
            }
            let data = match staged.payload {
                StagedPayload::Mem(v) => v,
                StagedPayload::File { guard, .. } => fs::read(guard.path())?,
            };
            let (tx, rx) = oneshot::channel();
            self.writer_tx
                .send(WriterCmd::PutLock {
                    id: digest,
                    data,
                    reply: tx,
                })
                .await
                .map_err(|_| StorageError::Cancelled)?;
            return rx.await.map_err(|_| StorageError::Cancelled)?;
        }

        if !replace_corrupt && id.kind.is_immutable() && self.index.get_blob(&id)?.is_some() {
            return Err(StorageError::AlreadyExists(format!("{id:?}")));
        }

        let staged = self.stage_upload(&mut reader, expected_len).await?;
        self.commit_staged_non_lock_blob(id, expected_len, staged, origin, replace_corrupt)
            .await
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
                .checked_add(NEEDLE_HEADER_LEN as u64)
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
        let abs_offset = loc
            .needle_offset
            .checked_add(NEEDLE_HEADER_LEN as u64)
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

        let bytes = tokio::task::spawn_blocking(move || {
            let _pin = pin;
            if full_verified_read {
                let total = NEEDLE_HEADER_LEN
                    .checked_add(target)
                    .ok_or_else(|| StorageError::InvalidInput("read length overflow".to_string()))?;
                let raw = pread_exact(&file, needle_offset, total)?;
                let hdr_arr: &[u8; NEEDLE_HEADER_LEN] = raw[..NEEDLE_HEADER_LEN]
                    .try_into()
                    .map_err(|_| StorageError::Corrupt("short needle header".to_string()))?;
                let hdr = NeedleHeader::decode(hdr_arr).map_err(|e| {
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
                let payload = raw.slice(NEEDLE_HEADER_LEN..);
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

        let abs_start = loc
            .needle_offset
            .checked_add(NEEDLE_HEADER_LEN as u64)
            .and_then(|x| x.checked_add(start))
            .ok_or_else(|| StorageError::InvalidInput("offset overflow".to_string()))?;
        let validate_hdr = start == 0;
        let expected_kind = id.kind;
        let expected_id = id.id;
        let expected_len = loc.payload_len;
        let needle_offset = loc.needle_offset;
        let first_len = len.min(IO_BUF_BYTES as u64) as usize;

        // Read/validate header and first chunk synchronously BEFORE returning Ok(rx) so missing/
        // corrupt pack files can be transparently healed before HTTP response headers are committed.
        let file_first = Arc::clone(&file);
        let first_chunk = tokio::task::spawn_blocking(move || -> Result<Bytes, StorageError> {
            if validate_hdr {
                let mut hbuf = [0u8; NEEDLE_HEADER_LEN];
                pread_exact_into(&file_first, needle_offset, &mut hbuf)?;
                let hdr = NeedleHeader::decode(&hbuf).map_err(|e| {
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

        let file_first = Arc::clone(&file);
        let first_chunk = tokio::task::spawn_blocking(move || -> Result<Bytes, StorageError> {
            let total = NEEDLE_HEADER_LEN
                .checked_add(first_len)
                .ok_or_else(|| StorageError::InvalidInput("read length overflow".to_string()))?;
            let raw = pread_exact(&file_first, needle_offset, total)?;
            let hdr_arr: &[u8; NEEDLE_HEADER_LEN] = raw[..NEEDLE_HEADER_LEN]
                .try_into()
                .map_err(|_| StorageError::Corrupt("short needle header".to_string()))?;
            let hdr = NeedleHeader::decode(hdr_arr)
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
                Ok(raw.slice(NEEDLE_HEADER_LEN..))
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
            .checked_add(NEEDLE_HEADER_LEN as u64)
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
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Cancelled);
        }
        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            let (tx, rx) = oneshot::channel();
            self.writer_tx
                .send(WriterCmd::DeleteLock {
                    id: digest,
                    reply: tx,
                })
                .await
                .map_err(|_| StorageError::Cancelled)?;
            rx.await.map_err(|_| StorageError::Cancelled)??;
            return Ok(0);
        }

        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriterCmd::DeleteBlob {
                id: *id,
                reply: tx,
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    pub async fn flush(&self) -> Result<(), StorageError> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriterCmd::FlushNow { reply: tx })
            .await
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    pub async fn compact_deletes_log(&self, min_bytes: u64) -> Result<bool, StorageError> {
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriterCmd::CompactDeletesLog {
                min_bytes,
                reply: tx,
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    /// Rebuilds `index.redb` cleanly from disk packs and `deletes.log` while preserving locks.
    pub async fn reindex(&self) -> Result<RebuildOutcome, StorageError> {
        let _compact_guard = self.compact_lock.lock().await;
        let (tx, rx) = oneshot::channel();
        self.writer_tx
            .send(WriterCmd::Reindex {
                preserve_locks: true,
                reply: tx,
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;
        rx.await.map_err(|_| StorageError::Cancelled)?
    }

    /// Non-blocking incremental compaction: copies live verified needles to `tmp/compact-*.mrpk`
    /// without stalling concurrent `POST`/`GET`/`DELETE`, then commits an atomic swap in `writer_actor`.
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
            let (tx, rx) = oneshot::channel();
            self.writer_tx
                .send(WriterCmd::SealIfDirty { reply: tx })
                .await
                .map_err(|_| StorageError::Cancelled)?;
            let _ = rx.await.map_err(|_| StorageError::Cancelled)??;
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
            self.writer_tx
                .send(WriterCmd::DropEmptySealedPacks {
                    vol_ids: dead_vol_ids,
                    reply: tx,
                })
                .await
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
                    self.writer_tx
                        .send(WriterCmd::DropEmptySealedPacks {
                            vol_ids: vec![pack.vol_id],
                            reply: tx,
                        })
                        .await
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

            let (tx_vid, rx_vid) = oneshot::channel();
            self.writer_tx
                .send(WriterCmd::ReserveVolId { reply: tx_vid })
                .await
                .map_err(|_| StorageError::Cancelled)?;
            let new_vol_id = rx_vid.await.map_err(|_| StorageError::Cancelled)?;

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
                out_file.write_all(&PackFileHeader { vol_id: new_vol_id }.encode())?;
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

                    let mut hbuf = [0u8; NEEDLE_HEADER_LEN];
                    if let Err(e) = pread_exact_into(&src_file, loc.needle_offset, &mut hbuf) {
                        tracing::error!(vol_id = pack_vol_id, offset = loc.needle_offset, error = %e, "compact: unreadable needle header, dropping");
                        damaged += 1;
                        continue;
                    }
                    let Ok(hdr) = NeedleHeader::decode(&hbuf) else {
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
                    let new_nh = NeedleHeader::new(kind, loc.seq, hdr.payload_len, hdr.sha256)?;
                    out_file.write_all(&new_nh.encode()?)?;

                    let mut hasher = Sha256Hasher::new();
                    let mut rem = hdr.payload_len;
                    let mut cur = loc.needle_offset + NEEDLE_HEADER_LEN as u64;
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
                    });
                    copied.push(CopiedNeedle {
                        key,
                        kind,
                        new_offset: header_pos,
                        old_vol_id: pack_vol_id,
                        old_offset: loc.needle_offset,
                        payload_len: hdr.payload_len,
                        seq: loc.seq,
                    });
                    write_off = header_pos + NEEDLE_HEADER_LEN as u64 + hdr.payload_len;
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
                write_pack_toc_and_footer(&inner_file, write_off, toc)?;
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
                self.writer_tx
                    .send(WriterCmd::DropEmptySealedPacks {
                        vol_ids: vec![pack.vol_id],
                        reply: tx,
                    })
                    .await
                    .map_err(|_| StorageError::Cancelled)?;
                let (unlinked, reclaimed) = rx.await.map_err(|_| StorageError::Cancelled)??;
                report.packs_unlinked += unlinked;
                report.reclaimed_bytes += reclaimed;
            } else {
                let final_tmp = tmp_guard.disarm().expect("armed guard");
                let (tx, rx) = oneshot::channel();
                self.writer_tx
                    .send(WriterCmd::CompactSwap {
                        old_vol_ids: vec![pack.vol_id],
                        new_vol_id,
                        tmp_path: final_tmp,
                        copied: copy_res.copied,
                        apparent_bytes: copy_res.apparent_bytes,
                        allocated_bytes: copy_res.allocated_bytes,
                        reply: tx,
                    })
                    .await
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
            let mut by_vol: BTreeMap<u64, Vec<(ObjectKind, Option<[u8; 32]>, BlobLocation)>> =
                BTreeMap::new();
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
                        let mut hbuf = [0u8; NEEDLE_HEADER_LEN];
                        pread_exact_into(&f, loc.needle_offset, &mut hbuf)
                            .map_err(|e| format!("read header at {}: {e}", loc.needle_offset))?;
                        let hdr = NeedleHeader::decode(&hbuf)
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
                        let mut cur = loc.needle_offset + NEEDLE_HEADER_LEN as u64;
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
        let (tx, rx) = oneshot::channel();
        if self
            .writer_tx
            .send(WriterCmd::Shutdown { reply: tx })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
        if let Some(handle) = self.writer_handle.lock().await.take() {
            let _ = handle.await;
        }
        self.fd_cache.invalidate_prefix(&self.repo_dir);
        if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
            cache.invalidate_repo(rk);
        }
        self.index.close();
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

struct WriterActorState {
    repo_dir: PathBuf,
    cfg: LocalRepoConfig,
    index: Arc<RedbIndex>,
    fd_cache: Arc<FdCache>,
    cache: Option<Arc<S3FifoCache>>,
    repo_key: Option<Arc<ObjectRepo>>,
    io_lock: Arc<RwLock<()>>,
    active_vol_pins: Arc<ActiveVolPins>,
    stats: Arc<parking_lot::RwLock<RepoStats>>,
    watermark: Watermark,
    next_vol_id: u64,
    active_file: Option<File>,
    deletes_file: File,
    deferred_punches: Vec<(u64, u64, u64)>,
    dirty_redb: bool,
    last_durable_redb: Instant,
}

impl WriterActorState {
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
        stats: Arc<parking_lot::RwLock<RepoStats>>,
        watermark: Watermark,
        max_vol_id: u64,
    ) -> Result<Self, StorageError> {
        let active_file = if watermark.active_vol_id != 0 {
            let p = repo_dir
                .join("packs")
                .join(pack_filename(watermark.active_vol_id));
            let mut f = OpenOptions::new().read(true).write(true).open(p)?;
            f.seek(SeekFrom::Start(watermark.active_vol_offset))?;
            Some(f)
        } else {
            None
        };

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
            stats,
            watermark,
            next_vol_id: max_vol_id.saturating_add(1).max(1),
            active_file,
            deletes_file,
            deferred_punches: Vec::new(),
            dirty_redb: false,
            last_durable_redb: Instant::now(),
        })
    }

    fn run(mut self, mut rx: mpsc::Receiver<WriterCmd>) {
        while let Some(first) = rx.blocking_recv() {
            if !is_batchable_cmd(&first) {
                if self.handle_single_cmd(first) {
                    break;
                }
                continue;
            }

            if self.cfg.durability == DurabilityMode::GroupCommit
                && !self.cfg.group_commit_window.is_zero()
                && rx.is_empty()
            {
                std::thread::sleep(self.cfg.group_commit_window);
            }

            let mut batch = vec![first];
            let mut batch_bytes = cmd_payload_bytes(&batch[0]);
            let mut deferred = None;

            while batch.len() < MAX_BATCH_COMMANDS && batch_bytes < MAX_BATCH_BYTES {
                match rx.try_recv() {
                    Ok(next) if is_batchable_cmd(&next) => {
                        batch_bytes = batch_bytes.saturating_add(cmd_payload_bytes(&next));
                        batch.push(next);
                    }
                    Ok(other) => {
                        deferred = Some(other);
                        break;
                    }
                    Err(_) => break,
                }
            }

            self.handle_batch(batch);

            if self.dirty_redb
                && self.last_durable_redb.elapsed() >= REDB_DURABLE_FLUSH_INTERVAL
                && self.index.flush_durable().is_ok()
            {
                self.dirty_redb = false;
                self.last_durable_redb = Instant::now();
            }

            if let Some(cmd) = deferred
                && self.handle_single_cmd(cmd)
            {
                break;
            }
        }

        if self.dirty_redb {
            let _ = self.index.flush_durable();
        }
        if let Some(f) = self.active_file.as_mut() {
            let _ = f.sync_data();
        }
        let _ = self.deletes_file.sync_data();
    }

    fn handle_single_cmd(&mut self, cmd: WriterCmd) -> bool {
        match cmd {
            WriterCmd::ReserveVolId { reply } => {
                let vid = self.next_vol_id;
                self.next_vol_id = self.next_vol_id.saturating_add(1);
                let _ = reply.send(vid);
                false
            }
            WriterCmd::SealIfDirty { reply } => {
                let _ = reply.send(self.seal_active_pack());
                false
            }
            WriterCmd::DropEmptySealedPacks { vol_ids, reply } => {
                let _ = reply.send(self.drop_empty_sealed_packs(&vol_ids));
                false
            }
            WriterCmd::CompactSwap {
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
            WriterCmd::Reindex {
                preserve_locks,
                reply,
            } => {
                let _ = reply.send(self.reindex(preserve_locks));
                false
            }
            WriterCmd::CompactDeletesLog { min_bytes, reply } => {
                let _ = reply.send(self.compact_deletes_log_if_needed(min_bytes));
                false
            }
            WriterCmd::FlushNow { reply } => {
                let res = self.flush_all_durable();
                let _ = reply.send(res);
                false
            }
            WriterCmd::Shutdown { reply } => {
                let res = self.flush_all_durable();
                let _ = reply.send(res);
                true
            }
            other => {
                self.handle_batch(vec![other]);
                false
            }
        }
    }

    fn flush_all_durable(&mut self) -> Result<(), StorageError> {
        if let Some(f) = self.active_file.as_mut() {
            let t = Instant::now();
            f.sync_data()?;
            crate::telemetry::record_writer_fdatasync(t.elapsed());
        }
        let td = Instant::now();
        self.deletes_file.sync_data()?;
        crate::telemetry::record_writer_fdatasync(td.elapsed());

        if self.cfg.punch_hole && !self.deferred_punches.is_empty() {
            if let Ok(list) = self.index.list_packs() {
                let mut packs_cache: BTreeMap<u64, PackRecord> = list
                    .into_iter()
                    .map(|s| {
                        (
                            s.vol_id,
                            PackRecord {
                                sealed: s.sealed,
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
                        )
                    })
                    .collect();
                let mut stats = self.stats.read().clone();
                let _ = self.process_deferred_punches(Vec::new(), &mut packs_cache, &mut stats);
            }
        }

        self.index.flush_durable()?;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();
        Ok(())
    }

    fn ensure_active_pack(&mut self) -> Result<u64, StorageError> {
        if self.watermark.active_vol_id != 0 {
            return Ok(self.watermark.active_vol_id);
        }
        let vid = self.next_vol_id;
        self.next_vol_id = self.next_vol_id.saturating_add(1);
        let packs_dir = self.repo_dir.join("packs");
        let pack_path = packs_dir.join(pack_filename(vid));
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&pack_path)?;
        f.write_all(&PackFileHeader { vol_id: vid }.encode())?;
        if self.cfg.durability == DurabilityMode::GroupCommit {
            let t = Instant::now();
            f.sync_data()?;
            crate::telemetry::record_writer_fdatasync(t.elapsed());
            sync_dir(&packs_dir)?;
        }
        let meta = f.metadata()?;
        let prec = PackRecord {
            sealed: false,
            apparent_bytes: meta.len(),
            allocated_bytes: file_allocated_bytes(&meta),
            created_unix: unix_now_secs(),
            ..Default::default()
        };
        let mut stats = self.stats.read().clone();
        stats.pack_count += 1;
        stats.apparent_bytes += prec.apparent_bytes;
        stats.allocated_bytes += prec.allocated_bytes;

        self.watermark.active_vol_id = vid;
        self.watermark.active_vol_offset = PACK_FILE_HEADER_LEN as u64;
        self.active_file = Some(f);

        self.index.write_txn(true, |_, packs_tbl, _, meta_tbl, _| {
            packs_tbl
                .insert(vid, prec.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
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
        Ok(vid)
    }

    fn seal_active_pack(&mut self) -> Result<Option<u64>, StorageError> {
        let vid = self.watermark.active_vol_id;
        if vid == 0 {
            return Ok(None);
        }
        let mut f = self
            .active_file
            .take()
            .ok_or_else(|| StorageError::Db("missing active_file handle on seal".to_string()))?;
        f.flush()?;
        let data_end = self.watermark.active_vol_offset;

        let mut entries = Vec::new();
        scan_pack_needles(&mut f, PACK_FILE_HEADER_LEN as u64, data_end, |off, nh| {
            entries.push(TocEntry {
                needle_offset: off,
                payload_len: nh.payload_len,
                seq: nh.seq,
                kind: nh.kind,
                id_len: nh.id_len,
                sha256: nh.sha256,
            });
        })?;

        f.seek(SeekFrom::Start(data_end))?;
        write_pack_toc_and_footer(&f, data_end, entries)?;
        let t = Instant::now();
        f.sync_data()?;
        crate::telemetry::record_writer_fdatasync(t.elapsed());
        let packs_dir = self.repo_dir.join("packs");
        sync_dir(&packs_dir)?;
        let meta = f.metadata()?;
        drop(f);

        let now = unix_now_secs();
        let mut prec = self
            .index
            .get_pack(vid)?
            .ok_or_else(|| StorageError::Db(format!("missing pack record {vid} on seal")))?;
        prec.sealed = true;
        prec.sealed_unix = now;
        prec.apparent_bytes = meta.len();
        prec.allocated_bytes = file_allocated_bytes(&meta);

        let is_empty = prec.live_blobs == 0;

        self.watermark.active_vol_id = 0;
        self.watermark.active_vol_offset = 0;

        let stats_out = self.index.write_txn(true, |_, packs_tbl, _, meta_tbl, _| {
            if is_empty {
                packs_tbl
                    .remove(vid)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            } else {
                packs_tbl
                    .insert(vid, prec.encode().as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            let mut all_packs = BTreeMap::new();
            for item in packs_tbl
                .iter()
                .map_err(|e| StorageError::Db(e.to_string()))?
            {
                let (k, v) = item.map_err(|e| StorageError::Db(e.to_string()))?;
                all_packs.insert(k.value(), PackRecord::decode(v.value())?);
            }
            let mut st = self.stats.read().clone();
            recompute_stats_from_packs(&mut st, &all_packs);
            meta_tbl
                .insert(META_WATERMARK, self.watermark.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta_tbl
                .insert(META_STATS, encode_stats(&st).as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(st)
        })?;
        *self.stats.write() = stats_out;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();

        if is_empty {
            let p = packs_dir.join(pack_filename(vid));
            {
                let _wg = self.io_lock.blocking_write();
                self.fd_cache.invalidate(&p);
                let _ = fs::remove_file(&p);
            }
            let _ = sync_dir(&packs_dir);
            self.deferred_punches.retain(|(v, _, _)| *v != vid);
        }

        Ok(Some(vid))
    }

    fn handle_batch(&mut self, batch: Vec<WriterCmd>) {
        // Load baseline packs and touched keys from redb so we can stage sequential pack writes
        // and tombstones first, fdatasync once, and commit redb in one transaction.
        let mut packs_cache: BTreeMap<u64, PackRecord> = match self.index.list_packs() {
            Ok(list) => list
                .into_iter()
                .map(|s| {
                    (
                        s.vol_id,
                        PackRecord {
                            sealed: s.sealed,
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
                    )
                })
                .collect(),
            Err(e) => {
                fail_batch(batch, &e.to_string());
                return;
            }
        };

        let mut blob_put_ops: Vec<(Vec<u8>, BlobLocation)> = Vec::new();
        let mut blob_del_ops: Vec<Vec<u8>> = Vec::new();
        let mut seq_put_ops: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut seq_del_ops: Vec<u64> = Vec::new();
        let mut lock_put_ops: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        let mut lock_del_ops: Vec<[u8; 32]> = Vec::new();
        let mut pending_deletes: Vec<(u64, u64, u64)> = Vec::new(); // (vol_id, needle_off, payload_len)
        let mut overlay_blobs: HashMap<Vec<u8>, Option<BlobLocation>> = HashMap::new();
        let mut overlay_locks: HashMap<[u8; 32], bool> = HashMap::new();

        let batch_len = batch.len();
        let mut replies: Vec<BatchReply> = Vec::with_capacity(batch_len);
        let mut wrote_pack = false;
        let mut wrote_deletes = false;
        let mut dirty_redb_local = false;
        let mut stats = self.stats.read().clone();
        let now = unix_now_secs();

        for cmd in batch {
            match cmd {
                WriterCmd::PutLock { id, data, reply } => {
                    let exists = if let Some(&present) = overlay_locks.get(&id) {
                        present
                    } else {
                        match self.index.get_lock_size(&id) {
                            Ok(opt) => opt.is_some(),
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        }
                    };
                    if exists {
                        let _ = reply.send(Err(StorageError::AlreadyExists(format!(
                            "lock {}",
                            hex::encode(id)
                        ))));
                        continue;
                    }
                    overlay_locks.insert(id, true);
                    lock_put_ops.push((id, data));
                    stats.last_modified_unix = now;
                    dirty_redb_local = true;
                    replies.push(BatchReply::Unit(reply, Ok(())));
                }
                WriterCmd::DeleteLock { id, reply } => {
                    let exists = if let Some(&present) = overlay_locks.get(&id) {
                        present
                    } else {
                        match self.index.get_lock_size(&id) {
                            Ok(opt) => opt.is_some(),
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        }
                    };
                    if !exists {
                        let _ = reply.send(Err(StorageError::NotFound(format!(
                            "lock {}",
                            hex::encode(id)
                        ))));
                        continue;
                    }
                    overlay_locks.insert(id, false);
                    lock_del_ops.push(id);
                    dirty_redb_local = true;
                    replies.push(BatchReply::Unit(reply, Ok(())));
                }
                WriterCmd::PutBlob {
                    id,
                    payload,
                    actual_sha256,
                    origin,
                    replace_corrupt,
                    reply,
                } => {
                    let key = id.to_db_key();
                    let cur_loc = if let Some(opt) = overlay_blobs.get(&key) {
                        *opt
                    } else {
                        match self.index.get_blob(&id) {
                            Ok(opt) => opt,
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        }
                    };

                    if cur_loc.is_some() && id.kind.is_immutable() && !replace_corrupt {
                        let _ = reply.send(Err(StorageError::AlreadyExists(format!("{id:?}"))));
                        continue;
                    }

                    let payload_len = payload.len();
                    let needed = NEEDLE_HEADER_LEN as u64 + payload_len;
                    if self.watermark.active_vol_id != 0
                        && self.watermark.active_vol_offset > PACK_FILE_HEADER_LEN as u64
                        && self.watermark.active_vol_offset.saturating_add(needed)
                            > self.cfg.pack_target_size
                    {
                        if let Err(e) = self.seal_active_pack() {
                            let _ = reply.send(Err(e));
                            continue;
                        }
                        // Refresh packs_cache after seal
                        if let Ok(list) = self.index.list_packs() {
                            packs_cache = list
                                .into_iter()
                                .map(|s| {
                                    (
                                        s.vol_id,
                                        PackRecord {
                                            sealed: s.sealed,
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
                                    )
                                })
                                .collect();
                        }
                    }

                    let vid = match self.ensure_active_pack() {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = reply.send(Err(e));
                            continue;
                        }
                    };
                    if !packs_cache.contains_key(&vid)
                        && let Ok(Some(pr)) = self.index.get_pack(vid)
                    {
                        packs_cache.insert(vid, pr);
                    }

                    let seq = self.watermark.next_seq;
                    self.watermark.next_seq = seq.saturating_add(1);
                    let needle_offset = self.watermark.active_vol_offset;
                    let nh = match NeedleHeader::new(id.kind, seq, payload_len, actual_sha256) {
                        Ok(h) => h,
                        Err(e) => {
                            let _ = reply.send(Err(StorageError::Format(e)));
                            continue;
                        }
                    };
                    let nh_bytes = match nh.encode() {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = reply.send(Err(StorageError::Format(e)));
                            continue;
                        }
                    };

                    let write_res: Result<(), StorageError> = (|| {
                        let f = self
                            .active_file
                            .as_mut()
                            .ok_or_else(|| StorageError::Db("missing active file".to_string()))?;
                        f.seek(SeekFrom::Start(needle_offset))?;
                        f.write_all(&nh_bytes)?;
                        match &payload {
                            StagedPayload::Mem(bytes) => {
                                f.write_all(bytes)?;
                            }
                            StagedPayload::File { guard, .. } => {
                                let mut src = BufReader::with_capacity(
                                    IO_BUF_BYTES,
                                    File::open(guard.path())?,
                                );
                                let mut buf = vec![0u8; IO_BUF_BYTES];
                                loop {
                                    let n = src.read(&mut buf)?;
                                    if n == 0 {
                                        break;
                                    }
                                    f.write_all(&buf[..n])?;
                                }
                            }
                        }
                        Ok(())
                    })();

                    if let Err(e) = write_res {
                        if let Some(f) = self.active_file.as_mut() {
                            let _ = f.set_len(needle_offset);
                        }
                        let _ = reply.send(Err(e));
                        continue;
                    }

                    // If overwriting `config`, emit a tombstone for the displaced config needle so a
                    // later `DELETE /config` + DB rebuild can never resurrect the older `config`.
                    if let Some(prev) = cur_loc {
                        let del_seq = self.watermark.next_seq;
                        self.watermark.next_seq = del_seq.saturating_add(1);
                        let rec = DeleteRecord {
                            vol_id: prev.vol_id,
                            needle_offset: prev.needle_offset,
                            seq: del_seq,
                        };
                        if let Err(e) = self.append_delete_record(rec) {
                            if let Some(f) = self.active_file.as_mut() {
                                let _ = f.set_len(needle_offset);
                            }
                            let _ = reply.send(Err(e));
                            continue;
                        }
                        wrote_deletes = true;
                        if let Some(old_p) = packs_cache.get_mut(&prev.vol_id) {
                            old_p.live_blobs = old_p.live_blobs.saturating_sub(1);
                            old_p.live_bytes = old_p.live_bytes.saturating_sub(prev.payload_len);
                            old_p.dead_bytes += prev.payload_len;
                        }
                        seq_del_ops.push(prev.seq);
                        pending_deletes.push((prev.vol_id, prev.needle_offset, prev.payload_len));
                    } else if id.kind == ObjectKind::Snapshots {
                        stats.snapshot_count += 1;
                    }

                    wrote_pack = true;
                    dirty_redb_local = true;
                    self.watermark.active_vol_offset = needle_offset + needed;

                    let new_loc = BlobLocation {
                        vol_id: vid,
                        needle_offset,
                        payload_len,
                        seq,
                    };
                    if let Some(p) = packs_cache.get_mut(&vid) {
                        p.total_blobs += 1;
                        p.live_blobs += 1;
                        p.live_bytes += payload_len;
                        p.apparent_bytes = self.watermark.active_vol_offset;
                    }
                    overlay_blobs.insert(key.clone(), Some(new_loc));
                    blob_put_ops.push((key, new_loc));
                    seq_put_ops.push((seq, encode_seq_value(origin, id.kind, id.id)));
                    stats.last_modified_unix = now;
                    replies.push(BatchReply::Unit(reply, Ok(())));
                }
                WriterCmd::DeleteBlob { id, reply } => {
                    let key = id.to_db_key();
                    let cur_loc = if let Some(opt) = overlay_blobs.get(&key) {
                        *opt
                    } else {
                        match self.index.get_blob(&id) {
                            Ok(opt) => opt,
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        }
                    };

                    let Some(loc) = cur_loc else {
                        let _ = reply.send(Err(StorageError::NotFound(format!("blob {id:?}"))));
                        continue;
                    };

                    let del_seq = self.watermark.next_seq;
                    self.watermark.next_seq = del_seq.saturating_add(1);
                    let rec = DeleteRecord {
                        vol_id: loc.vol_id,
                        needle_offset: loc.needle_offset,
                        seq: del_seq,
                    };
                    if let Err(e) = self.append_delete_record(rec) {
                        let _ = reply.send(Err(e));
                        continue;
                    }
                    wrote_deletes = true;
                    dirty_redb_local = true;

                    if let Some(p) = packs_cache.get_mut(&loc.vol_id) {
                        p.live_blobs = p.live_blobs.saturating_sub(1);
                        p.live_bytes = p.live_bytes.saturating_sub(loc.payload_len);
                        p.dead_bytes += loc.payload_len;
                    }
                    if id.kind == ObjectKind::Snapshots {
                        stats.snapshot_count = stats.snapshot_count.saturating_sub(1);
                    }
                    stats.deletes_since_compaction += 1;
                    overlay_blobs.insert(key.clone(), None);
                    blob_del_ops.push(key);
                    seq_del_ops.push(loc.seq);
                    pending_deletes.push((loc.vol_id, loc.needle_offset, loc.payload_len));
                    replies.push(BatchReply::Size(reply, Ok(loc.payload_len)));
                }
                _ => unreachable!("non-batchable command routed to handle_batch"),
            }
        }

        crate::telemetry::record_writer_batch_size(batch_len);

        // Sync modified pack / deletes.log ONCE for the whole batch before acknowledging 200 OK.
        if self.cfg.durability == DurabilityMode::GroupCommit {
            if wrote_pack
                && let Some(f) = self.active_file.as_mut()
            {
                let t = Instant::now();
                if let Err(e) = f.sync_data() {
                    fail_replies(replies, &e.to_string());
                    return;
                }
                crate::telemetry::record_writer_fdatasync(t.elapsed());
            }
            if wrote_deletes {
                let t = Instant::now();
                if let Err(e) = self.deletes_file.sync_data() {
                    fail_replies(replies, &e.to_string());
                    return;
                }
                crate::telemetry::record_writer_fdatasync(t.elapsed());
            }
        }

        // Refresh apparent/allocated bytes for active pack if written.
        if wrote_pack
            && self.watermark.active_vol_id != 0
            && let Some(f) = self.active_file.as_ref()
            && let Ok(meta) = f.metadata()
            && let Some(p) = packs_cache.get_mut(&self.watermark.active_vol_id)
        {
            p.apparent_bytes = meta.len();
            p.allocated_bytes = file_allocated_bytes(&meta);
        }

        // Identify sealed packs that reached 0 live blobs for O(1) unlink.
        let mut dead_sealed_vols = Vec::new();
        for (&vid, prec) in &packs_cache {
            if prec.sealed && prec.live_blobs == 0 {
                dead_sealed_vols.push(vid);
            }
        }
        for vid in &dead_sealed_vols {
            packs_cache.remove(vid);
        }
        let need_immediate_redb = !dead_sealed_vols.is_empty();

        recompute_stats_from_packs(&mut stats, &packs_cache);

        if dirty_redb_local || need_immediate_redb {
            let commit_res = self.index.write_txn(
                need_immediate_redb,
                |blobs_tbl, packs_tbl, locks_tbl, meta_tbl, seq_tbl| {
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
                    for (seq, val) in &seq_put_ops {
                        seq_tbl
                            .insert(*seq, val.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                    for seq in &seq_del_ops {
                        seq_tbl
                            .remove(*seq)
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
                    for (&vid, prec) in &packs_cache {
                        packs_tbl
                            .insert(vid, prec.encode().as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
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
            self.deferred_punches.retain(|(v, _, _)| !dead_set.contains(v));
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
            let _ = self.process_deferred_punches(pending_deletes, &mut packs_cache, &mut stats);
        }

        for r in replies {
            r.send();
        }
    }

    fn process_deferred_punches(
        &mut self,
        new_deletes: Vec<(u64, u64, u64)>,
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
        let mut still_deferred: Vec<(u64, u64, u64)> = Vec::new();

        for (vid, off, plen) in candidates {
            if plen < self.cfg.punch_hole_min_bytes || !packs_cache.contains_key(&vid) {
                continue;
            }
            let is_pinned = *pinned_cache.entry(vid).or_insert_with(|| {
                let _wg = self.io_lock.blocking_write();
                self.active_vol_pins.is_pinned(vid)
            });
            if is_pinned {
                still_deferred.push((vid, off, plen));
                continue;
            }
            let punched = self.punch_needle_hole_unpinned(vid, off, plen);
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
        self.index.write_txn(false, |_, packs_tbl, _, meta_tbl, _| {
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

    fn append_delete_record(&mut self, rec: DeleteRecord) -> Result<(), StorageError> {
        let encoded = rec.encode();
        self.deletes_file
            .seek(SeekFrom::Start(self.watermark.deletes_log_offset))?;
        self.deletes_file.write_all(&encoded)?;
        self.watermark.deletes_log_offset += encoded.len() as u64;
        Ok(())
    }

    fn punch_needle_hole_unpinned(&mut self, vol_id: u64, needle_offset: u64, payload_len: u64) -> u64 {
        if vol_id == self.watermark.active_vol_id {
            if let Some(f) = self.active_file.as_ref() {
                return punch_hole_interior(f, needle_offset, payload_len).unwrap_or(0);
            }
            return 0;
        }
        let pack_path = self.repo_dir.join("packs").join(pack_filename(vol_id));
        let Ok(f) = OpenOptions::new().read(true).write(true).open(&pack_path) else {
            return 0;
        };
        punch_hole_interior(&f, needle_offset, payload_len).unwrap_or(0)
    }

    fn drop_empty_sealed_packs(&mut self, vol_ids: &[u64]) -> Result<(u64, u64), StorageError> {
        let mut to_remove = Vec::new();
        let mut reclaimed = 0u64;
        for &vid in vol_ids {
            if let Some(prec) = self.index.get_pack(vid)?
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

        let stats_out = self.index.write_txn(true, |_, packs_tbl, _, meta_tbl, _| {
            for &vid in &to_remove {
                packs_tbl
                    .remove(vid)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }
            let mut all_packs = BTreeMap::new();
            for item in packs_tbl
                .iter()
                .map_err(|e| StorageError::Db(e.to_string()))?
            {
                let (k, v) = item.map_err(|e| StorageError::Db(e.to_string()))?;
                all_packs.insert(k.value(), PackRecord::decode(v.value())?);
            }
            let mut st = self.stats.read().clone();
            st.last_compaction_unix = unix_now_secs();
            st.deletes_since_compaction = 0;
            recompute_stats_from_packs(&mut st, &all_packs);
            meta_tbl
                .insert(META_STATS, encode_stats(&st).as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(st)
        })?;
        *self.stats.write() = stats_out;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();

        let packs_dir = self.repo_dir.join("packs");
        let rm_set: HashSet<u64> = to_remove.iter().copied().collect();
        self.deferred_punches.retain(|(v, _, _)| !rm_set.contains(v));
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
            if let Some(p) = self.index.get_pack(vid)? {
                old_allocated_sum += p.allocated_bytes;
            }
        }

        // Check every copied entry against current `redb` blobs table so concurrent DELETEs
        // during the copy phase are NOT resurrected!
        let mut live_remaps = Vec::new();
        let mut tombstones = Vec::new();
        let mut new_prec = PackRecord {
            sealed: true,
            total_blobs: copied.len() as u64,
            apparent_bytes,
            allocated_bytes,
            created_unix: now,
            sealed_unix: now,
            ..Default::default()
        };

        for c in copied {
            let obj_id = if c.kind == ObjectKind::Config {
                ObjectId::config()
            } else {
                let mut d = [0u8; 32];
                d.copy_from_slice(&c.key[1..]);
                ObjectId::with_digest(c.kind, d).map_err(StorageError::Db)?
            };
            let cur = self.index.get_blob(&obj_id)?;
            if let Some(loc) = cur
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
                    },
                ));
                new_prec.live_blobs += 1;
                new_prec.live_bytes += c.payload_len;
            } else {
                // Deleted or overwritten concurrently while copy ran -> emit tombstone for new copy!
                let del_seq = self.watermark.next_seq;
                self.watermark.next_seq = del_seq.saturating_add(1);
                tombstones.push(DeleteRecord {
                    vol_id: new_vol_id,
                    needle_offset: c.new_offset,
                    seq: del_seq,
                });
                new_prec.dead_bytes += c.payload_len;
            }
        }

        for t in tombstones {
            self.append_delete_record(t)?;
        }
        self.deletes_file.sync_data()?;

        let new_is_empty = new_prec.live_blobs == 0;

        let stats_out = self.index.write_txn(true, |blobs_tbl, packs_tbl, _, meta_tbl, _| {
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

            let mut all_packs = BTreeMap::new();
            for item in packs_tbl
                .iter()
                .map_err(|e| StorageError::Db(e.to_string()))?
            {
                let (k, v) = item.map_err(|e| StorageError::Db(e.to_string()))?;
                all_packs.insert(k.value(), PackRecord::decode(v.value())?);
            }
            let mut st = self.stats.read().clone();
            st.last_compaction_unix = now;
            st.deletes_since_compaction = 0;
            recompute_stats_from_packs(&mut st, &all_packs);
            meta_tbl
                .insert(META_WATERMARK, self.watermark.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta_tbl
                .insert(META_STATS, encode_stats(&st).as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(st)
        })?;
        *self.stats.write() = stats_out;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();

        let old_set: HashSet<u64> = old_vol_ids.iter().copied().collect();
        self.deferred_punches.retain(|(v, _, _)| !old_set.contains(v));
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
        if cur_len <= DELETES_LOG_HEADER_LEN as u64 || cur_len < min_bytes {
            return Ok(false);
        }

        let live_vols: HashSet<u64> = self
            .index
            .list_packs()?
            .into_iter()
            .map(|p| p.vol_id)
            .collect();

        let mut total = 0u64;
        let mut kept = Vec::new();
        scan_deletes_log(
            &mut self.deletes_file,
            DELETES_LOG_HEADER_LEN as u64,
            cur_len,
            |rec| {
                total += 1;
                if live_vols.contains(&rec.vol_id) {
                    kept.push(rec);
                }
            },
        )?;

        if (kept.len() as u64) * 2 >= total {
            self.deletes_file
                .seek(SeekFrom::Start(self.watermark.deletes_log_offset))?;
            return Ok(false);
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
            bw.write_all(&DeletesLogHeader { log_gen: new_gen }.encode())?;
            for rec in &kept {
                bw.write_all(&rec.encode())?;
            }
            let inner = bw
                .into_inner()
                .map_err(|e| StorageError::Io(e.into_error()))?;
            inner.sync_data()?;
            DELETES_LOG_HEADER_LEN as u64 + (kept.len() as u64) * 32
        };

        let final_path = self.repo_dir.join("deletes.log");
        fs::rename(&tmp_path, &final_path)?;
        sync_dir(&self.repo_dir)?;

        let mut reopened = OpenOptions::new().read(true).write(true).open(&final_path)?;
        reopened.seek(SeekFrom::Start(new_offset))?;
        self.deletes_file = reopened;
        self.watermark.deletes_log_gen = new_gen;
        self.watermark.deletes_log_offset = new_offset;

        self.index.write_txn(true, |_, _, _, meta_tbl, _| {
            meta_tbl
                .insert(META_WATERMARK, self.watermark.encode().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            Ok(())
        })?;
        self.dirty_redb = false;
        self.last_durable_redb = Instant::now();
        Ok(true)
    }

    fn reindex(&mut self, preserve_locks: bool) -> Result<RebuildOutcome, StorageError> {
        if let Some(f) = self.active_file.take() {
            let _ = f.sync_data();
        }
        let _ = self.deletes_file.sync_data();
        self.deferred_punches.clear();

        let _wg = self.io_lock.blocking_write();
        self.fd_cache.invalidate_prefix(&self.repo_dir);
        if let (Some(cache), Some(rk)) = (&self.cache, &self.repo_key) {
            cache.invalidate_repo(rk);
        }

        let outcome = self.index.rebuild_exclusive(preserve_locks)?;
        self.watermark = outcome.watermark;
        self.next_vol_id = outcome.max_vol_id.saturating_add(1).max(1);

        if self.watermark.active_vol_id != 0 {
            let p = self
                .repo_dir
                .join("packs")
                .join(pack_filename(self.watermark.active_vol_id));
            let mut f = OpenOptions::new().read(true).write(true).open(p)?;
            f.seek(SeekFrom::Start(self.watermark.active_vol_offset))?;
            self.active_file = Some(f);
        }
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

fn fail_batch(batch: Vec<WriterCmd>, msg: &str) {
    for cmd in batch {
        match cmd {
            WriterCmd::PutBlob { reply, .. } | WriterCmd::PutLock { reply, .. } => {
                let _ = reply.send(Err(StorageError::Other(msg.to_string())));
            }
            WriterCmd::DeleteBlob { reply, .. } => {
                let _ = reply.send(Err(StorageError::Other(msg.to_string())));
            }
            WriterCmd::DeleteLock { reply, .. } => {
                let _ = reply.send(Err(StorageError::Other(msg.to_string())));
            }
            _ => {}
        }
    }
}

fn is_batchable_cmd(cmd: &WriterCmd) -> bool {
    matches!(
        cmd,
        WriterCmd::PutBlob { .. }
            | WriterCmd::DeleteBlob { .. }
            | WriterCmd::PutLock { .. }
            | WriterCmd::DeleteLock { .. }
    )
}

fn cmd_payload_bytes(cmd: &WriterCmd) -> u64 {
    match cmd {
        WriterCmd::PutBlob { payload, .. } => payload.len(),
        WriterCmd::PutLock { data, .. } => data.len() as u64,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::pack_format::PACK_FILE_HEADER_LEN;

    fn test_cfg(pack_target_size: u64) -> LocalRepoConfig {
        LocalRepoConfig {
            pack_target_size,
            durability: DurabilityMode::GroupCommit,
            group_commit_window: Duration::ZERO,
            stage_mem_limit: 64 * 1024,
            max_upload_size: 64 * 1024 * 1024,
            punch_hole: false,
            punch_hole_min_bytes: 1024 * 1024,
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
            f.write_all(&crate::storage::pack_format::TOC_MARKER).unwrap();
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
        let (tx_seal, rx_seal) = oneshot::channel();
        repo.writer_tx
            .send(WriterCmd::SealIfDirty { reply: tx_seal })
            .await
            .unwrap();
        let sealed_vid = rx_seal.await.unwrap().unwrap().unwrap();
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
            let target = loc_a.needle_offset + NEEDLE_HEADER_LEN as u64 + 10;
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
        let (tx_seal, rx_seal) = oneshot::channel();
        repo.writer_tx
            .send(WriterCmd::SealIfDirty { reply: tx_seal })
            .await
            .unwrap();
        let old_vid = rx_seal.await.unwrap().unwrap().unwrap();

        // Simulate copy phase snapshot BEFORE delete arrives:
        let entries = repo.index.list_blobs_in_pack(old_vid).unwrap();
        let (tx_vid, rx_vid) = oneshot::channel();
        repo.writer_tx
            .send(WriterCmd::ReserveVolId { reply: tx_vid })
            .await
            .unwrap();
        let new_vid = rx_vid.await.unwrap();

        let tmp_path = repo_dir.join("tmp").join(format!("compact-{new_vid:016x}.mrpk"));
        let mut out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .unwrap();
        out_file.write_all(&PackFileHeader { vol_id: new_vid }.encode()).unwrap();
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
            out_file.write_all(&nh.encode().unwrap()).unwrap();
            out_file.write_all(&payload).unwrap();
            toc.push(TocEntry {
                needle_offset: write_off,
                payload_len: loc.payload_len,
                seq: loc.seq,
                kind,
                id_len: nh.id_len,
                sha256: dig,
            });
            copied.push(CopiedNeedle {
                key: make_blob_key(kind, nh.id_len, &dig),
                kind,
                new_offset: write_off,
                old_vol_id: old_vid,
                old_offset: loc.needle_offset,
                payload_len: loc.payload_len,
                seq: loc.seq,
            });
            write_off += NEEDLE_HEADER_LEN as u64 + loc.payload_len;
        }
        write_pack_toc_and_footer(&out_file, write_off, toc).unwrap();
        out_file.sync_data().unwrap();
        let meta = out_file.metadata().unwrap();

        // Delete item[0] concurrently BEFORE CompactSwap runs!
        repo.delete_blob(&ids[0].0).await.unwrap();

        let (tx_swap, rx_swap) = oneshot::channel();
        repo.writer_tx
            .send(WriterCmd::CompactSwap {
                old_vol_ids: vec![old_vid],
                new_vol_id: new_vid,
                tmp_path,
                copied,
                apparent_bytes: meta.len(),
                allocated_bytes: file_allocated_bytes(&meta),
                reply: tx_swap,
            })
            .await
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
    async fn seq_index_origins_deletes_compaction_and_v1_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("seq-repo");
        make_empty_repo(&repo_dir);
        let fd_cache = Arc::new(FdCache::new(32));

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
        repo.put_replicated_blob_bytes(d2_id, &d2).await.unwrap();
        // seq 4: local snapshot d3
        repo.put_blob_bytes(d3_id, &d3).await.unwrap();
        // seq 5 (write) + seq 6 (delete tombstone of seq 1): local config overwrite
        repo.put_blob_bytes(ObjectId::config(), b"cfg-v2").await.unwrap();

        // local_only=true skips replicated d2 and displaced seq 1.
        let (max_s, local_entries) = repo.list_seq_since(0, 100, true).unwrap();
        assert_eq!(max_s, repo.max_seq().unwrap());
        let local_kinds: Vec<ObjectKind> = local_entries.iter().map(|e| e.kind).collect();
        assert_eq!(
            local_kinds,
            vec![ObjectKind::Data, ObjectKind::Snapshots, ObjectKind::Config]
        );
        assert_eq!(local_entries[0].sha256, d1_id.id);
        assert_eq!(local_entries[1].sha256, d3_id.id);
        assert_eq!(local_entries[2].origin, WriteOrigin::Local);

        // local_only=false returns replicated d2 too.
        let (_, all_entries) = repo.list_seq_since(0, 100, false).unwrap();
        assert_eq!(all_entries.len(), 4);
        assert_eq!(all_entries[1].origin, WriteOrigin::Replicated);
        assert_eq!(all_entries[1].sha256, d2_id.id);

        // Delete d1 -> pruned from list_seq_since; compaction preserves remaining seqs without new Local entries.
        repo.delete_blob(&d1_id).await.unwrap();
        let (_, after_del) = repo.list_seq_since(0, 100, true).unwrap();
        assert_eq!(after_del.len(), 2);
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

        // Downgrade META_SCHEMA_VERSION to 1 and reopen -> automatic TOC rebuild restores seq_index!
        repo.index
            .write_txn(true, |_, _, _, meta_tbl, _| {
                meta_tbl
                    .insert(crate::storage::redb_index::META_SCHEMA_VERSION, 1u32.to_le_bytes().as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                Ok(())
            })
            .unwrap();
        repo.close().await.unwrap();

        let reopened_idx = RedbIndex::open_or_rebuild(&repo_dir).unwrap();
        assert!(reopened_idx.rebuilt);
        let (_, rebuilt_entries) = reopened_idx.index.list_seq_since(0, 100, true).unwrap();
        assert_eq!(rebuilt_entries.len(), 3); // d2, d3, config
        assert!(rebuilt_entries.iter().any(|e| e.sha256 == d2_id.id));
        assert!(rebuilt_entries.iter().any(|e| e.sha256 == d3_id.id));
        assert!(rebuilt_entries.iter().any(|e| e.kind == ObjectKind::Config));
        reopened_idx.index.close();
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
        repo.commit_staged_replicated_blob(small_id, Some(small.len() as u64), staged_mem, false)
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
                false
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
            repo.commit_staged_replicated_blob(wrong_id, Some(5), staged_bad, false)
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
        repo.commit_staged_replicated_blob(big_id, Some(big.len() as u64), staged_file, false)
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
}
