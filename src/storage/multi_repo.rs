//! Coalesced multi-repository manager, RAII `RepoGuard`, idle/LRU eviction,
//! soft-delete trash lifecycle, auto-purge, and bounded background compaction.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::{Mutex as SyncMutex, RwLock};
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::auth::{AuthStore, CompiledAuth, EffectiveBackend};
use crate::cache::S3FifoCache;
use crate::config::StorageConfig;
use crate::telemetry;

use super::bcachefs::{BcachefsBackend, KernelBcachefsBackend, SnapshotManager};
use super::fd_cache::{rename_noreplace, statvfs, sync_dir, FdCache};
use super::local_repo::{LocalRepo, LocalRepoConfig};
use super::redb_index::RedbIndex;
use super::s3_repo::S3GroupClient;
use super::{
    unix_now_nanos, unix_now_secs, validate_repo_or_group_name, CompactOptions, ObjectKind,
    ObjectRepo, RepoStats, StorageError, TrashEntry,
};

const OPEN_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
pub const PRUNE_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
const FREE_BYTES_CACHE_TTL: Duration = Duration::from_secs(1);

struct RepoEntry {
    repo: Arc<LocalRepo>,
    active_refs: AtomicUsize,
    last_used_unix: AtomicU64,
}

#[derive(Default)]
struct MultiRepoState {
    repos: HashMap<ObjectRepo, Arc<RepoEntry>>,
    pending_open: HashMap<ObjectRepo, Arc<Notify>>,
    closing: HashMap<ObjectRepo, Arc<Notify>>,
    closed: bool,
}

struct OpenSlotGuard {
    key: ObjectRepo,
    inner: Arc<RwLock<MultiRepoState>>,
    notify: Arc<Notify>,
    armed: bool,
}

impl OpenSlotGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for OpenSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            self.inner.write().pending_open.remove(&self.key);
            self.notify.notify_waiters();
        }
    }
}

/// RAII handle holding an active reference on an open `LocalRepo`.
///
/// Decrements `active_refs` and updates `last_used_unix` on drop so `ref_count` leaks on `?`
/// early returns are structurally impossible.
pub struct RepoGuard {
    entry: Arc<RepoEntry>,
}

impl Deref for RepoGuard {
    type Target = LocalRepo;

    fn deref(&self) -> &Self::Target {
        &self.entry.repo
    }
}

impl Drop for RepoGuard {
    fn drop(&mut self) {
        self.entry
            .last_used_unix
            .store(unix_now_secs(), Ordering::Release);
        self.entry.active_refs.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct MultiRepo {
    base_path: PathBuf,
    cfg: StorageConfig,
    fd_cache: Arc<FdCache>,
    cache: Arc<S3FifoCache>,
    read_io_sem: Arc<Semaphore>,
    bcachefs_backend: Option<Arc<dyn BcachefsBackend>>,
    cancel: CancellationToken,
    compact_sem: Arc<Semaphore>,
    stats: Arc<RwLock<BTreeMap<ObjectRepo, RepoStats>>>,
    inner: Arc<RwLock<MultiRepoState>>,
    bg_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl MultiRepo {
    pub fn new(base_path: impl Into<PathBuf>, cfg: StorageConfig, cancel: CancellationToken) -> Self {
        Self::new_with_bcachefs(base_path, cfg, cancel, None)
    }

    pub fn new_with_bcachefs(
        base_path: impl Into<PathBuf>,
        cfg: StorageConfig,
        cancel: CancellationToken,
        bcachefs_backend: Option<Arc<dyn BcachefsBackend>>,
    ) -> Self {
        let fd_cache = Arc::new(FdCache::new(cfg.localfs_fd_cache_size));
        let cache = Arc::new(S3FifoCache::new(
            usize::try_from(cfg.cache_bytes).unwrap_or(usize::MAX),
        ));
        let read_io_sem = Arc::new(Semaphore::new(64));
        let compact_sem = Arc::new(Semaphore::new(cfg.bg_compact_concurrency.max(1)));
        Self {
            base_path: base_path.into(),
            cfg,
            fd_cache,
            cache,
            read_io_sem,
            bcachefs_backend,
            cancel,
            compact_sem,
            stats: Arc::new(RwLock::new(BTreeMap::new())),
            inner: Arc::new(RwLock::new(MultiRepoState::default())),
            bg_handles: Mutex::new(Vec::new()),
        }
    }

    pub fn base_path(&self) -> &Path {
        &self.base_path
    }

    pub fn fd_cache(&self) -> &Arc<FdCache> {
        &self.fd_cache
    }

    pub fn cache(&self) -> &Arc<S3FifoCache> {
        &self.cache
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn open_count_sync(&self) -> usize {
        self.inner.read().repos.len()
    }

    pub fn list_repos_with_stats(&self) -> Vec<(ObjectRepo, RepoStats)> {
        let mut merged = self.stats.read().clone();
        let st = self.inner.read();
        for (k, entry) in &st.repos {
            merged.insert(k.clone(), entry.repo.stats_snapshot());
        }
        merged.into_iter().collect()
    }

    pub fn get_cached_stats(&self, key: &ObjectRepo) -> Option<RepoStats> {
        if let Some(entry) = self.inner.read().repos.get(key) {
            return Some(entry.repo.stats_snapshot());
        }
        self.stats.read().get(key).cloned()
    }

    /// Computes logical bytes used by `group` across closed and open local repositories without
    /// cloning the server-wide repository stats map.
    pub fn group_logical_bytes_local(&self, group: &str) -> u64 {
        let mut by_repo: HashMap<String, u64> = HashMap::new();
        {
            let stats = self.stats.read();
            for (k, s) in stats.iter() {
                if k.group == group && !k.repo.starts_with('.') {
                    by_repo.insert(k.repo.clone(), s.logical_bytes);
                }
            }
        }
        {
            let st = self.inner.read();
            for (k, entry) in &st.repos {
                if k.group == group && !k.repo.starts_with('.') {
                    by_repo.insert(k.repo.clone(), entry.repo.stats_snapshot().logical_bytes);
                }
            }
        }
        by_repo.values().copied().fold(0u64, u64::saturating_add)
    }

    pub fn update_stats(&self, key: ObjectRepo, stats: RepoStats) {
        self.stats.write().insert(key, stats);
    }

    pub fn remove_stats(&self, key: &ObjectRepo) {
        self.stats.write().remove(key);
    }

    pub fn repo_exists_on_disk(&self, key: &ObjectRepo) -> bool {
        self.base_path
            .join(&key.group)
            .join(&key.repo)
            .join("packs")
            .is_dir()
    }

    /// Scans the filesystem for existing local repositories within the specified groups.
    pub async fn list_local_repos_in_groups(
        &self,
        groups: &[String],
    ) -> Result<Vec<ObjectRepo>, StorageError> {
        let base_path = self.base_path.clone();
        let groups = groups.to_vec();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            for group in groups {
                if validate_repo_or_group_name(&group).is_err() {
                    continue;
                }
                let group_dir = base_path.join(&group);
                let Ok(entries) = fs::read_dir(&group_dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(repo_name) = name.to_str() else {
                        continue;
                    };
                    if repo_name.starts_with('.') || validate_repo_or_group_name(repo_name).is_err()
                    {
                        continue;
                    }
                    if !entry.path().join("packs").is_dir() {
                        continue;
                    }
                    out.push(ObjectRepo {
                        group: group.clone(),
                        repo: repo_name.to_string(),
                    });
                }
            }
            out.sort();
            out.dedup();
            Ok(out)
        })
        .await
        .map_err(|e| StorageError::Other(format!("list_local_repos_in_groups panicked: {e}")))?
    }

    /// Creates a new local repository directory `{group}/{repo}/{packs,tmp}` atomically.
    pub async fn create_repo(
        &self,
        key: &ObjectRepo,
        pack_target_size: u64,
    ) -> Result<(), StorageError> {
        validate_repo_or_group_name(&key.group).map_err(StorageError::InvalidInput)?;
        validate_repo_or_group_name(&key.repo).map_err(StorageError::InvalidInput)?;

        {
            let st = self.inner.read();
            if st.closed {
                return Err(StorageError::Cancelled);
            }
            if st.repos.contains_key(key)
                || st.pending_open.contains_key(key)
                || st.closing.contains_key(key)
            {
                return Err(StorageError::RepoAlreadyExists(key.to_string()));
            }
        }

        let group_dir = self.base_path.join(&key.group);
        let repo_dir = group_dir.join(&key.repo);
        let key_clone = key.clone();
        let base_path = self.base_path.clone();
        let bcachefs = self.bcachefs_backend.clone();

        tokio::task::spawn_blocking(move || -> Result<(), StorageError> {
            if let Some(ref bch) = bcachefs {
                if !group_dir.exists() {
                    match bch.create_subvolume(&base_path, &group_dir) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(StorageError::Io(e)),
                    }
                }
            } else {
                fs::create_dir_all(&group_dir)?;
            }
            if repo_dir.exists() {
                return Err(StorageError::RepoAlreadyExists(key_clone.to_string()));
            }

            let stage_dir = group_dir.join(format!(".creating-{}-{}", key_clone.repo, Uuid::new_v4()));
            fs::create_dir_all(stage_dir.join("packs"))?;
            fs::create_dir_all(stage_dir.join("tmp"))?;

            if let Err(e) = rename_noreplace(&stage_dir, &repo_dir) {
                let _ = fs::remove_dir_all(&stage_dir);
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(StorageError::RepoAlreadyExists(key_clone.to_string()));
                }
                return Err(StorageError::Io(e));
            }
            sync_dir(&group_dir)?;
            let _ = sync_dir(&base_path);
            Ok(())
        })
        .await
        .map_err(|e| StorageError::Other(format!("create_repo panicked: {e}")))??;

        let _ = pack_target_size;
        self.stats.write().insert(
            key.clone(),
            RepoStats {
                initialized: true,
                ..Default::default()
            },
        );
        Ok(())
    }

    /// Opens (or acquires a cached reference to) a local repository, coalescing concurrent opens.
    pub async fn open_repo(
        &self,
        key: &ObjectRepo,
        pack_target_size: u64,
    ) -> Result<RepoGuard, StorageError> {
        validate_repo_or_group_name(&key.group).map_err(StorageError::InvalidInput)?;
        validate_repo_or_group_name(&key.repo).map_err(StorageError::InvalidInput)?;

        let deadline = tokio::time::Instant::now() + OPEN_WAIT_TIMEOUT;
        loop {
            // Lock-free read fast path when repo is already open.
            {
                let st = self.inner.read();
                if st.closed {
                    return Err(StorageError::Cancelled);
                }
                if let Some(entry) = st.repos.get(key) {
                    entry.active_refs.fetch_add(1, Ordering::AcqRel);
                    entry
                        .last_used_unix
                        .store(unix_now_secs(), Ordering::Release);
                    return Ok(RepoGuard {
                        entry: Arc::clone(entry),
                    });
                }
            }

            enum OpenWait {
                Closing(Arc<Notify>),
                Pending(Arc<Notify>),
                Ready(Arc<Notify>),
            }

            let action = {
                let mut st = self.inner.write();
                if st.closed {
                    return Err(StorageError::Cancelled);
                }
                if let Some(entry) = st.repos.get(key) {
                    entry.active_refs.fetch_add(1, Ordering::AcqRel);
                    entry
                        .last_used_unix
                        .store(unix_now_secs(), Ordering::Release);
                    return Ok(RepoGuard {
                        entry: Arc::clone(entry),
                    });
                }
                if let Some(n) = st.closing.get(key) {
                    OpenWait::Closing(Arc::clone(n))
                } else if let Some(n) = st.pending_open.get(key) {
                    OpenWait::Pending(Arc::clone(n))
                } else {
                    let notify = Arc::new(Notify::new());
                    st.pending_open.insert(key.clone(), Arc::clone(&notify));
                    OpenWait::Ready(notify)
                }
            };

            let open_notify = match action {
                OpenWait::Closing(wait) => {
                    let notified = wait.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.inner.read().closing.contains_key(key) {
                        tokio::time::timeout_at(deadline, notified)
                            .await
                            .map_err(|_| {
                                StorageError::Other("timed out waiting for repo close".to_string())
                            })?;
                    }
                    continue;
                }
                OpenWait::Pending(wait) => {
                    let notified = wait.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.inner.read().pending_open.contains_key(key) {
                        tokio::time::timeout_at(deadline, notified)
                            .await
                            .map_err(|_| {
                                StorageError::Other("timed out waiting for repo open".to_string())
                            })?;
                    }
                    continue;
                }
                OpenWait::Ready(notify) => notify,
            };

            let slot_guard = OpenSlotGuard {
                key: key.clone(),
                inner: Arc::clone(&self.inner),
                notify: Arc::clone(&open_notify),
                armed: true,
            };

            let repo_dir = self.base_path.join(&key.group).join(&key.repo);
            let local_cfg = LocalRepoConfig::from_storage(&self.cfg, pack_target_size);
            let fd_cache = Arc::clone(&self.fd_cache);
            let cache = Some(Arc::clone(&self.cache));
            let rk = Some(key.clone());
            let read_io_sem = Arc::clone(&self.read_io_sem);

            let opened_res = tokio::task::spawn_blocking(move || {
                LocalRepo::open_with_cache_and_read_sem(
                    repo_dir,
                    local_cfg,
                    fd_cache,
                    cache,
                    rk,
                    read_io_sem,
                )
            })
            .await
            .map_err(|e| StorageError::Other(format!("open_repo panicked: {e}")))?;

            match opened_res {
                Ok(repo) => {
                    let repo = Arc::new(repo);
                    let snap = repo.stats_snapshot();
                    let entry = Arc::new(RepoEntry {
                        repo: Arc::clone(&repo),
                        active_refs: AtomicUsize::new(1),
                        last_used_unix: AtomicU64::new(unix_now_secs()),
                    });
                    let closed_during_open = {
                        let mut st = self.inner.write();
                        st.pending_open.remove(key);
                        slot_guard.disarm();
                        if st.closed {
                            true
                        } else {
                            st.repos.insert(key.clone(), Arc::clone(&entry));
                            false
                        }
                    };
                    if closed_during_open {
                        open_notify.notify_waiters();
                        let _ = repo.close().await;
                        return Err(StorageError::Cancelled);
                    }
                    self.stats.write().insert(key.clone(), snap);
                    open_notify.notify_waiters();
                    return Ok(RepoGuard { entry });
                }
                Err(e) => {
                    {
                        let mut st = self.inner.write();
                        st.pending_open.remove(key);
                        slot_guard.disarm();
                    }
                    open_notify.notify_waiters();
                    return Err(e);
                }
            }
        }
    }

    /// Soft-deletes `{group}/{repo}` to `{group}/.trash-{repo}-{unixnano}` if idle.
    pub async fn delete_repo(&self, key: &ObjectRepo) -> Result<TrashEntry, StorageError> {
        validate_repo_or_group_name(&key.group).map_err(StorageError::InvalidInput)?;
        validate_repo_or_group_name(&key.repo).map_err(StorageError::InvalidInput)?;

        let (entry_opt, close_notify) = {
            let mut st = self.inner.write();
            if st.closed {
                return Err(StorageError::Cancelled);
            }
            if st.pending_open.contains_key(key) || st.closing.contains_key(key) {
                return Err(StorageError::Conflict(format!(
                    "repository {key} has pending open/close operation"
                )));
            }
            let entry_opt = if let Some(entry) = st.repos.get(key) {
                if entry.active_refs.load(Ordering::Acquire) > 0
                    || entry.repo.stats_snapshot().compaction_in_progress
                {
                    return Err(StorageError::Conflict(format!(
                        "repository {key} is currently in use"
                    )));
                }
                st.repos.remove(key)
            } else {
                None
            };
            let notify = Arc::new(Notify::new());
            st.closing.insert(key.clone(), Arc::clone(&notify));
            (entry_opt, notify)
        };

        let res = self.perform_soft_delete(key, entry_opt).await;

        {
            let mut st = self.inner.write();
            st.closing.remove(key);
        }
        close_notify.notify_waiters();
        res
    }

    async fn perform_soft_delete(
        &self,
        key: &ObjectRepo,
        entry_opt: Option<Arc<RepoEntry>>,
    ) -> Result<TrashEntry, StorageError> {
        if let Some(entry) = entry_opt {
            let _ = entry.repo.close().await;
        }

        let group_dir = self.base_path.join(&key.group);
        let repo_dir = group_dir.join(&key.repo);
        self.fd_cache.invalidate_prefix(&repo_dir);
        self.cache.invalidate_repo(key);

        let key_clone = key.clone();
        let entry = tokio::task::spawn_blocking(move || -> Result<TrashEntry, StorageError> {
            if !repo_dir.join("packs").is_dir() {
                return Err(StorageError::NotFound(format!(
                    "repository {key_clone} does not exist"
                )));
            }
            let now_ns = unix_now_nanos();
            let trash_name = format!(".trash-{}-{now_ns}", key_clone.repo);
            let trash_path = group_dir.join(&trash_name);
            rename_noreplace(&repo_dir, &trash_path)?;
            sync_dir(&group_dir)?;
            let disk_bytes = dir_disk_bytes(&trash_path);
            Ok(TrashEntry {
                group: key_clone.group,
                repo: key_clone.repo,
                trash_name,
                deleted_at_unix_ns: now_ns,
                disk_bytes,
            })
        })
        .await
        .map_err(|e| StorageError::Other(format!("delete_repo panicked: {e}")))??;

        self.stats.write().remove(key);
        Ok(entry)
    }

    /// Scans local groups on disk and warms cached `RepoStats` for repositories not yet loaded.
    pub async fn warm_local_stats(&self, local_groups: &[String], cancel: CancellationToken) {
        if cancel.is_cancelled() || self.cancel.is_cancelled() {
            return;
        }
        let Ok(repos) = self.list_local_repos_in_groups(local_groups).await else {
            return;
        };
        for key in repos {
            if cancel.is_cancelled() || self.cancel.is_cancelled() {
                return;
            }
            if self.stats.read().contains_key(&key) {
                continue;
            }
            let open_notify = {
                let mut st = self.inner.write();
                if st.closed
                    || st.repos.contains_key(&key)
                    || st.pending_open.contains_key(&key)
                    || st.closing.contains_key(&key)
                {
                    continue;
                }
                let notify = Arc::new(Notify::new());
                st.pending_open.insert(key.clone(), Arc::clone(&notify));
                notify
            };
            let slot_guard = OpenSlotGuard {
                key: key.clone(),
                inner: Arc::clone(&self.inner),
                notify: Arc::clone(&open_notify),
                armed: true,
            };
            let repo_dir = self.base_path.join(&key.group).join(&key.repo);
            let open_res = tokio::task::spawn_blocking(move || {
                RedbIndex::open_or_rebuild(&repo_dir).map(|res| {
                    let s = res.stats;
                    res.index.close_without_flush();
                    s
                })
            })
            .await;

            {
                let mut st = self.inner.write();
                st.pending_open.remove(&key);
                slot_guard.disarm();
            }
            open_notify.notify_waiters();

            if let Ok(Ok(stats)) = open_res {
                self.stats.write().insert(key, stats);
            }
        }
    }

    /// Evicts idle repos (`active_refs == 0 && !compaction_in_progress`) past `repo_idle_timeout`
    /// or excess oldest idle repos past `max_open_repos`.
    pub async fn evict_idle_repos(&self) -> usize {
        let now = unix_now_secs();
        let idle_secs = self.cfg.repo_idle_timeout.as_secs();

        let to_evict: Vec<(ObjectRepo, Arc<RepoEntry>, Arc<Notify>)> = {
            let mut st = self.inner.write();
            let mut candidates: Vec<(ObjectRepo, u64)> = Vec::new();
            let mut expired = Vec::new();

            for (k, e) in &st.repos {
                if e.active_refs.load(Ordering::Acquire) > 0
                    || e.repo.stats_snapshot().compaction_in_progress
                    || st.closing.contains_key(k)
                {
                    continue;
                }
                let last = e.last_used_unix.load(Ordering::Acquire);
                if idle_secs == 0 || now.saturating_sub(last) >= idle_secs {
                    expired.push(k.clone());
                } else {
                    candidates.push((k.clone(), last));
                }
            }

            let remaining = st.repos.len().saturating_sub(expired.len());
            if remaining > self.cfg.max_open_repos {
                candidates.sort_by_key(|(_, ts)| *ts);
                let excess = remaining - self.cfg.max_open_repos;
                for (k, _) in candidates.into_iter().take(excess) {
                    expired.push(k);
                }
            }

            let mut list = Vec::with_capacity(expired.len());
            for k in expired {
                if let Some(entry) = st.repos.remove(&k) {
                    let notify = Arc::new(Notify::new());
                    st.closing.insert(k.clone(), Arc::clone(&notify));
                    list.push((k, entry, notify));
                }
            }
            list
        };

        let count = to_evict.len();
        for (k, entry, notify) in to_evict {
            let snap = entry.repo.stats_snapshot();
            self.stats.write().insert(k.clone(), snap);
            let _ = entry.repo.close().await;
            self.inner.write().closing.remove(&k);
            notify.notify_waiters();
        }
        count
    }

    /// Flushes durable state on all currently open repositories in `group`.
    pub async fn flush_open_repos_in_group(&self, group: &str) -> Result<usize, StorageError> {
        let guards: Vec<RepoGuard> = {
            let st = self.inner.read();
            if st.closed {
                return Err(StorageError::Cancelled);
            }
            st.repos
                .iter()
                .filter(|(k, _)| k.group == group)
                .map(|(_, entry)| {
                    entry.active_refs.fetch_add(1, Ordering::AcqRel);
                    entry
                        .last_used_unix
                        .store(unix_now_secs(), Ordering::Release);
                    RepoGuard {
                        entry: Arc::clone(entry),
                    }
                })
                .collect()
        };
        let count = guards.len();
        for g in guards {
            g.flush().await?;
        }
        Ok(count)
    }

    /// Flushes and evicts all idle repositories in `group` so the group directory can be
    /// safely migrated (e.g., into a `bcachefs` subvolume). Fails with [`StorageError::RepoBusy`]
    /// if any repository in the group has active refs, pending open/close, or compaction.
    pub async fn evict_idle_repos_in_group(&self, group: &str) -> Result<usize, StorageError> {
        let to_evict: Vec<(ObjectRepo, Arc<RepoEntry>, Arc<Notify>)> = {
            let mut st = self.inner.write();
            if st.closed {
                return Err(StorageError::Cancelled);
            }
            if st.pending_open.keys().any(|k| k.group == group)
                || st.closing.keys().any(|k| k.group == group)
            {
                return Err(StorageError::RepoBusy(format!(
                    "group {group:?} has repository open/close in progress"
                )));
            }
            let mut keys = Vec::new();
            for (k, entry) in &st.repos {
                if k.group != group {
                    continue;
                }
                if entry.active_refs.load(Ordering::Acquire) > 0
                    || entry.repo.stats_snapshot().compaction_in_progress
                {
                    return Err(StorageError::RepoBusy(format!(
                        "repository {k} in group {group:?} is currently active"
                    )));
                }
                keys.push(k.clone());
            }

            let mut list = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(entry) = st.repos.remove(&k) {
                    let notify = Arc::new(Notify::new());
                    st.closing.insert(k.clone(), Arc::clone(&notify));
                    list.push((k, entry, notify));
                }
            }
            list
        };

        let count = to_evict.len();
        for (k, entry, notify) in to_evict {
            let snap = entry.repo.stats_snapshot();
            self.stats.write().insert(k.clone(), snap);
            let _ = entry.repo.close().await;
            self.fd_cache
                .invalidate_prefix(&self.base_path.join(&k.group).join(&k.repo));
            self.inner.write().closing.remove(&k);
            notify.notify_waiters();
        }
        Ok(count)
    }

    pub async fn list_trash(&self, group: Option<&str>) -> Result<Vec<TrashEntry>, StorageError> {
        let base_path = self.base_path.clone();
        let group = group.map(ToOwned::to_owned);
        tokio::task::spawn_blocking(move || list_trash_sync(&base_path, group.as_deref()))
            .await
            .map_err(|e| StorageError::Other(format!("list_trash panicked: {e}")))?
    }

    pub async fn restore_trash(
        &self,
        group: &str,
        trash_name: &str,
        target_name: Option<&str>,
    ) -> Result<ObjectRepo, StorageError> {
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;
        if trash_name.contains('/') || trash_name.contains("..") {
            return Err(StorageError::InvalidInput("invalid trash name".to_string()));
        }
        let (orig_repo, _) = parse_trash_name(trash_name)?;
        let final_name = target_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&orig_repo)
            .to_string();
        validate_repo_or_group_name(&final_name).map_err(StorageError::InvalidInput)?;

        let group_dir = self.base_path.join(group);
        let trash_path = group_dir.join(trash_name);
        let target_path = group_dir.join(&final_name);
        let group_owned = group.to_string();
        let trash_owned = trash_name.to_string();
        let final_clone = final_name.clone();

        let restored_stats = tokio::task::spawn_blocking(move || -> Result<RepoStats, StorageError> {
            if !trash_path.is_dir() {
                return Err(StorageError::NotFound(format!(
                    "trash entry {trash_owned} not found"
                )));
            }
            if let Err(e) = rename_noreplace(&trash_path, &target_path) {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(StorageError::RepoAlreadyExists(format!(
                        "{group_owned}/{final_clone}"
                    )));
                }
                return Err(StorageError::Io(e));
            }
            sync_dir(&group_dir)?;
            let idx = RedbIndex::open_or_rebuild(&target_path)?;
            let stats = idx.stats;
            idx.index.close();
            Ok(stats)
        })
        .await
        .map_err(|e| StorageError::Other(format!("restore_trash panicked: {e}")))??;

        let key = ObjectRepo {
            group: group.to_string(),
            repo: final_name,
        };
        self.stats.write().insert(key.clone(), restored_stats);
        Ok(key)
    }

    pub async fn purge_trash_entry(
        &self,
        group: &str,
        trash_name: &str,
    ) -> Result<u64, StorageError> {
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;
        if trash_name.contains('/') || trash_name.contains("..") {
            return Err(StorageError::InvalidInput("invalid trash name".to_string()));
        }
        let _ = parse_trash_name(trash_name)?;

        let group_dir = self.base_path.join(group);
        let trash_path = group_dir.join(trash_name);
        let purging_name = trash_name.replacen(".trash-", ".purging-", 1);
        let purging_path = group_dir.join(purging_name);

        let trash_owned = trash_name.to_string();
        tokio::task::spawn_blocking(move || -> Result<u64, StorageError> {
            if !trash_path.is_dir() {
                return Err(StorageError::NotFound(format!(
                    "trash entry {trash_owned} not found"
                )));
            }
            let freed = dir_disk_bytes(&trash_path);
            if let Err(e) = fs::rename(&trash_path, &purging_path) {
                if e.kind() == std::io::ErrorKind::NotFound {
                    return Err(StorageError::NotFound(format!(
                        "trash entry {trash_owned} already moved"
                    )));
                }
                return Err(StorageError::Io(e));
            }
            fs::remove_dir_all(&purging_path)?;
            let _ = sync_dir(&group_dir);
            Ok(freed)
        })
        .await
        .map_err(|e| StorageError::Other(format!("purge_trash_entry panicked: {e}")))?
    }

    pub async fn sweep_orphaned_purging(&self) -> Result<u64, StorageError> {
        let base = self.base_path.clone();
        tokio::task::spawn_blocking(move || sweep_orphaned_purging_sync(&base))
            .await
            .map_err(|e| StorageError::Other(format!("sweep_orphaned_purging panicked: {e}")))?
    }

    pub async fn purge_expired_trash(&self) -> Result<u64, StorageError> {
        let retention = self.cfg.trash_retention;
        if retention.is_zero() {
            return Ok(0);
        }
        let base = self.base_path.clone();
        tokio::task::spawn_blocking(move || purge_expired_trash_sync(&base, retention))
            .await
            .map_err(|e| StorageError::Other(format!("purge_expired_trash panicked: {e}")))?
    }

    pub async fn spawn_background_tasks(self: &Arc<Self>) {
        let mut handles = self.bg_handles.lock().await;

        // 1. Idle / LRU repo evictor
        let mr_idle = Arc::clone(self);
        let tick_dur = (self.cfg.repo_idle_timeout / 2)
            .clamp(Duration::from_secs(1), Duration::from_secs(15));
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_dur);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = mr_idle.cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let _ = mr_idle.evict_idle_repos().await;
                    }
                }
            }
        }));

        // 2. Startup orphan .purging-* sweep & hourly trash retention purge
        if !self.cfg.trash_retention.is_zero() {
            let mr_trash = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                let _ = mr_trash.sweep_orphaned_purging().await;
                tokio::select! {
                    _ = mr_trash.cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
                let _ = mr_trash.purge_expired_trash().await;
                let mut interval = tokio::time::interval(Duration::from_secs(3600));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = mr_trash.cancel.cancelled() => break,
                        _ = interval.tick() => {
                            let _ = mr_trash.purge_expired_trash().await;
                        }
                    }
                }
            }));
        }

        // 3. Optional bounded background compactor
        if self.cfg.bg_compact_enabled {
            let mr_cmp = Arc::clone(self);
            handles.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(60));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = mr_cmp.cancel.cancelled() => break,
                        _ = interval.tick() => {
                            mr_cmp.run_background_compaction_pass().await;
                        }
                    }
                }
            }));
        }
    }

    async fn run_background_compaction_pass(&self) {
        let candidates: Vec<ObjectRepo> = {
            let st = self.inner.read();
            st.repos
                .iter()
                .filter_map(|(k, e)| {
                    let s = e.repo.stats_snapshot();
                    if !s.compaction_in_progress
                        && s.reclaimable_bytes() >= self.cfg.bg_compact_min_reclaimable
                    {
                        Some(k.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };

        for key in candidates {
            if self.cancel.is_cancelled() {
                break;
            }
            let Ok(_permit) = self.compact_sem.clone().acquire_owned().await else {
                break;
            };
            let target_size = self.cfg.pack_target_size;
            if let Ok(guard) = self.open_repo(&key, target_size).await
                && let Ok(report) = guard
                    .compact(
                        CompactOptions {
                            target_vol_id: None,
                            dead_ratio_threshold: self.cfg.bg_compact_dead_ratio,
                            min_reclaimable_bytes: self.cfg.bg_compact_min_reclaimable,
                            seal_active_if_dirty: false,
                        },
                        self.cancel.clone(),
                        None,
                    )
                    .await
                && report.reclaimed_bytes > 0
            {
                telemetry::record_compaction_reclaimed(report.reclaimed_bytes);
            }
        }
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();

        let handles: Vec<JoinHandle<()>> = {
            let mut g = self.bg_handles.lock().await;
            std::mem::take(&mut *g)
        };
        for h in handles {
            let _ = h.await;
        }

        let open_repos: Vec<(ObjectRepo, Arc<RepoEntry>)> = {
            let mut st = self.inner.write();
            st.closed = true;
            st.repos.drain().collect()
        };

        for (k, entry) in open_repos {
            let snap = entry.repo.stats_snapshot();
            self.stats.write().insert(k, snap);
            let _ = entry.repo.close().await;
        }
    }
}

/// Top-level unified storage manager routing local groups via [`MultiRepo`] and S3 groups
/// via [`S3GroupClient`], sharing [`FdCache`], [`S3FifoCache`], and [`SnapshotManager`].
pub struct StorageManager {
    local: Arc<MultiRepo>,
    s3_groups: ArcSwap<HashMap<String, Arc<S3GroupClient>>>,
    snapshots: Arc<SnapshotManager>,
    storage_cfg: StorageConfig,
    stateless_s3: bool,
    cancel: CancellationToken,
    fs_free_cache: SyncMutex<(Option<Instant>, u64)>,
    fs_free_bytes_atomic: AtomicU64,
    fs_free_refresh_lock: Mutex<()>,
    warm_cancel: Mutex<Option<CancellationToken>>,
    warm_handles: Mutex<Vec<JoinHandle<()>>>,
    bg_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl StorageManager {
    pub fn open(
        storage_cfg: StorageConfig,
        cancel: CancellationToken,
    ) -> Result<Self, StorageError> {
        Self::open_with_bcachefs_backend(storage_cfg, cancel, Arc::new(KernelBcachefsBackend))
    }

    pub fn open_with_bcachefs_backend(
        storage_cfg: StorageConfig,
        cancel: CancellationToken,
        backend: Arc<dyn BcachefsBackend>,
    ) -> Result<Self, StorageError> {
        Self::open_internal(storage_cfg, cancel, false, backend)
    }

    /// Opens `StorageManager` in zero-local-disk stateless S3 mode without creating or probing
    /// `$MEGAREST_BASE_PATH`.
    pub fn open_stateless_s3(
        storage_cfg: StorageConfig,
        cancel: CancellationToken,
    ) -> Result<Self, StorageError> {
        Self::open_internal(storage_cfg, cancel, true, Arc::new(KernelBcachefsBackend))
    }

    fn open_internal(
        storage_cfg: StorageConfig,
        cancel: CancellationToken,
        stateless_s3: bool,
        backend: Arc<dyn BcachefsBackend>,
    ) -> Result<Self, StorageError> {
        let snapshots = Arc::new(if stateless_s3 {
            SnapshotManager::new_disabled(storage_cfg.base_path.clone())
        } else {
            fs::create_dir_all(&storage_cfg.base_path)?;
            SnapshotManager::new(
                storage_cfg.base_path.clone(),
                storage_cfg.bcachefs_snapshots,
                Arc::clone(&backend),
            )?
        });

        let initial_free = if stateless_s3 {
            0
        } else if snapshots.is_enabled() {
            backend
                .query_free_now_bytes(&storage_cfg.base_path)
                .ok()
                .flatten()
                .unwrap_or_else(|| {
                    statvfs(&storage_cfg.base_path)
                        .map(|d| d.available_bytes)
                        .unwrap_or(0)
                })
        } else {
            statvfs(&storage_cfg.base_path)
                .map(|d| d.available_bytes)
                .unwrap_or(0)
        };

        let local = Arc::new(MultiRepo::new_with_bcachefs(
            storage_cfg.base_path.clone(),
            storage_cfg.clone(),
            cancel.child_token(),
            if snapshots.is_enabled() {
                Some(backend)
            } else {
                None
            },
        ));
        Ok(Self {
            local,
            s3_groups: ArcSwap::from_pointee(HashMap::new()),
            snapshots,
            storage_cfg,
            stateless_s3,
            cancel,
            fs_free_cache: SyncMutex::new((Some(Instant::now()), initial_free)),
            fs_free_bytes_atomic: AtomicU64::new(initial_free),
            fs_free_refresh_lock: Mutex::new(()),
            warm_cancel: Mutex::new(None),
            warm_handles: Mutex::new(Vec::new()),
            bg_handles: Mutex::new(Vec::new()),
        })
    }

    #[inline]
    pub fn snapshots(&self) -> &Arc<SnapshotManager> {
        &self.snapshots
    }

    #[inline]
    pub fn is_stateless_s3(&self) -> bool {
        self.stateless_s3
    }

    #[inline]
    pub fn local(&self) -> &Arc<MultiRepo> {
        &self.local
    }

    #[inline]
    pub fn cache(&self) -> &Arc<S3FifoCache> {
        self.local.cache()
    }

    #[inline]
    pub fn fd_cache(&self) -> &Arc<FdCache> {
        self.local.fd_cache()
    }

    #[inline]
    pub fn storage_cfg(&self) -> &StorageConfig {
        &self.storage_cfg
    }

    pub fn s3_group(&self, group: &str) -> Option<Arc<S3GroupClient>> {
        self.s3_groups.load().get(group).cloned()
    }

    pub fn s3_groups_snapshot(&self) -> Arc<HashMap<String, Arc<S3GroupClient>>> {
        self.s3_groups.load_full()
    }

    pub fn insert_s3_group(&self, client: Arc<S3GroupClient>) {
        let mut next = (*self.s3_groups.load_full()).clone();
        next.insert(client.group().to_string(), client);
        self.s3_groups.store(Arc::new(next));
    }

    /// Rebuilds the S3 group client map from `auth` and atomically swaps it in.
    ///
    /// When `bg_warm` is true, cancels any in-flight warmers and launches bounded-concurrency
    /// local & S3 stats warming tasks under `self.cancel`.
    pub async fn sync_groups(&self, auth: &CompiledAuth, bg_warm: bool) -> Result<(), StorageError> {
        let mut new_s3 = HashMap::new();
        let mut local_groups = Vec::new();
        let old_s3 = self.s3_groups.load_full();

        for (group_name, group_cfg) in &auth.groups {
            if !group_cfg.is_hosted() {
                continue;
            }
            match &group_cfg.backend {
                EffectiveBackend::NotHosted { .. } => continue,
                EffectiveBackend::Local { .. } => {
                    local_groups.push(group_name.clone());
                }
                EffectiveBackend::S3(s3_cfg) => {
                    let client = Arc::new(S3GroupClient::from_config(
                        group_name.clone(),
                        s3_cfg,
                        Arc::clone(self.cache()),
                        &self.storage_cfg,
                    )?);
                    // Preserve any already-warmed repo stats across reloads when endpoint didn't wipe.
                    if let Some(prev) = old_s3.get(group_name) {
                        for (rk, _) in prev.list_repos_with_stats() {
                            if prev.get_cached_stats(&rk.repo).is_some() {
                                let _ = client.create_repo(&rk.repo);
                            }
                        }
                    }
                    new_s3.insert(group_name.clone(), client);
                }
            }
        }

        if self.stateless_s3 && !local_groups.is_empty() {
            return Err(StorageError::InvalidInput(format!(
                "stateless S3 mode (zero local disk) cannot enable local storage groups: {:?}",
                local_groups
            )));
        }

        let s3_clients: Vec<Arc<S3GroupClient>> = new_s3.values().cloned().collect();
        self.s3_groups.store(Arc::new(new_s3));

        if bg_warm {
            self.spawn_warm_tasks(local_groups, s3_clients).await;
        }
        Ok(())
    }

    async fn spawn_warm_tasks(
        &self,
        local_groups: Vec<String>,
        s3_clients: Vec<Arc<S3GroupClient>>,
    ) {
        if let Some(prev) = self.warm_cancel.lock().await.take() {
            prev.cancel();
        }
        let old_handles = {
            let mut g = self.warm_handles.lock().await;
            std::mem::take(&mut *g)
        };
        for h in old_handles {
            let _ = h.await;
        }

        let child = self.cancel.child_token();
        *self.warm_cancel.lock().await = Some(child.clone());
        let mut handles = Vec::new();

        if !local_groups.is_empty() {
            let local = Arc::clone(&self.local);
            let lc = child.clone();
            handles.push(tokio::spawn(async move {
                local.warm_local_stats(&local_groups, lc).await;
            }));
        }

        if !s3_clients.is_empty() {
            let sem = Arc::new(Semaphore::new(4));
            for client in s3_clients {
                let c = child.clone();
                let s = Arc::clone(&sem);
                handles.push(tokio::spawn(async move {
                    let permit = tokio::select! {
                        _ = c.cancelled() => return,
                        res = s.acquire_owned() => match res {
                            Ok(p) => p,
                            Err(_) => return,
                        },
                    };
                    let _permit = permit;
                    tokio::select! {
                        _ = c.cancelled() => {}
                        _ = client.warm_group_stats(c.clone()) => {}
                    }
                }));
            }
        }

        *self.warm_handles.lock().await = handles;
    }

    pub async fn spawn_background_tasks(self: &Arc<Self>) {
        let mut bg = self.bg_handles.lock().await;

        if !self.stateless_s3 {
            self.local.spawn_background_tasks().await;

            let mgr_fs = Arc::clone(self);
            bg.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(10));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = mgr_fs.cancel.cancelled() => break,
                        _ = interval.tick() => {
                            let _ = mgr_fs.refresh_free_bytes_async(true).await;
                        }
                    }
                }
            }));
        }

        let s3_interval = self.storage_cfg.s3_stats_refresh_interval;
        if !s3_interval.is_zero() {
            let mgr_s3 = Arc::clone(self);
            bg.push(tokio::spawn(async move {
                let start = tokio::time::Instant::now() + s3_interval;
                let mut interval = tokio::time::interval_at(start, s3_interval);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = mgr_s3.cancel.cancelled() => break,
                        _ = interval.tick() => {
                            mgr_s3.rescan_all_s3().await;
                        }
                    }
                }
            }));
        }
    }

    /// Spawns periodic `bcachefs` CoW accounting refresh (5m + startup) and snapshot scheduling (60s).
    pub async fn spawn_snapshot_tasks(self: &Arc<Self>, auth: Arc<AuthStore>) {
        if self.stateless_s3 || !self.snapshots.is_enabled() {
            return;
        }
        let mut bg = self.bg_handles.lock().await;

        let mgr_acct = Arc::clone(self);
        let auth_acct = Arc::clone(&auth);
        bg.push(tokio::spawn(async move {
            let local_groups = || -> Vec<String> {
                auth_acct
                    .snapshot()
                    .groups
                    .iter()
                    .filter(|(_, g)| {
                        matches!(g.backend, EffectiveBackend::Local { .. }) && g.is_hosted()
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            };
            mgr_acct
                .snapshots
                .refresh_all_accounting(&local_groups())
                .await;
            let start = tokio::time::Instant::now() + Duration::from_secs(300);
            let mut interval = tokio::time::interval_at(start, Duration::from_secs(300));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = mgr_acct.cancel.cancelled() => break,
                    _ = interval.tick() => {
                        mgr_acct.snapshots.refresh_all_accounting(&local_groups()).await;
                    }
                }
            }
        }));

        let mgr_sched = Arc::clone(self);
        let auth_sched = Arc::clone(&auth);
        bg.push(tokio::spawn(async move {
            let start = tokio::time::Instant::now() + Duration::from_secs(60);
            let mut interval = tokio::time::interval_at(start, Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = mgr_sched.cancel.cancelled() => break,
                    _ = interval.tick() => {
                        mgr_sched
                            .snapshots
                            .run_scheduler_pass(&mgr_sched, &auth_sched, unix_now_secs())
                            .await;
                    }
                }
            }
        }));
    }

    #[inline]
    pub fn cached_free_bytes(&self) -> u64 {
        self.fs_free_bytes_atomic.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn invalidate_free_bytes_cache(&self) {
        self.fs_free_cache.lock().0 = None;
    }

    /// Decrements cached local free space after committing local bytes without expiring the
    /// 1s TTL cache, avoiding per-blob `statvfs`/ioctl calls during replication bursts.
    #[inline]
    pub fn note_local_bytes_written(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut g = self.fs_free_cache.lock();
        if let (Some(_), cached) = &mut *g {
            let next = cached.saturating_sub(bytes);
            *cached = next;
            self.fs_free_bytes_atomic.store(next, Ordering::Relaxed);
        }
    }

    pub async fn refresh_free_bytes_async(&self, force: bool) -> Option<u64> {
        if self.stateless_s3 {
            return None;
        }
        if !force {
            let g = self.fs_free_cache.lock();
            if let (Some(ts), cached) = *g
                && ts.elapsed() < FREE_BYTES_CACHE_TTL
            {
                return Some(cached);
            }
        }
        let _refresh_guard = self.fs_free_refresh_lock.lock().await;
        if !force {
            let g = self.fs_free_cache.lock();
            if let (Some(ts), cached) = *g
                && ts.elapsed() < FREE_BYTES_CACHE_TTL
            {
                return Some(cached);
            }
        }
        let base = self.storage_cfg.base_path.clone();
        let bch = if self.snapshots.is_enabled() {
            Some(Arc::clone(self.snapshots.backend()))
        } else {
            None
        };
        match tokio::task::spawn_blocking(move || -> std::io::Result<u64> {
            if let Some(backend) = bch
                && let Ok(Some(bytes)) = backend.query_free_now_bytes(&base)
            {
                return Ok(bytes);
            }
            statvfs(&base).map(|d| d.available_bytes)
        })
        .await
        {
            Ok(Ok(avail)) => {
                self.fs_free_bytes_atomic.store(avail, Ordering::Relaxed);
                *self.fs_free_cache.lock() = (Some(Instant::now()), avail);
                Some(avail)
            }
            _ => None,
        }
    }

    pub fn group_logical_bytes(&self, group: &str) -> u64 {
        if let Some(client) = self.s3_group(group) {
            return client
                .list_repos_with_stats()
                .into_iter()
                .filter(|(rk, _)| !rk.repo.starts_with('.'))
                .map(|(_, st)| st.logical_bytes)
                .fold(0u64, u64::saturating_add);
        }
        self.local.group_logical_bytes_local(group)
    }

    pub async fn check_upload_quota(
        &self,
        group: &str,
        quota_bytes: Option<u64>,
        is_s3: bool,
        kind: ObjectKind,
        upload_len: u64,
    ) -> Result<(), StorageError> {
        if kind == ObjectKind::Locks {
            return Ok(());
        }

        let is_prune_meta = matches!(
            kind,
            ObjectKind::Config | ObjectKind::Keys | ObjectKind::Index | ObjectKind::Snapshots
        );

        if let Some(quota) = quota_bytes {
            let used = self.group_logical_bytes(group);
            let limit = if is_prune_meta {
                quota.saturating_add(PRUNE_HEADROOM_BYTES)
            } else {
                quota
            };
            if used.saturating_add(upload_len) > limit {
                telemetry::record_quota_rejection("group_quota");
                return Err(StorageError::InsufficientStorage(format!(
                    "group {group:?} logical quota exceeded ({used} + {upload_len} > {limit} bytes)"
                )));
            }
        }

        if !is_s3 && self.storage_cfg.min_free_bytes > 0 {
            let avail = self
                .refresh_free_bytes_async(false)
                .await
                .unwrap_or_else(|| self.cached_free_bytes());
            let floor = if is_prune_meta {
                self.storage_cfg.min_free_bytes / 4
            } else {
                self.storage_cfg.min_free_bytes
            };
            if avail.saturating_sub(upload_len) < floor {
                telemetry::record_quota_rejection("min_free");
                return Err(StorageError::InsufficientStorage(format!(
                    "filesystem free space floor reached (available {avail}, upload {upload_len}, floor {floor} bytes)"
                )));
            }
        }

        Ok(())
    }

    /// Enforces ONLY `MEGAREST_MIN_FREE_BYTES` for inbound peer replication writes.
    ///
    /// Inbound replicated blobs intentionally bypass per-group `quota` so a node that
    /// hit quota remains a faithful mirror of backups already accepted by its peer.
    pub async fn check_inbound_replication_free_space(
        &self,
        kind: ObjectKind,
        upload_len: u64,
    ) -> Result<(), StorageError> {
        if kind == ObjectKind::Locks || self.storage_cfg.min_free_bytes == 0 {
            return Ok(());
        }
        let is_prune_meta = matches!(
            kind,
            ObjectKind::Config | ObjectKind::Keys | ObjectKind::Index | ObjectKind::Snapshots
        );
        let avail = self
            .refresh_free_bytes_async(false)
            .await
            .unwrap_or_else(|| self.cached_free_bytes());
        let floor = if is_prune_meta {
            self.storage_cfg.min_free_bytes / 4
        } else {
            self.storage_cfg.min_free_bytes
        };
        if avail.saturating_sub(upload_len) < floor {
            telemetry::record_quota_rejection("min_free");
            return Err(StorageError::InsufficientStorage(format!(
                "filesystem free space floor reached during inbound replication (available {avail}, upload {upload_len}, floor {floor} bytes)"
            )));
        }
        Ok(())
    }

    /// Triggers bounded-concurrency rescan across all active S3 groups.
    pub async fn rescan_all_s3(&self) {
        let clients: Vec<Arc<S3GroupClient>> = self.s3_groups.load().values().cloned().collect();
        let sem = Arc::new(Semaphore::new(4));
        let mut handles = Vec::with_capacity(clients.len());
        for c in clients {
            let s = Arc::clone(&sem);
            let cancel = self.cancel.clone();
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = s.acquire_owned().await else {
                    return;
                };
                if !cancel.is_cancelled() {
                    let _ = c.warm_group_stats(cancel).await;
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    /// Returns merged point-in-time repo stats for all known local and S3 repositories `(key, stats, is_s3)`.
    pub fn all_repo_stats(&self) -> Vec<(ObjectRepo, RepoStats, bool)> {
        let mut merged: BTreeMap<ObjectRepo, (RepoStats, bool)> = BTreeMap::new();
        for (rk, st) in self.local.list_repos_with_stats() {
            merged.insert(rk, (st, false));
        }
        for client in self.s3_groups.load().values() {
            for (rk, st) in client.list_repos_with_stats() {
                merged.insert(rk, (st, true));
            }
        }
        merged
            .into_iter()
            .map(|(rk, (st, is_s3))| (rk, st, is_s3))
            .collect()
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let bg_handles = {
            let mut g = self.bg_handles.lock().await;
            std::mem::take(&mut *g)
        };
        for h in bg_handles {
            let _ = h.await;
        }
        if let Some(wc) = self.warm_cancel.lock().await.take() {
            wc.cancel();
        }
        let handles = {
            let mut g = self.warm_handles.lock().await;
            std::mem::take(&mut *g)
        };
        for h in handles {
            let _ = h.await;
        }
        self.local.shutdown().await;
    }
}

pub fn parse_trash_name(name: &str) -> Result<(String, i64), StorageError> {
    let rest = name
        .strip_prefix(".trash-")
        .ok_or_else(|| StorageError::InvalidInput(format!("not a trash entry: {name}")))?;
    let (repo, ts_str) = rest.rsplit_once('-').ok_or_else(|| {
        StorageError::InvalidInput(format!("invalid trash name (missing timestamp): {name}"))
    })?;
    if repo.is_empty() || validate_repo_or_group_name(repo).is_err() {
        return Err(StorageError::InvalidInput(format!(
            "invalid repo name in trash entry: {name}"
        )));
    }
    let nanos: i64 = ts_str.parse().map_err(|e| {
        StorageError::InvalidInput(format!("invalid timestamp in trash entry {name}: {e}"))
    })?;
    Ok((repo.to_string(), nanos))
}

fn dir_disk_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total = total.saturating_add(dir_disk_bytes(&p));
        } else if let Ok(meta) = entry.metadata() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn list_trash_sync(base_path: &Path, group_filter: Option<&str>) -> Result<Vec<TrashEntry>, StorageError> {
    let groups: Vec<String> = if let Some(g) = group_filter {
        validate_repo_or_group_name(g).map_err(StorageError::InvalidInput)?;
        vec![g.to_string()]
    } else {
        let Ok(entries) = fs::read_dir(base_path) else {
            return Ok(Vec::new());
        };
        entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_dir() {
                    return None;
                }
                let s = e.file_name().to_str()?.to_string();
                if s.starts_with('.') {
                    None
                } else {
                    Some(s)
                }
            })
            .collect()
    };

    let mut out = Vec::new();
    for g in groups {
        let gdir = base_path.join(&g);
        let Ok(entries) = fs::read_dir(&gdir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let Some(name) = e.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            if !name.starts_with(".trash-") {
                continue;
            }
            let Ok((repo, nanos)) = parse_trash_name(&name) else {
                continue;
            };
            out.push(TrashEntry {
                group: g.clone(),
                repo,
                trash_name: name,
                deleted_at_unix_ns: nanos,
                disk_bytes: dir_disk_bytes(&p),
            });
        }
    }
    out.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.trash_name.cmp(&b.trash_name)));
    Ok(out)
}

fn sweep_orphaned_purging_sync(base_path: &Path) -> Result<u64, StorageError> {
    let Ok(groups) = fs::read_dir(base_path) else {
        return Ok(0);
    };
    let mut swept = 0u64;
    for g in groups.flatten() {
        let gdir = g.path();
        if !gdir.is_dir() {
            continue;
        }
        let Some(gname) = g.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if gname.starts_with('.') {
            continue;
        }
        let Ok(entries) = fs::read_dir(&gdir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            if e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".purging-"))
            {
                fs::remove_dir_all(&p)?;
                swept += 1;
            }
        }
    }
    Ok(swept)
}

fn purge_expired_trash_sync(base_path: &Path, retention: Duration) -> Result<u64, StorageError> {
    let entries = list_trash_sync(base_path, None)?;
    let now_ns = unix_now_nanos();
    let ret_ns = i64::try_from(retention.as_nanos()).unwrap_or(i64::MAX);
    let mut purged = 0u64;

    for e in entries {
        if now_ns.saturating_sub(e.deleted_at_unix_ns) < ret_ns {
            continue;
        }
        let gdir = base_path.join(&e.group);
        let trash_path = gdir.join(&e.trash_name);
        let purging_name = e.trash_name.replacen(".trash-", ".purging-", 1);
        let purging_path = gdir.join(purging_name);
        if fs::rename(&trash_path, &purging_path).is_err() {
            continue;
        }
        if fs::remove_dir_all(&purging_path).is_ok() {
            let _ = sync_dir(&gdir);
            purged += 1;
        }
    }
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{ObjectId, ObjectKind};
    use sha2::{Digest, Sha256};

    fn test_storage_cfg(base: &Path) -> StorageConfig {
        StorageConfig {
            base_path: base.to_path_buf(),
            pack_target_size: 1024 * 1024,
            group_commit_window: Duration::ZERO,
            repo_idle_timeout: Duration::from_secs(60),
            max_open_repos: 2,
            trash_retention: Duration::from_secs(3600),
            min_free_bytes: 0,
            ..StorageConfig::default()
        }
    }

    #[test]
    fn parse_trash_name_rejects_empty_repo_and_accepts_hyphens() {
        let (r, ts) = parse_trash_name(".trash-my-host-01-1700000000000000000").unwrap();
        assert_eq!(r, "my-host-01");
        assert_eq!(ts, 1_700_000_000_000_000_000);

        assert!(parse_trash_name(".trash--12345").is_err());
        assert!(parse_trash_name(".trash-repo-notanumber").is_err());
        assert!(parse_trash_name("not-trash-1").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn coalesced_open_refcount_conflict_trash_restore_and_purge() {
        let dir = tempfile::tempdir().unwrap();
        let mr = Arc::new(MultiRepo::new(
            dir.path(),
            test_storage_cfg(dir.path()),
            CancellationToken::new(),
        ));

        let key = ObjectRepo {
            group: "hosts".to_string(),
            repo: "web-01".to_string(),
        };
        mr.create_repo(&key, 1024 * 1024).await.unwrap();
        assert!(matches!(
            mr.create_repo(&key, 1024 * 1024).await,
            Err(StorageError::RepoAlreadyExists(_))
        ));

        // Coalesced concurrent open + write
        let mut joins = Vec::new();
        for _ in 0..8 {
            let m = Arc::clone(&mr);
            let k = key.clone();
            joins.push(tokio::spawn(async move {
                m.open_repo(&k, 1024 * 1024).await.unwrap()
            }));
        }
        let mut guards = Vec::new();
        for j in joins {
            guards.push(j.await.unwrap());
        }
        let payload = b"hello restic world";
        let d: [u8; 32] = Sha256::digest(payload).into();
        let id = ObjectId::with_digest(ObjectKind::Data, d).unwrap();
        guards[0].put_blob_bytes(id, payload).await.unwrap();

        // While RepoGuard is held -> delete_repo MUST return Conflict (409)!
        assert!(matches!(mr.delete_repo(&key).await, Err(StorageError::Conflict(_))));
        drop(guards);

        // Now idle -> soft-delete succeeds!
        let trash = mr.delete_repo(&key).await.unwrap();
        assert_eq!(trash.repo, "web-01");
        assert!(matches!(
            mr.open_repo(&key, 1024 * 1024).await,
            Err(StorageError::NotFound(_))
        ));

        // Listing trash finds it
        let list = mr.list_trash(Some("hosts")).await.unwrap();
        assert_eq!(list.len(), 1);

        // Restore under custom name, then verify conflict when target already exists
        let alt_key = mr
            .restore_trash("hosts", &trash.trash_name, Some("web-02"))
            .await
            .unwrap();
        assert_eq!(alt_key.repo, "web-02");

        // Re-create web-01, delete it, then fail restoring duplicate web-02 on top of web-02
        mr.create_repo(&key, 1024 * 1024).await.unwrap();
        let dup_trash = mr.delete_repo(&key).await.unwrap();
        assert!(matches!(
            mr.restore_trash("hosts", &dup_trash.trash_name, Some("web-02")).await,
            Err(StorageError::RepoAlreadyExists(_))
        ));
        mr.purge_trash_entry("hosts", &dup_trash.trash_name).await.unwrap();
        {
            let g = mr.open_repo(&alt_key, 1024 * 1024).await.unwrap();
            assert_eq!(g.head_blob(&id).unwrap(), payload.len() as u64);
        }

        // Delete web-02 & purge it explicitly
        let trash2 = mr.delete_repo(&alt_key).await.unwrap();
        assert!(mr.purge_trash_entry("hosts", &trash2.trash_name).await.unwrap() > 0);
        assert!(mr.list_trash(None).await.unwrap().is_empty());

        // Orphaned .purging-* dir sweep on startup
        let orphan = dir.path().join("hosts/.purging-stale-999");
        fs::create_dir_all(&orphan).unwrap();
        fs::write(orphan.join("junk"), b"123").unwrap();
        assert_eq!(mr.sweep_orphaned_purging().await.unwrap(), 1);
        assert!(!orphan.exists());

        mr.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lru_eviction_and_warm_stats_and_clean_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let mr = Arc::new(MultiRepo::new(
            dir.path(),
            test_storage_cfg(dir.path()),
            CancellationToken::new(),
        ));

        for i in 1..=4 {
            let k = ObjectRepo {
                group: "g".to_string(),
                repo: format!("r{i}"),
            };
            mr.create_repo(&k, 1024 * 1024).await.unwrap();
            let g = mr.open_repo(&k, 1024 * 1024).await.unwrap();
            g.put_blob_bytes(ObjectId::config(), b"cfg").await.unwrap();
        }

        // max_open_repos is 2 -> evict_idle_repos reduces open repos to <= 2 while preserving stats
        assert_eq!(mr.open_count_sync(), 4);
        // Set repo_idle_timeout to 60s so only LRU excess (4 - 2 = 2) evicts
        let evicted = mr.evict_idle_repos().await;
        assert_eq!(evicted, 2);
        assert_eq!(mr.open_count_sync(), 2);
        assert_eq!(mr.list_repos_with_stats().len(), 4);

        mr.shutdown().await;

        // Fresh MultiRepo warms local stats from disk
        let mr2 = MultiRepo::new(
            dir.path(),
            test_storage_cfg(dir.path()),
            CancellationToken::new(),
        );
        mr2.warm_local_stats(&["g".to_string()], CancellationToken::new())
            .await;
        assert_eq!(mr2.list_repos_with_stats().len(), 4);
        mr2.shutdown().await;
    }

    #[tokio::test]
    async fn storage_manager_routes_local_and_s3_and_merges_stats() {
        use object_store::memory::InMemory;

        let dir = tempfile::tempdir().unwrap();
        let mgr = StorageManager::open(test_storage_cfg(dir.path()), CancellationToken::new()).unwrap();

        let local_key = ObjectRepo {
            group: "localgrp".to_string(),
            repo: "r1".to_string(),
        };
        mgr.local().create_repo(&local_key, 1024 * 1024).await.unwrap();
        {
            let g = mgr.local().open_repo(&local_key, 1024 * 1024).await.unwrap();
            g.put_blob_bytes(ObjectId::config(), b"cfg").await.unwrap();
        }

        let mem: Arc<dyn object_store::ObjectStore> = Arc::new(InMemory::new());
        let s3_client = Arc::new(S3GroupClient::from_store(
            "s3grp".to_string(),
            "pfx".to_string(),
            mem,
            Arc::clone(mgr.cache()),
            1024 * 1024,
            10 * 1024 * 1024,
        ));
        mgr.insert_s3_group(Arc::clone(&s3_client));
        s3_client.create_repo("r2").unwrap();
        s3_client
            .put_blob_bytes("r2", ObjectId::config(), b"s3cfg")
            .await
            .unwrap();

        let all = mgr.all_repo_stats();
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|(k, _, is_s3)| k == &local_key && !*is_s3));
        assert!(all
            .iter()
            .any(|(k, st, is_s3)| k.group == "s3grp" && k.repo == "r2" && *is_s3 && st.initialized));

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn note_local_bytes_written_decrements_cached_free_bytes_without_expiring_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = StorageManager::open(test_storage_cfg(dir.path()), CancellationToken::new()).unwrap();

        let initial = mgr.refresh_free_bytes_async(true).await.unwrap();
        assert!(initial > 1024);
        assert_eq!(mgr.cached_free_bytes(), initial);

        mgr.note_local_bytes_written(1024);
        assert_eq!(mgr.cached_free_bytes(), initial - 1024);
        // TTL timestamp must remain populated so subsequent non-forced reads use the cache.
        assert!(mgr.fs_free_cache.lock().0.is_some());
        assert_eq!(
            mgr.refresh_free_bytes_async(false).await.unwrap(),
            initial - 1024
        );

        mgr.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn warm_local_stats_concurrent_with_open_repo_and_group_logical_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = Arc::new(
            StorageManager::open(test_storage_cfg(dir.path()), CancellationToken::new()).unwrap(),
        );

        let k1 = ObjectRepo {
            group: "grp".to_string(),
            repo: "r1".to_string(),
        };
        let k2 = ObjectRepo {
            group: "grp".to_string(),
            repo: "r2".to_string(),
        };
        mgr.local().create_repo(&k1, 1024 * 1024).await.unwrap();
        mgr.local().create_repo(&k2, 1024 * 1024).await.unwrap();

        let p1 = vec![0x11u8; 2048];
        let p2 = vec![0x22u8; 4096];
        let d1 = ObjectId::with_digest(ObjectKind::Data, Sha256::digest(&p1).into()).unwrap();
        let d2 = ObjectId::with_digest(ObjectKind::Data, Sha256::digest(&p2).into()).unwrap();
        {
            let g1 = mgr.local().open_repo(&k1, 1024 * 1024).await.unwrap();
            g1.put_blob_bytes(d1, &p1).await.unwrap();
            let g2 = mgr.local().open_repo(&k2, 1024 * 1024).await.unwrap();
            g2.put_blob_bytes(d2, &p2).await.unwrap();
        }

        // Open r1 still live while r2 is evicted/closed: group_logical_bytes combines both.
        assert_eq!(mgr.group_logical_bytes("grp"), 2048 + 4096);
        mgr.shutdown().await;

        let mr2 = Arc::new(MultiRepo::new(
            dir.path(),
            test_storage_cfg(dir.path()),
            CancellationToken::new(),
        ));
        let warm_mr = Arc::clone(&mr2);
        let open_mr = Arc::clone(&mr2);
        let open_key = k1.clone();
        let (warm_res, open_res) = tokio::join!(
            tokio::spawn(async move {
                warm_mr
                    .warm_local_stats(&["grp".to_string()], CancellationToken::new())
                    .await;
            }),
            tokio::spawn(async move { open_mr.open_repo(&open_key, 1024 * 1024).await })
        );
        warm_res.unwrap();
        let g = open_res.unwrap().unwrap();
        assert_eq!(g.head_blob(&d1).unwrap(), 2048);
        drop(g);
        assert_eq!(mr2.group_logical_bytes_local("grp"), 2048 + 4096);
        mr2.shutdown().await;
    }
}
