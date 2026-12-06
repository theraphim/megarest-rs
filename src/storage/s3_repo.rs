//! S3-compatible per-group backend powered by `object_store` (`aws` feature) and local
//! `$MEGAREST_BASE_PATH/.s3-locks.redb` lock storage.
//!
//! Preserves native restic S3 layout (`{prefix}/{repo}/config` and
//! `{prefix}/{repo}/{kind}/{sha256}`), atomic non-overwrite checks (`PutMode::Create`),
//! streaming multipart uploads that `abort()` on SHA-256 mismatch, fail-closed list error
//! propagation, `S3FifoCache` caching of `<= 256 KiB` metadata/range slices, and bounded
//! background repo stats warming.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use object_store::aws::AmazonS3Builder;
use object_store::path::Path as ObjectPath;
use object_store::{
    Certificate, ClientOptions, GetOptions, GetRange, ObjectStore, PutMode, PutOptions, PutPayload,
};
use parking_lot::{Mutex, RwLock};
use redb::{Database, Durability, ReadableTable, TableDefinition};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::auth::EffectiveS3Config;
use crate::cache::{CACHE_MAX_RANGE_BYTES, CacheKey, S3FifoCache};
use crate::config::StorageConfig;

use super::{
    BlobEntry, ObjectId, ObjectKind, ObjectRepo, RepoStats, StorageError, VerifyProgress,
    VerifyReport, parse_hex_sha256, unix_now_secs, validate_repo_or_group_name,
};

const S3_LOCKS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("s3_locks");
const IO_BUF_BYTES: usize = 256 * 1024;
const MULTIPART_PART_BYTES: usize = 8 * 1024 * 1024;

/// Atomic S3 backend operation counters for Prometheus telemetry.
#[derive(Debug, Default)]
pub struct S3OpCounters {
    pub head_ok: AtomicU64,
    pub head_not_found: AtomicU64,
    pub head_err: AtomicU64,
    pub get_ok: AtomicU64,
    pub get_not_found: AtomicU64,
    pub get_err: AtomicU64,
    pub put_ok: AtomicU64,
    pub put_exists: AtomicU64,
    pub put_err: AtomicU64,
    pub multipart_ok: AtomicU64,
    pub multipart_abort: AtomicU64,
    pub multipart_err: AtomicU64,
    pub list_ok: AtomicU64,
    pub list_err: AtomicU64,
    pub delete_ok: AtomicU64,
    pub delete_not_found: AtomicU64,
    pub delete_err: AtomicU64,
}

impl S3OpCounters {
    pub fn snapshot(&self) -> Vec<(&'static str, &'static str, u64)> {
        vec![
            ("head", "ok", self.head_ok.load(Ordering::Relaxed)),
            (
                "head",
                "not_found",
                self.head_not_found.load(Ordering::Relaxed),
            ),
            ("head", "err", self.head_err.load(Ordering::Relaxed)),
            ("get", "ok", self.get_ok.load(Ordering::Relaxed)),
            (
                "get",
                "not_found",
                self.get_not_found.load(Ordering::Relaxed),
            ),
            ("get", "err", self.get_err.load(Ordering::Relaxed)),
            ("put", "ok", self.put_ok.load(Ordering::Relaxed)),
            ("put", "exists", self.put_exists.load(Ordering::Relaxed)),
            ("put", "err", self.put_err.load(Ordering::Relaxed)),
            (
                "multipart",
                "ok",
                self.multipart_ok.load(Ordering::Relaxed),
            ),
            (
                "multipart",
                "abort",
                self.multipart_abort.load(Ordering::Relaxed),
            ),
            (
                "multipart",
                "err",
                self.multipart_err.load(Ordering::Relaxed),
            ),
            ("list", "ok", self.list_ok.load(Ordering::Relaxed)),
            ("list", "err", self.list_err.load(Ordering::Relaxed)),
            ("delete", "ok", self.delete_ok.load(Ordering::Relaxed)),
            (
                "delete",
                "not_found",
                self.delete_not_found.load(Ordering::Relaxed),
            ),
            ("delete", "err", self.delete_err.load(Ordering::Relaxed)),
        ]
    }
}

/// Shared local `redb` store for S3 repository locks (`$MEGAREST_BASE_PATH/.s3-locks.redb`),
/// keyed by `[group]\0[repo]\0[sha256: 32B]`.
pub struct S3LocksStore {
    db: Database,
    write_mu: Mutex<()>,
}

impl S3LocksStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let db = Database::create(path).map_err(|e| StorageError::Db(e.to_string()))?;
        {
            let mut txn = db
                .begin_write()
                .map_err(|e| StorageError::Db(e.to_string()))?;
            txn.set_durability(Durability::Immediate);
            let _ = txn
                .open_table(S3_LOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            txn.commit().map_err(|e| StorageError::Db(e.to_string()))?;
        }
        Ok(Self {
            db,
            write_mu: Mutex::new(()),
        })
    }

    fn lock_key(group: &str, repo: &str, digest: &[u8; 32]) -> Vec<u8> {
        let mut key = Vec::with_capacity(group.len() + repo.len() + 34);
        key.extend_from_slice(group.as_bytes());
        key.push(0);
        key.extend_from_slice(repo.as_bytes());
        key.push(0);
        key.extend_from_slice(digest);
        key
    }

    fn repo_prefix_bounds(group: &str, repo: &str) -> (Vec<u8>, Vec<u8>) {
        let mut start = Vec::with_capacity(group.len() + repo.len() + 2);
        start.extend_from_slice(group.as_bytes());
        start.push(0);
        start.extend_from_slice(repo.as_bytes());
        start.push(0);

        let mut end = start.clone();
        if let Some(last) = end.last_mut() {
            *last = 1;
        }
        (start, end)
    }

    pub fn put_lock_sync(
        &self,
        group: &str,
        repo: &str,
        digest: [u8; 32],
        data: &[u8],
    ) -> Result<(), StorageError> {
        let _wg = self.write_mu.lock();
        let key = Self::lock_key(group, repo, &digest);
        let mut txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        txn.set_durability(Durability::Immediate);
        {
            let mut tbl = txn
                .open_table(S3_LOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            if tbl
                .get(key.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?
                .is_some()
            {
                return Err(StorageError::AlreadyExists(format!(
                    "lock {}",
                    hex::encode(digest)
                )));
            }
            tbl.insert(key.as_slice(), data)
                .map_err(|e| StorageError::Db(e.to_string()))?;
        }
        txn.commit().map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(())
    }

    pub fn get_lock_sync(
        &self,
        group: &str,
        repo: &str,
        digest: [u8; 32],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let key = Self::lock_key(group, repo, &digest);
        let txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = txn
            .open_table(S3_LOCKS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let val = tbl
            .get(key.as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
            .map(|g| g.value().to_vec());
        Ok(val)
    }

    pub fn head_lock_sync(
        &self,
        group: &str,
        repo: &str,
        digest: [u8; 32],
    ) -> Result<Option<u64>, StorageError> {
        let key = Self::lock_key(group, repo, &digest);
        let txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = txn
            .open_table(S3_LOCKS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let val = tbl
            .get(key.as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
            .map(|g| g.value().len() as u64);
        Ok(val)
    }

    pub fn list_locks_sync(&self, group: &str, repo: &str) -> Result<Vec<BlobEntry>, StorageError> {
        let (start, end) = Self::repo_prefix_bounds(group, repo);
        let prefix_len = start.len();
        let txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = txn
            .open_table(S3_LOCKS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl
            .range(start.as_slice()..end.as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StorageError::Db(e.to_string()))?;
            let kb = k.value();
            if kb.len() == prefix_len + 32 && kb.starts_with(&start) {
                out.push(BlobEntry {
                    name: hex::encode(&kb[prefix_len..]),
                    size: v.value().len() as u64,
                });
            }
        }
        Ok(out)
    }

    pub fn list_locks_raw_sync(
        &self,
        group: &str,
        repo: &str,
    ) -> Result<Vec<([u8; 32], Vec<u8>)>, StorageError> {
        let (start, end) = Self::repo_prefix_bounds(group, repo);
        let prefix_len = start.len();
        let txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = txn
            .open_table(S3_LOCKS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl
            .range(start.as_slice()..end.as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StorageError::Db(e.to_string()))?;
            let kb = k.value();
            if kb.len() == prefix_len + 32 && kb.starts_with(&start) {
                let mut d = [0u8; 32];
                d.copy_from_slice(&kb[prefix_len..]);
                out.push((d, v.value().to_vec()));
            }
        }
        Ok(out)
    }

    pub fn delete_lock_sync(
        &self,
        group: &str,
        repo: &str,
        digest: [u8; 32],
    ) -> Result<(), StorageError> {
        let _wg = self.write_mu.lock();
        let key = Self::lock_key(group, repo, &digest);
        let mut txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        txn.set_durability(Durability::Immediate);
        {
            let mut tbl = txn
                .open_table(S3_LOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let removed = tbl
                .remove(key.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            if removed.is_none() {
                return Err(StorageError::NotFound(format!(
                    "lock {}",
                    hex::encode(digest)
                )));
            }
        }
        txn.commit().map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(())
    }

    pub async fn put_lock(
        self: &Arc<Self>,
        group: &str,
        repo: &str,
        digest: [u8; 32],
        data: Vec<u8>,
    ) -> Result<(), StorageError> {
        let me = Arc::clone(self);
        let g = group.to_string();
        let r = repo.to_string();
        tokio::task::spawn_blocking(move || me.put_lock_sync(&g, &r, digest, &data))
            .await
            .map_err(|e| StorageError::Other(format!("s3 lock put panicked: {e}")))?
    }

    pub async fn get_lock(
        self: &Arc<Self>,
        group: &str,
        repo: &str,
        digest: [u8; 32],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let me = Arc::clone(self);
        let g = group.to_string();
        let r = repo.to_string();
        tokio::task::spawn_blocking(move || me.get_lock_sync(&g, &r, digest))
            .await
            .map_err(|e| StorageError::Other(format!("s3 lock get panicked: {e}")))?
    }

    pub async fn head_lock(
        self: &Arc<Self>,
        group: &str,
        repo: &str,
        digest: [u8; 32],
    ) -> Result<Option<u64>, StorageError> {
        let me = Arc::clone(self);
        let g = group.to_string();
        let r = repo.to_string();
        tokio::task::spawn_blocking(move || me.head_lock_sync(&g, &r, digest))
            .await
            .map_err(|e| StorageError::Other(format!("s3 lock head panicked: {e}")))?
    }

    pub async fn list_locks(
        self: &Arc<Self>,
        group: &str,
        repo: &str,
    ) -> Result<Vec<BlobEntry>, StorageError> {
        let me = Arc::clone(self);
        let g = group.to_string();
        let r = repo.to_string();
        tokio::task::spawn_blocking(move || me.list_locks_sync(&g, &r))
            .await
            .map_err(|e| StorageError::Other(format!("s3 lock list panicked: {e}")))?
    }

    pub async fn list_locks_raw(
        self: &Arc<Self>,
        group: &str,
        repo: &str,
    ) -> Result<Vec<([u8; 32], Vec<u8>)>, StorageError> {
        let me = Arc::clone(self);
        let g = group.to_string();
        let r = repo.to_string();
        tokio::task::spawn_blocking(move || me.list_locks_raw_sync(&g, &r))
            .await
            .map_err(|e| StorageError::Other(format!("s3 lock list panicked: {e}")))?
    }

    pub async fn delete_lock(
        self: &Arc<Self>,
        group: &str,
        repo: &str,
        digest: [u8; 32],
    ) -> Result<(), StorageError> {
        let me = Arc::clone(self);
        let g = group.to_string();
        let r = repo.to_string();
        tokio::task::spawn_blocking(move || me.delete_lock_sync(&g, &r, digest))
            .await
            .map_err(|e| StorageError::Other(format!("s3 lock delete panicked: {e}")))?
    }
}

/// Streaming response from an S3 object or range read.
pub struct S3GetStream {
    pub total_size: u64,
    pub start: u64,
    pub len: u64,
    pub rx: mpsc::Receiver<Result<Bytes, StorageError>>,
}

#[derive(Debug, Clone, Default)]
struct S3StatsEntry {
    stats: RepoStats,
    last_scanned_unix: u64,
}

/// Per-group S3 client handling restic object layout, multipart SHA-256 verification,
/// cached reads (`<= 256 KiB`), fail-closed listings, and background stats warming.
pub struct S3GroupClient {
    group: String,
    prefix: String,
    store: Arc<dyn ObjectStore>,
    locks: Arc<S3LocksStore>,
    cache: Arc<S3FifoCache>,
    stage_mem_limit: u64,
    max_upload_size: u64,
    stats: Arc<RwLock<BTreeMap<ObjectRepo, S3StatsEntry>>>,
    counters: Arc<S3OpCounters>,
}

impl S3GroupClient {
    pub fn from_config(
        group: String,
        cfg: &EffectiveS3Config,
        locks: Arc<S3LocksStore>,
        cache: Arc<S3FifoCache>,
        storage_cfg: &StorageConfig,
    ) -> Result<Self, StorageError> {
        let endpoint =
            if cfg.endpoint.starts_with("http://") || cfg.endpoint.starts_with("https://") {
                cfg.endpoint.clone()
            } else if cfg.use_ssl {
                format!("https://{}", cfg.endpoint)
            } else {
                format!("http://{}", cfg.endpoint)
            };
        let allow_http = endpoint.starts_with("http://") || !cfg.use_ssl;

        let mut client_opts = ClientOptions::new()
            .with_allow_http(allow_http)
            .with_pool_max_idle_per_host(32)
            .with_pool_idle_timeout(Duration::from_secs(90))
            .with_connect_timeout(Duration::from_secs(10))
            .with_timeout(Duration::from_secs(300));

        if let Some(ca_path) = &cfg.ca_file {
            let pem_bytes = fs::read(ca_path).map_err(|e| {
                StorageError::InvalidInput(format!(
                    "failed to read s3_ca_file {}: {e}",
                    ca_path.display()
                ))
            })?;
            for cert in parse_pem_certificates(&pem_bytes, ca_path)? {
                client_opts = client_opts.with_root_certificate(cert);
            }
        }

        let s3 = AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name(&cfg.bucket)
            .with_access_key_id(&cfg.access_key)
            .with_secret_access_key(&cfg.secret_key)
            .with_region(&cfg.region)
            .with_allow_http(allow_http)
            .with_virtual_hosted_style_request(!cfg.path_style)
            .with_client_options(client_opts)
            .build()
            .map_err(|e| StorageError::Other(format!("failed to build S3 client: {e}")))?;

        Ok(Self::from_store(
            group,
            cfg.prefix.clone(),
            Arc::new(s3),
            locks,
            cache,
            storage_cfg.stage_mem_limit,
            storage_cfg.max_upload_size,
        ))
    }

    pub fn from_store(
        group: String,
        prefix: String,
        store: Arc<dyn ObjectStore>,
        locks: Arc<S3LocksStore>,
        cache: Arc<S3FifoCache>,
        stage_mem_limit: u64,
        max_upload_size: u64,
    ) -> Self {
        Self {
            group,
            prefix: prefix.trim_matches('/').to_string(),
            store,
            locks,
            cache,
            stage_mem_limit: stage_mem_limit.max(IO_BUF_BYTES as u64),
            max_upload_size,
            stats: Arc::new(RwLock::new(BTreeMap::new())),
            counters: Arc::new(S3OpCounters::default()),
        }
    }

    #[inline]
    pub fn group(&self) -> &str {
        &self.group
    }

    #[inline]
    pub fn counters(&self) -> &Arc<S3OpCounters> {
        &self.counters
    }

    fn repo_key(&self, repo: &str) -> ObjectRepo {
        ObjectRepo {
            group: self.group.clone(),
            repo: repo.to_string(),
        }
    }

    fn repo_prefix_str(&self, repo: &str) -> String {
        if self.prefix.is_empty() {
            repo.to_string()
        } else {
            format!("{}/{}", self.prefix, repo)
        }
    }

    fn object_path(&self, repo: &str, id: &ObjectId) -> Result<ObjectPath, StorageError> {
        let base = self.repo_prefix_str(repo);
        let raw = match id.kind {
            ObjectKind::Config => format!("{base}/config"),
            ObjectKind::Locks => {
                return Err(StorageError::InvalidInput(
                    "locks do not map to S3 paths".to_string(),
                ));
            }
            kind => {
                let digest = id.id.ok_or_else(|| {
                    StorageError::InvalidInput(format!("{kind:?} missing SHA-256 id"))
                })?;
                format!("{base}/{}/{}", kind.as_str(), hex::encode(digest))
            }
        };
        ObjectPath::parse(raw).map_err(|e| StorageError::InvalidInput(format!("bad S3 path: {e}")))
    }

    pub fn create_repo(&self, repo: &str) -> Result<(), StorageError> {
        validate_repo_or_group_name(repo).map_err(StorageError::InvalidInput)?;
        let rk = self.repo_key(repo);
        let mut g = self.stats.write();
        let entry = g.entry(rk).or_default();
        entry.stats.initialized = true;
        Ok(())
    }

    pub async fn head_blob(&self, repo: &str, id: &ObjectId) -> Result<u64, StorageError> {
        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            return self
                .locks
                .head_lock(&self.group, repo, digest)
                .await?
                .ok_or_else(|| StorageError::NotFound(format!("lock {}", hex::encode(digest))));
        }

        let path = self.object_path(repo, id)?;
        match self.store.head(&path).await {
            Ok(meta) => {
                self.counters.head_ok.fetch_add(1, Ordering::Relaxed);
                Ok(meta.size)
            }
            Err(object_store::Error::NotFound { .. }) => {
                self.counters.head_not_found.fetch_add(1, Ordering::Relaxed);
                Err(StorageError::NotFound(format!("s3 object {path}")))
            }
            Err(e) => {
                self.counters.head_err.fetch_add(1, Ordering::Relaxed);
                Err(StorageError::Other(format!("s3 head {path}: {e}")))
            }
        }
    }

    /// Opens an object or byte range (`start..end`), serving bounded `<= 256 KiB` slices
    /// (and un-ranged small objects `<= 256 KiB`) from `S3FifoCache` while streaming larger
    /// downloads directly from `object_store`.
    pub async fn open_get(
        &self,
        repo: &str,
        id: &ObjectId,
        range: Option<Range<u64>>,
    ) -> Result<S3GetStream, StorageError> {
        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            let data = self
                .locks
                .get_lock(&self.group, repo, digest)
                .await?
                .ok_or_else(|| StorageError::NotFound(format!("lock {}", hex::encode(digest))))?;
            let total_size = data.len() as u64;
            let (start, end) = match range {
                Some(r) => {
                    if r.start > r.end || r.end > total_size {
                        return Err(StorageError::InvalidInput(
                            "lock range out of bounds".to_string(),
                        ));
                    }
                    (r.start, r.end)
                }
                None => (0, total_size),
            };
            let len = end - start;
            let (tx, rx) = mpsc::channel(2);
            if len > 0 {
                let slice = Bytes::copy_from_slice(&data[start as usize..end as usize]);
                let _ = tx.send(Ok(slice)).await;
            }
            return Ok(S3GetStream {
                total_size,
                start,
                len,
                rx,
            });
        }

        let rk = Arc::new(self.repo_key(repo));
        let sha_or_zero = id.id.unwrap_or([0u8; 32]);

        match range {
            None => {
                let full_key =
                    CacheKey::s3_slice(Arc::clone(&rk), id.kind, sha_or_zero, 0, u32::MAX);
                if self.cache.enabled()
                    && let Some((cached, _)) = self.cache.get(&full_key)
                {
                    let total_size = cached.len() as u64;
                    let (tx, rx) = mpsc::channel(2);
                    if !cached.is_empty() {
                        let _ = tx.send(Ok(cached)).await;
                    }
                    return Ok(S3GetStream {
                        total_size,
                        start: 0,
                        len: total_size,
                        rx,
                    });
                }

                let path = self.object_path(repo, id)?;
                let res = self.get_opts_raw(&path, None).await?;
                let total_size = res.meta.size;

                if self.cache.enabled() && total_size <= CACHE_MAX_RANGE_BYTES {
                    let bytes = res
                        .bytes()
                        .await
                        .map_err(|e| StorageError::Other(format!("s3 read {path}: {e}")))?;
                    self.cache.insert(full_key, bytes.clone());
                    let (tx, rx) = mpsc::channel(2);
                    if !bytes.is_empty() {
                        let _ = tx.send(Ok(bytes)).await;
                    }
                    return Ok(S3GetStream {
                        total_size,
                        start: 0,
                        len: total_size,
                        rx,
                    });
                }

                let rx = stream_get_result(path, res);
                Ok(S3GetStream {
                    total_size,
                    start: 0,
                    len: total_size,
                    rx,
                })
            }
            Some(r) => {
                if r.end < r.start {
                    return Err(StorageError::InvalidInput("range inverted".to_string()));
                }
                let len = r.end - r.start;
                if len == 0 {
                    let total_size = self.head_blob(repo, id).await?;
                    if r.start > total_size {
                        return Err(StorageError::InvalidInput(
                            "range start exceeds object size".to_string(),
                        ));
                    }
                    let (_, rx) = mpsc::channel(1);
                    return Ok(S3GetStream {
                        total_size,
                        start: r.start,
                        len: 0,
                        rx,
                    });
                }

                let slice_key = if self.cache.enabled() && len <= CACHE_MAX_RANGE_BYTES {
                    Some(CacheKey::s3_slice(
                        Arc::clone(&rk),
                        id.kind,
                        sha_or_zero,
                        r.start,
                        len as u32,
                    ))
                } else {
                    None
                };

                if let Some(key) = &slice_key
                    && let Some((cached, _)) = self.cache.get(key)
                {
                    // Return cached bytes along with an approximate/minimum size; callers using
                    // HTTP Range normally resolved `head_blob` first to compute Content-Range.
                    let total_size = r.end;
                    let (tx, rx) = mpsc::channel(2);
                    let _ = tx.send(Ok(cached)).await;
                    return Ok(S3GetStream {
                        total_size,
                        start: r.start,
                        len,
                        rx,
                    });
                }

                let path = self.object_path(repo, id)?;
                let res = self.get_opts_raw(&path, Some(r.clone())).await?;
                let total_size = res.meta.size;

                if let Some(key) = slice_key {
                    let bytes = res
                        .bytes()
                        .await
                        .map_err(|e| StorageError::Other(format!("s3 range {path}: {e}")))?;
                    self.cache.insert(key, bytes.clone());
                    let (tx, rx) = mpsc::channel(2);
                    let _ = tx.send(Ok(bytes)).await;
                    return Ok(S3GetStream {
                        total_size,
                        start: r.start,
                        len,
                        rx,
                    });
                }

                let rx = stream_get_result(path, res);
                Ok(S3GetStream {
                    total_size,
                    start: r.start,
                    len,
                    rx,
                })
            }
        }
    }

    /// Convenience helper reading a full object or bounded range into contiguous `Bytes`.
    pub async fn read_blob_range(
        &self,
        repo: &str,
        id: &ObjectId,
        range: Option<Range<u64>>,
    ) -> Result<Bytes, StorageError> {
        let mut stream = self.open_get(repo, id, range).await?;
        let mut out = Vec::with_capacity(usize::try_from(stream.len).unwrap_or(0));
        while let Some(item) = stream.rx.recv().await {
            out.extend_from_slice(&item?);
        }
        Ok(Bytes::from(out))
    }

    async fn get_opts_raw(
        &self,
        path: &ObjectPath,
        range: Option<Range<u64>>,
    ) -> Result<object_store::GetResult, StorageError> {
        let options = GetOptions {
            range: range.map(GetRange::Bounded),
            ..Default::default()
        };
        match self.store.get_opts(path, options).await {
            Ok(res) => {
                self.counters.get_ok.fetch_add(1, Ordering::Relaxed);
                Ok(res)
            }
            Err(object_store::Error::NotFound { .. }) => {
                self.counters.get_not_found.fetch_add(1, Ordering::Relaxed);
                Err(StorageError::NotFound(format!("s3 object {path}")))
            }
            Err(e) => {
                self.counters.get_err.fetch_add(1, Ordering::Relaxed);
                Err(StorageError::Other(format!("s3 get {path}: {e}")))
            }
        }
    }

    pub async fn put_blob_bytes(
        &self,
        repo: &str,
        id: ObjectId,
        data: &[u8],
    ) -> Result<(), StorageError> {
        self.put_blob_from_reader(
            repo,
            id,
            Some(data.len() as u64),
            std::io::Cursor::new(data),
        )
        .await
    }

    /// Uploads a blob from `reader`, computing SHA-256 on the fly.
    ///
    /// Payloads `<= stage_mem_limit` use single-request `PutMode::Create` (or `Overwrite` for
    /// `config`); larger payloads stream in `8 MiB` multipart parts and call `upload.abort()` if
    /// the digest or length does not match before `complete()`.
    pub async fn put_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        repo: &str,
        id: ObjectId,
        expected_len: Option<u64>,
        mut reader: R,
    ) -> Result<(), StorageError> {
        validate_repo_or_group_name(repo).map_err(StorageError::InvalidInput)?;
        if let Some(len) = expected_len
            && len > self.max_upload_size
        {
            return Err(StorageError::PayloadTooLarge(len));
        }

        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            if self.locks.head_lock(&self.group, repo, digest).await?.is_some() {
                return Err(StorageError::AlreadyExists(format!(
                    "lock {}",
                    hex::encode(digest)
                )));
            }
            let (data, total_len, actual_sha) =
                read_bounded_and_hash(&mut reader, self.max_upload_size).await?;
            if actual_sha != digest {
                return Err(StorageError::ChecksumMismatch);
            }
            if let Some(len) = expected_len
                && total_len != len
            {
                return Err(StorageError::InvalidInput(format!(
                    "Content-Length {len} does not match read body length {total_len}"
                )));
            }
            return self.locks.put_lock(&self.group, repo, digest, data).await;
        }

        let path = self.object_path(repo, &id)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; IO_BUF_BYTES];
        let mut mem = Vec::new();
        let mut total_len = 0u64;
        let mut multipart: Option<Box<dyn object_store::MultipartUpload>> = None;

        loop {
            let n = match reader.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if let Some(mut up) = multipart {
                        let _ = up.abort().await;
                        self.counters
                            .multipart_abort
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(StorageError::Io(e));
                }
            };
            if n == 0 {
                break;
            }
            total_len = match total_len.checked_add(n as u64) {
                Some(v) if v <= self.max_upload_size => v,
                _ => {
                    if let Some(mut up) = multipart {
                        let _ = up.abort().await;
                        self.counters
                            .multipart_abort
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(StorageError::PayloadTooLarge(
                        total_len.saturating_add(n as u64),
                    ));
                }
            };

            let slice = &buf[..n];
            hasher.update(slice);

            if let Some(up) = multipart.as_mut() {
                mem.extend_from_slice(slice);
                while mem.len() >= MULTIPART_PART_BYTES {
                    let chunk: Vec<u8> = mem.drain(..MULTIPART_PART_BYTES).collect();
                    if let Err(e) = up.put_part(PutPayload::from(Bytes::from(chunk))).await {
                        let _ = up.abort().await;
                        self.counters
                            .multipart_abort
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters.multipart_err.fetch_add(1, Ordering::Relaxed);
                        return Err(StorageError::Other(format!("s3 multipart part {path}: {e}")));
                    }
                }
            } else if (mem.len() as u64) + (n as u64) <= self.stage_mem_limit {
                mem.extend_from_slice(slice);
            } else {
                // Exceeded RAM staging limit: switch to streaming multipart upload.
                if id.kind.is_immutable() {
                    match self.store.head(&path).await {
                        Ok(_) => {
                            self.counters.put_exists.fetch_add(1, Ordering::Relaxed);
                            return Err(StorageError::AlreadyExists(format!("s3 object {path}")));
                        }
                        Err(object_store::Error::NotFound { .. }) => {}
                        Err(e) => {
                            self.counters.head_err.fetch_add(1, Ordering::Relaxed);
                            return Err(StorageError::Other(format!("s3 head {path}: {e}")));
                        }
                    }
                }

                let mut up = self.store.put_multipart(&path).await.map_err(|e| {
                    self.counters.multipart_err.fetch_add(1, Ordering::Relaxed);
                    StorageError::Other(format!("s3 put_multipart {path}: {e}"))
                })?;
                mem.extend_from_slice(slice);
                while mem.len() >= MULTIPART_PART_BYTES {
                    let chunk: Vec<u8> = mem.drain(..MULTIPART_PART_BYTES).collect();
                    if let Err(e) = up.put_part(PutPayload::from(Bytes::from(chunk))).await {
                        let _ = up.abort().await;
                        self.counters
                            .multipart_abort
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters.multipart_err.fetch_add(1, Ordering::Relaxed);
                        return Err(StorageError::Other(format!("s3 multipart part {path}: {e}")));
                    }
                }
                multipart = Some(up);
            }
        }

        let actual_sha: [u8; 32] = hasher.finalize().into();

        if let Some(mut up) = multipart {
            if let Some(expected) = id.id
                && actual_sha != expected
            {
                let _ = up.abort().await;
                self.counters
                    .multipart_abort
                    .fetch_add(1, Ordering::Relaxed);
                return Err(StorageError::ChecksumMismatch);
            }
            if let Some(len) = expected_len
                && total_len != len
            {
                let _ = up.abort().await;
                self.counters
                    .multipart_abort
                    .fetch_add(1, Ordering::Relaxed);
                return Err(StorageError::InvalidInput(format!(
                    "Content-Length {len} does not match read body length {total_len}"
                )));
            }
            if !mem.is_empty() {
                let tail = Bytes::from(std::mem::take(&mut mem));
                if let Err(e) = up.put_part(PutPayload::from(tail)).await {
                    let _ = up.abort().await;
                    self.counters
                        .multipart_abort
                        .fetch_add(1, Ordering::Relaxed);
                    self.counters.multipart_err.fetch_add(1, Ordering::Relaxed);
                    return Err(StorageError::Other(format!("s3 multipart tail {path}: {e}")));
                }
            }
            if let Err(e) = up.complete().await {
                let _ = up.abort().await;
                self.counters.multipart_err.fetch_add(1, Ordering::Relaxed);
                return match e {
                    object_store::Error::AlreadyExists { .. }
                    | object_store::Error::Precondition { .. } => {
                        Err(StorageError::AlreadyExists(format!("s3 object {path}")))
                    }
                    other => Err(StorageError::Other(format!(
                        "s3 multipart complete {path}: {other}"
                    ))),
                };
            }
            self.counters.multipart_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            if let Some(expected) = id.id
                && actual_sha != expected
            {
                return Err(StorageError::ChecksumMismatch);
            }
            if let Some(len) = expected_len
                && total_len != len
            {
                return Err(StorageError::InvalidInput(format!(
                    "Content-Length {len} does not match read body length {total_len}"
                )));
            }
            let mode = if id.kind.is_immutable() {
                PutMode::Create
            } else {
                PutMode::Overwrite
            };
            let opts = PutOptions {
                mode,
                ..Default::default()
            };
            match self
                .store
                .put_opts(&path, PutPayload::from(Bytes::from(mem)), opts)
                .await
            {
                Ok(_) => {
                    self.counters.put_ok.fetch_add(1, Ordering::Relaxed);
                }
                Err(object_store::Error::AlreadyExists { .. })
                | Err(object_store::Error::Precondition { .. }) => {
                    self.counters.put_exists.fetch_add(1, Ordering::Relaxed);
                    return Err(StorageError::AlreadyExists(format!("s3 object {path}")));
                }
                Err(e) => {
                    self.counters.put_err.fetch_add(1, Ordering::Relaxed);
                    return Err(StorageError::Other(format!("s3 put {path}: {e}")));
                }
            }
        }

        let rk = self.repo_key(repo);
        if id.kind == ObjectKind::Config {
            self.cache
                .invalidate_s3_object(&rk, ObjectKind::Config, [0; 32]);
        }
        self.record_put_stats(rk, id.kind, total_len);
        Ok(())
    }

    pub async fn list_blobs(
        &self,
        repo: &str,
        kind: ObjectKind,
    ) -> Result<Vec<BlobEntry>, StorageError> {
        validate_repo_or_group_name(repo).map_err(StorageError::InvalidInput)?;
        if kind == ObjectKind::Config {
            return Err(StorageError::InvalidInput(
                "config does not support listing".to_string(),
            ));
        }
        if kind == ObjectKind::Locks {
            return self.locks.list_locks(&self.group, repo).await;
        }

        let expected_prefix = format!("{}/{}/", self.repo_prefix_str(repo), kind.as_str());
        let list_prefix = ObjectPath::parse(format!("{}/{}", self.repo_prefix_str(repo), kind.as_str()))
            .map_err(|e| StorageError::InvalidInput(format!("bad list prefix: {e}")))?;

        let mut stream = self.store.list(Some(&list_prefix));
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            let meta = item.map_err(|e| {
                self.counters.list_err.fetch_add(1, Ordering::Relaxed);
                StorageError::Other(format!("s3 list {expected_prefix}: {e}"))
            })?;
            let loc = meta.location.as_ref();
            let Some(name) = loc.strip_prefix(&expected_prefix) else {
                continue;
            };
            if name.contains('/') || parse_hex_sha256(name).is_err() {
                continue;
            }
            out.push(BlobEntry {
                name: name.to_string(),
                size: meta.size,
            });
        }
        self.counters.list_ok.fetch_add(1, Ordering::Relaxed);
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn delete_blob(&self, repo: &str, id: &ObjectId) -> Result<u64, StorageError> {
        validate_repo_or_group_name(repo).map_err(StorageError::InvalidInput)?;
        if id.kind == ObjectKind::Locks {
            let digest = id
                .id
                .ok_or_else(|| StorageError::InvalidInput("lock missing SHA-256 id".to_string()))?;
            self.locks.delete_lock(&self.group, repo, digest).await?;
            return Ok(0);
        }

        let path = self.object_path(repo, id)?;
        let size = match self.store.head(&path).await {
            Ok(meta) => {
                self.counters.head_ok.fetch_add(1, Ordering::Relaxed);
                meta.size
            }
            Err(object_store::Error::NotFound { .. }) => {
                self.counters.head_not_found.fetch_add(1, Ordering::Relaxed);
                return Err(StorageError::NotFound(format!("s3 object {path}")));
            }
            Err(e) => {
                self.counters.head_err.fetch_add(1, Ordering::Relaxed);
                return Err(StorageError::Other(format!("s3 head {path}: {e}")));
            }
        };

        match self.store.delete(&path).await {
            Ok(()) => {
                self.counters.delete_ok.fetch_add(1, Ordering::Relaxed);
            }
            Err(object_store::Error::NotFound { .. }) => {
                self.counters
                    .delete_not_found
                    .fetch_add(1, Ordering::Relaxed);
                return Err(StorageError::NotFound(format!("s3 object {path}")));
            }
            Err(e) => {
                self.counters.delete_err.fetch_add(1, Ordering::Relaxed);
                return Err(StorageError::Other(format!("s3 delete {path}: {e}")));
            }
        }

        let rk = self.repo_key(repo);
        self.cache
            .invalidate_s3_object(&rk, id.kind, id.id.unwrap_or([0; 32]));
        self.record_delete_stats(rk, id.kind, size);
        Ok(size)
    }

    /// Streams every object in an S3 repository directly from S3 (bypassing `S3FifoCache`)
    /// and verifies SHA-256 digests against their object IDs, plus local locks in `.s3-locks.redb`.
    pub async fn verify_repo(
        &self,
        repo: &str,
        cancel: CancellationToken,
        mut progress: Option<Box<dyn FnMut(VerifyProgress) + Send>>,
    ) -> Result<VerifyReport, StorageError> {
        validate_repo_or_group_name(repo).map_err(StorageError::InvalidInput)?;
        let rk = self.repo_key(repo);
        self.cache.invalidate_repo(&rk);

        let mut report = VerifyReport::default();
        let mut to_check: Vec<(ObjectId, u64)> = Vec::new();

        match self.head_blob(repo, &ObjectId::config()).await {
            Ok(sz) => to_check.push((ObjectId::config(), sz)),
            Err(StorageError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }

        for kind in [
            ObjectKind::Keys,
            ObjectKind::Snapshots,
            ObjectKind::Index,
            ObjectKind::Data,
        ] {
            if cancel.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            for item in self.list_blobs(repo, kind).await? {
                if let Ok(digest) = parse_hex_sha256(&item.name)
                    && let Ok(id) = ObjectId::with_digest(kind, digest)
                {
                    to_check.push((id, item.size));
                }
            }
        }

        let locks = self.locks.list_locks_raw(&self.group, repo).await?;
        let objects_total = (to_check.len() + locks.len()) as u64;
        let mut done = 0u64;

        for (id, expected_size) in to_check {
            if cancel.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            let path = self.object_path(repo, &id)?;
            let res = self.get_opts_raw(&path, None).await?;
            let mut stream = res.into_stream();
            let mut hasher = Sha256::new();
            let mut actual_len = 0u64;
            while let Some(chunk) = stream.next().await {
                if cancel.is_cancelled() {
                    return Err(StorageError::Cancelled);
                }
                let bytes = chunk.map_err(|e| StorageError::Other(format!("s3 read {path}: {e}")))?;
                hasher.update(&bytes);
                actual_len = actual_len.saturating_add(bytes.len() as u64);
            }
            let actual_sha: [u8; 32] = hasher.finalize().into();
            if actual_len != expected_size {
                report.corrupt_items.push(format!(
                    "{path}: size mismatch (expected {expected_size}, got {actual_len})"
                ));
            } else if let Some(expected_sha) = id.id
                && actual_sha != expected_sha
            {
                report.corrupt_items.push(format!(
                    "{path}: SHA-256 mismatch (got {})",
                    hex::encode(actual_sha)
                ));
            } else {
                report.blobs_verified += 1;
                report.bytes_verified += actual_len;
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

        for (digest, data) in locks {
            if cancel.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            let actual_sha: [u8; 32] = Sha256::digest(&data).into();
            if actual_sha != digest {
                report.corrupt_items.push(format!(
                    "locks/{}: SHA-256 mismatch",
                    hex::encode(digest)
                ));
            } else {
                report.locks_verified += 1;
                report.bytes_verified += data.len() as u64;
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

        Ok(report)
    }

    pub fn list_repos_with_stats(&self) -> Vec<(ObjectRepo, RepoStats)> {
        self.stats
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.stats.clone()))
            .collect()
    }

    pub fn get_cached_stats(&self, repo: &str) -> Option<RepoStats> {
        let rk = self.repo_key(repo);
        self.stats.read().get(&rk).map(|e| e.stats.clone())
    }

    pub async fn lock_count(&self, repo: &str) -> Result<usize, StorageError> {
        Ok(self.locks.list_locks(&self.group, repo).await?.len())
    }

    pub fn needs_rescan(&self, repo: &str, max_age: Duration) -> bool {
        let rk = self.repo_key(repo);
        let now = unix_now_secs();
        let g = self.stats.read();
        let Some(entry) = g.get(&rk) else {
            return true;
        };
        if entry.last_scanned_unix == 0 {
            return true;
        }
        now.saturating_sub(entry.last_scanned_unix) >= max_age.as_secs()
    }

    fn record_put_stats(&self, rk: ObjectRepo, kind: ObjectKind, size: u64) {
        let now = unix_now_secs();
        let mut g = self.stats.write();
        let entry = g.entry(rk).or_default();
        entry.stats.initialized = true;
        if kind != ObjectKind::Config {
            entry.stats.logical_bytes = entry.stats.logical_bytes.saturating_add(size);
            entry.stats.apparent_bytes = entry.stats.logical_bytes;
            entry.stats.allocated_bytes = entry.stats.logical_bytes;
            if kind == ObjectKind::Snapshots {
                entry.stats.snapshot_count = entry.stats.snapshot_count.saturating_add(1);
            }
        }
        entry.stats.last_modified_unix = now;
    }

    fn record_delete_stats(&self, rk: ObjectRepo, kind: ObjectKind, size: u64) {
        let now = unix_now_secs();
        let mut g = self.stats.write();
        if let Some(entry) = g.get_mut(&rk) {
            if kind != ObjectKind::Config {
                entry.stats.logical_bytes = entry.stats.logical_bytes.saturating_sub(size);
                entry.stats.apparent_bytes = entry.stats.logical_bytes;
                entry.stats.allocated_bytes = entry.stats.logical_bytes;
                if kind == ObjectKind::Snapshots {
                    entry.stats.snapshot_count = entry.stats.snapshot_count.saturating_sub(1);
                }
            }
            entry.stats.last_modified_unix = now;
        }
    }

    /// Scans S3 prefix listings under `self.prefix` and populates cached `RepoStats` for all
    /// discovered repositories without blocking HTTP requests.
    pub async fn warm_group_stats(&self, cancel: CancellationToken) -> Result<(), StorageError> {
        let list_prefix = if self.prefix.is_empty() {
            None
        } else {
            Some(
                ObjectPath::parse(&self.prefix)
                    .map_err(|e| StorageError::InvalidInput(format!("bad group prefix: {e}")))?,
            )
        };

        let mut per_repo: HashMap<String, RepoStats> = HashMap::new();
        let mut stream = self.store.list(list_prefix.as_ref());
        while let Some(item) = stream.next().await {
            if cancel.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            let meta = item.map_err(|e| {
                self.counters.list_err.fetch_add(1, Ordering::Relaxed);
                StorageError::Other(format!("s3 warm list failed: {e}"))
            })?;
            let rel = if self.prefix.is_empty() {
                meta.location.as_ref()
            } else if let Some(rest) = meta
                .location
                .as_ref()
                .strip_prefix(&format!("{}/", self.prefix))
            {
                rest
            } else {
                continue;
            };
            let mut parts = rel.split('/');
            let Some(repo_name) = parts.next() else {
                continue;
            };
            if validate_repo_or_group_name(repo_name).is_err() {
                continue;
            }
            let Some(second) = parts.next() else {
                continue;
            };
            let ts = u64::try_from(meta.last_modified.timestamp()).unwrap_or(0);
            if second == "config" && parts.next().is_none() {
                let st = per_repo.entry(repo_name.to_string()).or_default();
                st.initialized = true;
                st.logical_bytes = st.logical_bytes.saturating_add(meta.size);
                st.apparent_bytes = st.logical_bytes;
                st.allocated_bytes = st.logical_bytes;
                st.last_modified_unix = st.last_modified_unix.max(ts);
                continue;
            }
            let Some(id_str) = parts.next() else {
                continue;
            };
            if parts.next().is_some() || parse_hex_sha256(id_str).is_err() {
                continue;
            }
            if matches!(second, "keys" | "snapshots" | "index" | "data") {
                let st = per_repo.entry(repo_name.to_string()).or_default();
                st.initialized = true;
                st.logical_bytes = st.logical_bytes.saturating_add(meta.size);
                st.apparent_bytes = st.logical_bytes;
                st.allocated_bytes = st.logical_bytes;
                if second == "snapshots" {
                    st.snapshot_count = st.snapshot_count.saturating_add(1);
                }
                st.last_modified_unix = st.last_modified_unix.max(ts);
            }
        }
        self.counters.list_ok.fetch_add(1, Ordering::Relaxed);

        let now = unix_now_secs();
        let mut g = self.stats.write();
        for (repo_name, st) in per_repo {
            g.insert(
                self.repo_key(&repo_name),
                S3StatsEntry {
                    stats: st,
                    last_scanned_unix: now,
                },
            );
        }
        Ok(())
    }

    /// Rescans a single S3 repository prefix and updates its cached `RepoStats`.
    pub async fn rescan_repo_stats(
        &self,
        repo: &str,
        cancel: CancellationToken,
    ) -> Result<RepoStats, StorageError> {
        validate_repo_or_group_name(repo).map_err(StorageError::InvalidInput)?;
        let prefix_str = self.repo_prefix_str(repo);
        let prefix = ObjectPath::parse(&prefix_str)
            .map_err(|e| StorageError::InvalidInput(format!("bad repo prefix: {e}")))?;

        let mut st = RepoStats::default();
        let expected_base = format!("{prefix_str}/");
        let mut stream = self.store.list(Some(&prefix));
        while let Some(item) = stream.next().await {
            if cancel.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            let meta = item.map_err(|e| {
                self.counters.list_err.fetch_add(1, Ordering::Relaxed);
                StorageError::Other(format!("s3 rescan list failed: {e}"))
            })?;
            let Some(rel) = meta.location.as_ref().strip_prefix(&expected_base) else {
                continue;
            };
            let ts = u64::try_from(meta.last_modified.timestamp()).unwrap_or(0);
            if rel == "config" {
                st.initialized = true;
                st.logical_bytes = st.logical_bytes.saturating_add(meta.size);
                st.apparent_bytes = st.logical_bytes;
                st.allocated_bytes = st.logical_bytes;
                st.last_modified_unix = st.last_modified_unix.max(ts);
                continue;
            }
            if let Some((kind_str, id_str)) = rel.split_once('/')
                && !id_str.contains('/')
                && parse_hex_sha256(id_str).is_ok()
                && matches!(kind_str, "keys" | "snapshots" | "index" | "data")
            {
                st.initialized = true;
                st.logical_bytes = st.logical_bytes.saturating_add(meta.size);
                st.apparent_bytes = st.logical_bytes;
                st.allocated_bytes = st.logical_bytes;
                if kind_str == "snapshots" {
                    st.snapshot_count = st.snapshot_count.saturating_add(1);
                }
                st.last_modified_unix = st.last_modified_unix.max(ts);
            }
        }
        self.counters.list_ok.fetch_add(1, Ordering::Relaxed);

        let now = unix_now_secs();
        self.stats.write().insert(
            self.repo_key(repo),
            S3StatsEntry {
                stats: st.clone(),
                last_scanned_unix: now,
            },
        );
        Ok(st)
    }

    /// Warms a list of known repository prefixes concurrently up to `concurrency`.
    pub async fn warm_repos_bounded(
        self: &Arc<Self>,
        repos: Vec<String>,
        concurrency: usize,
        cancel: CancellationToken,
    ) -> Result<(), StorageError> {
        let sem = Arc::new(Semaphore::new(concurrency.max(1)));
        let mut handles = Vec::with_capacity(repos.len());
        for repo in repos {
            let permit = sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;
            let me = Arc::clone(self);
            let c = cancel.clone();
            handles.push(tokio::spawn(async move {
                let _p = permit;
                if !c.is_cancelled() {
                    let _ = me.rescan_repo_stats(&repo, c).await;
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        Ok(())
    }
}

fn stream_get_result(
    path: ObjectPath,
    res: object_store::GetResult,
) -> mpsc::Receiver<Result<Bytes, StorageError>> {
    let (tx, rx) = mpsc::channel(8);
    let mut stream = res.into_stream();
    tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            let mapped = item.map_err(|e| StorageError::Other(format!("s3 stream {path}: {e}")));
            let is_err = mapped.is_err();
            if tx.send(mapped).await.is_err() || is_err {
                return;
            }
        }
    });
    rx
}

async fn read_bounded_and_hash<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: u64,
) -> Result<(Vec<u8>, u64, [u8; 32]), StorageError> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; IO_BUF_BYTES.min(64 * 1024)];
    let mut hasher = Sha256::new();
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let next = (out.len() as u64)
            .checked_add(n as u64)
            .ok_or_else(|| StorageError::PayloadTooLarge(u64::MAX))?;
        if next > max_len {
            return Err(StorageError::PayloadTooLarge(next));
        }
        let slice = &buf[..n];
        hasher.update(slice);
        out.extend_from_slice(slice);
    }
    let len = out.len() as u64;
    Ok((out, len, hasher.finalize().into()))
}

fn parse_pem_certificates(pem_bytes: &[u8], path: &Path) -> Result<Vec<Certificate>, StorageError> {
    let text = std::str::from_utf8(pem_bytes).map_err(|_| {
        StorageError::InvalidInput(format!("s3_ca_file {} is not valid UTF-8 PEM", path.display()))
    })?;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start_idx) = rest.find(BEGIN) {
        let after_start = &rest[start_idx..];
        let Some(end_rel) = after_start.find(END) else {
            return Err(StorageError::InvalidInput(format!(
                "unterminated PEM certificate block in {}",
                path.display()
            )));
        };
        let end_idx = end_rel + END.len();
        let block = &after_start[..end_idx];
        let cert = Certificate::from_pem(block.as_bytes()).map_err(|e| {
            StorageError::InvalidInput(format!(
                "invalid certificate in {}: {e}",
                path.display()
            ))
        })?;
        certs.push(cert);
        rest = &after_start[end_idx..];
    }
    if certs.is_empty() {
        return Err(StorageError::InvalidInput(format!(
            "no PEM certificates found in {}",
            path.display()
        )));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::BoxFuture;
    use object_store::memory::InMemory;
    use object_store::{MultipartUpload, PutMultipartOptions, UploadPart};
    use std::sync::atomic::AtomicBool;

    fn make_test_client(
        store: Arc<dyn ObjectStore>,
        stage_mem_limit: u64,
    ) -> (tempfile::TempDir, Arc<S3FifoCache>, S3GroupClient) {
        let dir = tempfile::tempdir().unwrap();
        let locks = Arc::new(S3LocksStore::open(dir.path().join(".s3-locks.redb")).unwrap());
        let cache = Arc::new(S3FifoCache::new(4 * 1024 * 1024));
        let client = S3GroupClient::from_store(
            "s3grp".to_string(),
            "/archive/prod/".to_string(),
            store,
            locks,
            Arc::clone(&cache),
            stage_mem_limit,
            100 * 1024 * 1024,
        );
        (dir, cache, client)
    }

    #[tokio::test]
    async fn s3_locks_store_crud_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join(".s3-locks.redb");
        let payload = b"lock payload";
        let digest: [u8; 32] = Sha256::digest(payload).into();

        {
            let store = Arc::new(S3LocksStore::open(&db_path).unwrap());
            store
                .put_lock("grp", "repo1", digest, payload.to_vec())
                .await
                .unwrap();
            store
                .put_lock("grp", "repo1-extra", digest, b"other".to_vec())
                .await
                .unwrap();
            assert!(matches!(
                store
                    .put_lock("grp", "repo1", digest, payload.to_vec())
                    .await,
                Err(StorageError::AlreadyExists(_))
            ));
            assert_eq!(
                store.head_lock("grp", "repo1", digest).await.unwrap(),
                Some(payload.len() as u64)
            );
            assert_eq!(
                store
                    .get_lock("grp", "repo1", digest)
                    .await
                    .unwrap()
                    .as_deref(),
                Some(&payload[..])
            );
            let list = store.list_locks("grp", "repo1").await.unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].name, hex::encode(digest));
        }

        // Reopen persists and delete returns NotFound if deleted twice.
        let reopened = Arc::new(S3LocksStore::open(&db_path).unwrap());
        assert_eq!(
            reopened.list_locks("grp", "repo1").await.unwrap().len(),
            1
        );
        reopened.delete_lock("grp", "repo1", digest).await.unwrap();
        assert!(matches!(
            reopened.delete_lock("grp", "repo1", digest).await,
            Err(StorageError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn s3_inmemory_crud_range_cache_and_stats() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let (_dir, cache, client) = make_test_client(store, 1024 * 1024);

        client.create_repo("host01").unwrap();
        assert_eq!(
            client.list_blobs("host01", ObjectKind::Snapshots).await.unwrap(),
            vec![]
        );
        assert!(matches!(
            client.head_blob("host01", &ObjectId::config()).await,
            Err(StorageError::NotFound(_))
        ));

        // Upload & overwrite config, verifying cache invalidation.
        client
            .put_blob_bytes("host01", ObjectId::config(), b"cfg-v1")
            .await
            .unwrap();
        assert_eq!(
            client
                .read_blob_range("host01", &ObjectId::config(), None)
                .await
                .unwrap()
                .as_ref(),
            b"cfg-v1"
        );
        // Second full GET hits cache
        assert_eq!(
            client
                .read_blob_range("host01", &ObjectId::config(), None)
                .await
                .unwrap()
                .as_ref(),
            b"cfg-v1"
        );
        assert_eq!(cache.detailed_stats().hits_small, 1);

        client
            .put_blob_bytes("host01", ObjectId::config(), b"cfg-v2")
            .await
            .unwrap();
        assert_eq!(
            client
                .read_blob_range("host01", &ObjectId::config(), None)
                .await
                .unwrap()
                .as_ref(),
            b"cfg-v2"
        );

        // Immutable snapshot + checksum mismatch + duplicate check.
        let snap = br#"{"time":"2026-01-01T00:00:00Z"}"#;
        let snap_sha: [u8; 32] = Sha256::digest(snap).into();
        let snap_id = ObjectId::with_digest(ObjectKind::Snapshots, snap_sha).unwrap();
        let bad_id = ObjectId::with_digest(ObjectKind::Snapshots, [0x11; 32]).unwrap();
        assert!(matches!(
            client.put_blob_bytes("host01", bad_id, snap).await,
            Err(StorageError::ChecksumMismatch)
        ));
        client
            .put_blob_bytes("host01", snap_id, snap)
            .await
            .unwrap();
        assert!(matches!(
            client.put_blob_bytes("host01", snap_id, snap).await,
            Err(StorageError::AlreadyExists(_))
        ));

        // Large object (> 256KiB) full read bypasses cache, small range hits cache.
        let data = vec![0x5Au8; 300 * 1024];
        let data_sha: [u8; 32] = Sha256::digest(&data).into();
        let data_id = ObjectId::with_digest(ObjectKind::Data, data_sha).unwrap();
        client
            .put_blob_bytes("host01", data_id, &data)
            .await
            .unwrap();
        let misses_before = cache.detailed_stats().misses;
        let got_full = client
            .read_blob_range("host01", &data_id, None)
            .await
            .unwrap();
        assert_eq!(got_full.len(), data.len());
        // Full >256KiB missed cache lookup on get (1 miss) and did NOT insert.
        assert_eq!(cache.detailed_stats().misses, misses_before + 1);

        let range_bytes = client
            .read_blob_range("host01", &data_id, Some(100..228))
            .await
            .unwrap();
        assert_eq!(range_bytes.as_ref(), &data[100..228]);
        let hits_before = cache.detailed_stats().hits_small + cache.detailed_stats().hits_main;
        let range_bytes_2 = client
            .read_blob_range("host01", &data_id, Some(100..228))
            .await
            .unwrap();
        assert_eq!(range_bytes_2.as_ref(), &data[100..228]);
        let hits_after = cache.detailed_stats().hits_small + cache.detailed_stats().hits_main;
        assert_eq!(hits_after, hits_before + 1);

        // Background stats warming matches live totals.
        client
            .warm_group_stats(CancellationToken::new())
            .await
            .unwrap();
        let st = client.get_cached_stats("host01").unwrap();
        assert!(st.initialized);
        assert_eq!(st.snapshot_count, 1);
        assert_eq!(
            st.logical_bytes,
            (b"cfg-v2".len() + snap.len() + data.len()) as u64
        );

        // Verify passes cleanly, and deleting removes from cache & S3.
        let rep = client
            .verify_repo("host01", CancellationToken::new(), None)
            .await
            .unwrap();
        assert_eq!(rep.blobs_verified, 3);
        assert_eq!(rep.corrupt_count(), 0);

        client.delete_blob("host01", &data_id).await.unwrap();
        assert!(matches!(
            client.delete_blob("host01", &data_id).await,
            Err(StorageError::NotFound(_))
        ));
    }

    #[derive(Debug)]
    struct MockStoreWithControls {
        inner: Arc<InMemory>,
        fail_list: AtomicBool,
        multipart_aborted: Arc<AtomicBool>,
    }

    impl std::fmt::Display for MockStoreWithControls {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("MockStoreWithControls")
        }
    }

    #[derive(Debug)]
    struct TrackingUpload {
        inner: Box<dyn MultipartUpload>,
        aborted: Arc<AtomicBool>,
    }

    impl MultipartUpload for TrackingUpload {
        fn put_part(&mut self, data: PutPayload) -> UploadPart {
            self.inner.put_part(data)
        }

        fn complete<'life0, 'async_trait>(
            &'life0 mut self,
        ) -> BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.complete()
        }

        fn abort<'life0, 'async_trait>(
            &'life0 mut self,
        ) -> BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.aborted.store(true, Ordering::Release);
            self.inner.abort()
        }
    }

    impl ObjectStore for MockStoreWithControls {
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
            let aborted = Arc::clone(&self.multipart_aborted);
            let inner = Arc::clone(&self.inner);
            Box::pin(async move {
                let up = inner.put_multipart_opts(location, opts).await?;
                Ok(Box::new(TrackingUpload { inner: up, aborted }) as Box<dyn MultipartUpload>)
            })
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
            if self.fail_list.load(Ordering::Acquire) {
                return futures::stream::iter(vec![Err(object_store::Error::Generic {
                    store: "mock",
                    source: "injected s3 list failure".into(),
                })])
                .boxed();
            }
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

    #[tokio::test]
    async fn s3_multipart_abort_on_sha_mismatch_and_strict_list_errors() {
        let aborted = Arc::new(AtomicBool::new(false));
        let mock = Arc::new(MockStoreWithControls {
            inner: Arc::new(InMemory::new()),
            fail_list: AtomicBool::new(false),
            multipart_aborted: Arc::clone(&aborted),
        });
        // Small stage_mem_limit so 600 KiB upload hits multipart path in fast unit test!
        let (_dir, _cache, client) = make_test_client(mock.clone(), 256 * 1024);

        let payload = vec![0x33u8; 600 * 1024];
        let real_sha: [u8; 32] = Sha256::digest(&payload).into();
        let wrong_id = ObjectId::with_digest(ObjectKind::Data, [0x77; 32]).unwrap();

        let err = client
            .put_blob_from_reader(
                "host01",
                wrong_id,
                Some(payload.len() as u64),
                std::io::Cursor::new(&payload),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::ChecksumMismatch));
        assert!(
            aborted.load(Ordering::Acquire),
            "multipart upload MUST call abort() on SHA-256 mismatch"
        );
        assert!(matches!(
            client.head_blob("host01", &wrong_id).await,
            Err(StorageError::NotFound(_))
        ));

        // Now upload with real digest -> multipart succeeds cleanly.
        let good_id = ObjectId::with_digest(ObjectKind::Data, real_sha).unwrap();
        client
            .put_blob_from_reader(
                "host01",
                good_id,
                Some(payload.len() as u64),
                std::io::Cursor::new(&payload),
            )
            .await
            .unwrap();
        assert_eq!(
            client.read_blob_range("host01", &good_id, None).await.unwrap(),
            payload
        );

        // Inject list error -> list_blobs MUST propagate error rather than returning empty vec!
        mock.fail_list.store(true, Ordering::Release);
        let list_err = client
            .list_blobs("host01", ObjectKind::Data)
            .await
            .unwrap_err();
        assert!(matches!(list_err, StorageError::Other(_)));
    }
}
