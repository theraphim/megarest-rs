use std::path::{Path, PathBuf};
use std::sync::Arc;

use efstore::common::FileEntry;
use efstore::error::{Error as EfError, Result as EfResult};
use efstore::root::{CompactHandler, Root, RootConfig, UploadOptions};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::index::RedbIndex;

/// Object kinds matching the restic REST protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectKind {
    Config = 0,
    Keys = 1,
    Locks = 2,
    Snapshots = 3,
    Index = 4,
    Data = 5,
}

impl ObjectKind {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "config" => Some(Self::Config),
            "keys" => Some(Self::Keys),
            "locks" => Some(Self::Locks),
            "data" => Some(Self::Data),
            "index" => Some(Self::Index),
            "snapshots" => Some(Self::Snapshots),
            _ => None,
        }
    }
}

/// A blob reference (for list responses).
#[derive(serde::Serialize)]
pub struct Blob {
    pub name: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub size: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Object identifier: kind + SHA256 ID.
#[derive(Debug, Clone)]
pub struct ObjectId {
    pub kind: ObjectKind,
    pub id: Vec<u8>,
}

/// Build the efstore key from an object ID: [kind_byte][sha256_bytes].
fn make_db_key(obj: &ObjectId) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + obj.id.len());
    key.push(obj.kind as u8);
    if obj.kind != ObjectKind::Config {
        key.extend_from_slice(&obj.id);
    }
    key
}

/// A single repository backed by efstore + redb.
pub struct Repo {
    root: Root<RedbIndex>,
    index: Arc<RedbIndex>,
    #[allow(dead_code)]
    basedir: PathBuf,
}

/// Errors specific to megarest.
#[derive(thiserror::Error, Debug)]
pub enum StoreError {
    #[error(transparent)]
    Efstore(#[from] EfError),

    #[error("checksum mismatch")]
    ChecksumMismatch,

    #[error("overwrite not allowed")]
    OverwriteNotAllowed,

    #[error("not found")]
    NotFound,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type StoreResult<T> = std::result::Result<T, StoreError>;

impl Repo {
    /// Open (or create) a repository at the given path.
    pub async fn open(basedir: PathBuf) -> StoreResult<Self> {
        let volumes_dir = basedir.join("volumes");
        if !volumes_dir.is_dir() {
            return Err(StoreError::NotFound);
        }

        let db_path = basedir.join("index.redb");
        let index = Arc::new(RedbIndex::open(&db_path)?);

        let root = Root::new(
            volumes_dir,
            (*index).clone_for_root(),
            RootConfig {
                max_volume_size: 16 * 1024 * 1024 * 1024, // 16 GiB
                prealloc_quantum: 64 * 1024 * 1024,       // 64 MiB
                ..Default::default()
            },
        )
        .await?;

        Ok(Self {
            root,
            index,
            basedir,
        })
    }

    /// Create the repository directory structure.
    pub async fn create(basedir: &Path) -> StoreResult<()> {
        tokio::fs::create_dir_all(basedir.join("volumes")).await?;
        Ok(())
    }

    /// Save a blob.
    pub async fn save_blob(&self, obj: ObjectId, body: &[u8]) -> StoreResult<()> {
        if obj.kind == ObjectKind::Locks {
            return self.save_lock(&obj, body);
        }

        let db_key = make_db_key(&obj);

        // SHA256 verification.
        let expected_hash = if !obj.id.is_empty() {
            Some(obj.id.clone())
        } else {
            None
        };

        let mut hasher = Sha256::new();
        hasher.update(body);
        let computed = hasher.finalize();

        if let Some(ref expected) = expected_hash {
            if computed.as_slice() != expected.as_slice() {
                return Err(StoreError::ChecksumMismatch);
            }
        }

        let opts = UploadOptions {
            overwrite: obj.kind == ObjectKind::Config,
            ..Default::default()
        };

        match self.root.upload(&db_key, body.len() as u64, body, opts).await {
            Ok(()) => Ok(()),
            Err(EfError::Overwrite) => Err(StoreError::OverwriteNotAllowed),
            Err(e) => Err(StoreError::Efstore(e)),
        }
    }

    /// Get a blob's content.
    pub async fn get_blob(&self, obj: ObjectId) -> StoreResult<Vec<u8>> {
        if obj.kind == ObjectKind::Locks {
            return self.get_lock(&obj);
        }

        let db_key = make_db_key(&obj);
        let result = self.root.download(&db_key).await.map_err(|e| match e {
            EfError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
                StoreError::NotFound
            }
            other => StoreError::Efstore(other),
        })?;

        let vol_id = result.volume_id_for_release();
        let mut body = result.body;
        let data = body.read_to_end().await?;
        self.root.release_download(vol_id).await;
        Ok(data)
    }

    /// Get a blob's size.
    pub async fn get_blob_size(&self, obj: ObjectId) -> StoreResult<u64> {
        if obj.kind == ObjectKind::Locks {
            return self.get_lock_size(&obj);
        }

        let db_key = make_db_key(&obj);
        let meta = self
            .root
            .get_object_metadata(&db_key)
            .await
            .map_err(|e| match e {
                EfError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
                    StoreError::NotFound
                }
                other => StoreError::Efstore(other),
            })?;

        match meta {
            Some(m) => Ok(m.content_length),
            None => Err(StoreError::NotFound),
        }
    }

    /// List blobs of a given kind.
    pub async fn list_blobs(&self, kind: ObjectKind, need_size: bool) -> StoreResult<Vec<Blob>> {
        if kind == ObjectKind::Locks {
            return self.list_locks(need_size);
        }

        let prefix = vec![kind as u8];
        let prefix_len = prefix.len();
        let mut blobs = Vec::new();

        self.root
            .iterate(&prefix, &mut |key, meta| {
                let name = hex::encode(&key[prefix_len..]);
                let size = if need_size { meta.content_length } else { 0 };
                blobs.push(Blob { name, size });
                true
            })
            .await?;

        Ok(blobs)
    }

    /// Delete a blob.
    pub async fn delete_blob(&self, obj: ObjectId) -> StoreResult<u64> {
        if obj.kind == ObjectKind::Locks {
            self.delete_lock(&obj)?;
            return Ok(0);
        }

        let db_key = make_db_key(&obj);
        let size = self.root.delete(&db_key).await?;
        Ok(size)
    }

    /// Run compaction with SHA256 verification.
    pub async fn compact(&self) -> StoreResult<()> {
        let mut seen = std::collections::HashSet::<Vec<u8>>::new();

        let handler: CompactHandler = Box::new(
            move |path: &[u8],
                  _entry: &FileEntry,
                  read_content: &mut dyn FnMut() -> EfResult<efstore::volume::file::VolumeReader>| {
                let key = path.to_vec();

                if seen.contains(&key) {
                    return Ok(false);
                }

                // Config has no hash — keep first occurrence.
                if path.len() == 1 {
                    seen.insert(key);
                    return Ok(true);
                }

                // Verify SHA256.
                match read_content() {
                    Ok(mut reader) => {
                        let data = tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current()
                                .block_on(reader.read_to_end())
                        });
                        match data {
                            Ok(data) => {
                                let mut hasher = Sha256::new();
                                hasher.update(&data);
                                let hash = hasher.finalize();
                                if hash.as_slice() != &path[1..] {
                                    warn!("compact: damaged needle, discarding");
                                    return Ok(false);
                                }
                                seen.insert(key);
                                Ok(true)
                            }
                            Err(e) => {
                                warn!(error = %e, "compact: read error, discarding");
                                Ok(false)
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "compact: cannot read needle, discarding");
                        Ok(false)
                    }
                }
            },
        );

        self.root.compact(handler, None).await?;
        Ok(())
    }

    /// Verify all blob checksums.
    pub async fn verify_checksums(&self) -> StoreResult<()> {
        // Verify efstore blobs.
        let mut errors = Vec::new();

        self.root
            .iterate(&[], &mut |key, _meta| {
                if key.len() <= 1 {
                    return true; // config, skip
                }
                // We need to verify the content matches the hash.
                // Since iterate is sync, we use block_in_place.
                let result = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let dl = self.root.download(key).await?;
                        let vol_id = dl.volume_id_for_release();
                        let mut body = dl.body;
                        let data = body.read_to_end().await.map_err(EfError::from)?;
                        self.root.release_download(vol_id).await;

                        let mut hasher = Sha256::new();
                        hasher.update(&data);
                        let hash = hasher.finalize();
                        if hash.as_slice() != &key[1..] {
                            return Err(EfError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("checksum mismatch for key {:?}", hex::encode(key)),
                            )));
                        }
                        Ok(())
                    })
                });

                if let Err(e) = result {
                    errors.push(format!("{e}"));
                }
                true
            })
            .await?;

        // Verify locks.
        self.index.for_each_lock(|id, data| {
            if id.is_empty() {
                return Ok(());
            }
            let mut hasher = Sha256::new();
            hasher.update(data);
            let hash = hasher.finalize();
            if hash.as_slice() != id {
                errors.push(format!("lock checksum mismatch: {}", hex::encode(id)));
            }
            Ok(())
        })?;

        if errors.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                errors.join("; "),
            )))
        }
    }

    /// Close the repository.
    pub async fn close(&self) -> EfResult<()> {
        self.root.close().await
    }

    // --- Lock operations (stored directly in redb, bypassing efstore) ---

    fn save_lock(&self, obj: &ObjectId, body: &[u8]) -> StoreResult<()> {
        // Verify SHA256.
        if !obj.id.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(body);
            let hash = hasher.finalize();
            if hash.as_slice() != obj.id.as_slice() {
                return Err(StoreError::ChecksumMismatch);
            }
        }

        // Check for existing lock.
        if self.index.get_lock(&obj.id)?.is_some() {
            return Err(StoreError::OverwriteNotAllowed);
        }

        self.index.put_lock(&obj.id, body)?;
        Ok(())
    }

    fn get_lock(&self, obj: &ObjectId) -> StoreResult<Vec<u8>> {
        self.index
            .get_lock(&obj.id)?
            .ok_or(StoreError::NotFound)
    }

    fn get_lock_size(&self, obj: &ObjectId) -> StoreResult<u64> {
        let data = self
            .index
            .get_lock(&obj.id)?
            .ok_or(StoreError::NotFound)?;
        Ok(data.len() as u64)
    }

    fn list_locks(&self, need_size: bool) -> StoreResult<Vec<Blob>> {
        let locks = self.index.list_locks()?;
        Ok(locks
            .into_iter()
            .map(|(id, size)| Blob {
                name: hex::encode(&id),
                size: if need_size { size as u64 } else { 0 },
            })
            .collect())
    }

    fn delete_lock(&self, obj: &ObjectId) -> StoreResult<()> {
        self.index.delete_lock(&obj.id)?;
        Ok(())
    }
}
