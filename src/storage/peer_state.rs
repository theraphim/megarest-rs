//! Cluster peer state database (`$MEGAREST_BASE_PATH/.peer-state.redb`).
//!
//! Used exclusively when `MEGAREST_PEER_ENABLED=true`. Canonical single-node
//! deployments (`MEGAREST_PEER_ENABLED=false`) never create or open this file.

use std::fs;
use std::path::{Path, PathBuf};

use parking_lot::{Mutex, RwLock};
use redb::{Database, Durability, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::fd_cache::sync_dir;
use super::StorageError;

pub const PEER_STATE_FILENAME: &str = ".peer-state.redb";

const CLUSTER_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("cluster_meta");
const REPO_CURSORS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("repo_cursors");
const META_KEY: &str = "cluster";

/// Persistent cluster identity, fencing epoch, and config replication state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMeta {
    pub node_id: [u8; 16],
    pub cluster_epoch: u64,
    pub standalone_mode: bool,
    pub init_dev: u64,
    pub config_version: u64,
    pub config_updated_unix: u64,
    pub config_origin_node: [u8; 16],
    pub config_sha256: [u8; 32],
    #[serde(default)]
    pub config_synced_sha256: [u8; 32],
    pub config_conflict: bool,
    pub ui_users_version: u64,
    pub ui_users_updated_unix: u64,
    pub ui_users_origin_node: [u8; 16],
    pub ui_users_sha256: [u8; 32],
    #[serde(default)]
    pub ui_users_synced_sha256: [u8; 32],
    pub ui_users_conflict: bool,
}

impl ClusterMeta {
    fn new_initial(node_id: [u8; 16], init_dev: u64) -> Self {
        Self {
            node_id,
            cluster_epoch: 1,
            standalone_mode: false,
            init_dev,
            config_version: 0,
            config_updated_unix: 0,
            config_origin_node: [0; 16],
            config_sha256: [0; 32],
            config_synced_sha256: [0; 32],
            config_conflict: false,
            ui_users_version: 0,
            ui_users_updated_unix: 0,
            ui_users_origin_node: [0; 16],
            ui_users_sha256: [0; 32],
            ui_users_synced_sha256: [0; 32],
            ui_users_conflict: false,
        }
    }
}

/// Per-repository replication synchronization state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RepoSyncState {
    #[default]
    Synced,
    CatchingUp,
    Bootstrapping,
    NeedsRebootstrap,
}

/// Per-repository peer pull/ack cursor persisted in `repo_cursors`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerRepoCursor {
    pub peer_pulled_seq: u64,
    pub peer_acked_seq: u64,
    pub last_full_reconcile_unix: u64,
    pub last_sync_unix: u64,
    pub state: RepoSyncState,
}

/// Persistent store backed by `$MEGAREST_BASE_PATH/.peer-state.redb`.
pub struct PeerStateStore {
    db: Mutex<Database>,
    path: PathBuf,
    meta_cache: RwLock<ClusterMeta>,
}

impl PeerStateStore {
    /// Initialize a new `.peer-state.redb` on a mounted storage `base_path`.
    ///
    /// Fails with [`StorageError::AlreadyExists`] if already initialized so an
    /// operator cannot accidentally reset cluster identity/epoch on an active pool.
    pub fn init_on_base_path(base_path: &Path) -> Result<Self, StorageError> {
        let init_dev = current_dir_dev(base_path)?;
        let db_path = base_path.join(PEER_STATE_FILENAME);
        if db_path.try_exists()? {
            return Err(StorageError::AlreadyExists(format!(
                "cluster state already exists at {}",
                db_path.display()
            )));
        }

        let node_id = *Uuid::new_v4().as_bytes();
        let initial_meta = ClusterMeta::new_initial(node_id, init_dev);
        let meta_bytes =
            serde_json::to_vec(&initial_meta).map_err(|e| StorageError::Db(e.to_string()))?;

        let tmp_name = format!(
            ".peer-state.redb.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4().simple()
        );
        let tmp_path = base_path.join(tmp_name);

        let create_result = (|| -> Result<(), StorageError> {
            let db = Database::create(&tmp_path).map_err(db_err)?;
            let mut wtxn = db.begin_write().map_err(db_err)?;
            wtxn.set_durability(Durability::Immediate);
            {
                let mut meta_tbl = wtxn.open_table(CLUSTER_META_TABLE).map_err(db_err)?;
                meta_tbl
                    .insert(META_KEY, meta_bytes.as_slice())
                    .map_err(db_err)?;
                let _ = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            }
            wtxn.commit().map_err(db_err)?;
            drop(db);

            // hard_link fails cleanly with AlreadyExists if two processes race on init.
            match fs::hard_link(&tmp_path, &db_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_path);
                    sync_dir(base_path)?;
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(StorageError::AlreadyExists(format!(
                        "cluster state already exists at {}",
                        db_path.display()
                    )))
                }
                Err(e) => Err(StorageError::Io(e)),
            }
        })();

        if let Err(err) = create_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        Self::open_existing(base_path)
    }

    /// Open an existing `.peer-state.redb` on `base_path`, failing fast if absent.
    ///
    /// Never creates `.peer-state.redb` on an uninitialized directory or unmounted
    /// mountpoint so an empty root filesystem cannot trigger blank-replica pulls.
    pub fn open_existing(base_path: &Path) -> Result<Self, StorageError> {
        let _dev = current_dir_dev(base_path)?;
        let db_path = base_path.join(PEER_STATE_FILENAME);
        if !db_path.is_file() {
            return Err(StorageError::NotFound(format!(
                "cluster state database missing at {}: mount the storage pool and run `megarest peer init` first (or set MEGAREST_PEER_ENABLED=false)",
                db_path.display()
            )));
        }

        let db = Database::open(&db_path).map_err(db_err)?;
        let rtxn = db.begin_read().map_err(db_err)?;
        let meta_tbl = rtxn.open_table(CLUSTER_META_TABLE).map_err(db_err)?;
        let meta_guard = meta_tbl
            .get(META_KEY)
            .map_err(db_err)?
            .ok_or_else(|| StorageError::Db("missing cluster_meta row in .peer-state.redb".into()))?;
        let meta: ClusterMeta = serde_json::from_slice(meta_guard.value())
            .map_err(|e| StorageError::Db(format!("corrupt cluster_meta: {e}")))?;
        drop(meta_guard);
        drop(meta_tbl);
        drop(rtxn);

        Ok(Self {
            db: Mutex::new(db),
            path: db_path,
            meta_cache: RwLock::new(meta),
        })
    }

    /// Path to `.peer-state.redb`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current cached [`ClusterMeta`].
    pub fn meta(&self) -> ClusterMeta {
        self.meta_cache.read().clone()
    }

    /// Atomically mutate and persist [`ClusterMeta`] with immediate durability.
    pub fn update_meta<F>(&self, f: F) -> Result<ClusterMeta, StorageError>
    where
        F: FnOnce(&mut ClusterMeta) -> Result<(), StorageError>,
    {
        let db = self.db.lock();
        let mut updated = self.meta_cache.read().clone();
        f(&mut updated)?;
        let encoded = serde_json::to_vec(&updated).map_err(|e| StorageError::Db(e.to_string()))?;

        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(CLUSTER_META_TABLE).map_err(db_err)?;
            tbl.insert(META_KEY, encoded.as_slice()).map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;

        *self.meta_cache.write() = updated.clone();
        Ok(updated)
    }

    /// Fence the cluster by incrementing `cluster_epoch` and enabling `standalone_mode`.
    pub fn bump_epoch_standalone(&self) -> Result<ClusterMeta, StorageError> {
        self.update_meta(|meta| {
            meta.cluster_epoch = meta.cluster_epoch.saturating_add(1);
            meta.standalone_mode = true;
            Ok(())
        })
    }

    /// Clears the persisted concurrent-edit conflict flag for `config.toml` or `ui-users.toml`.
    pub fn clear_config_conflict(&self, is_ui_users: bool) -> Result<ClusterMeta, StorageError> {
        self.update_meta(|meta| {
            if is_ui_users {
                meta.ui_users_conflict = false;
            } else {
                meta.config_conflict = false;
            }
            Ok(())
        })
    }

    /// Read the per-repository replication cursor, returning `None` if not recorded yet.
    pub fn get_cursor(
        &self,
        group: &str,
        repo: &str,
    ) -> Result<Option<PeerRepoCursor>, StorageError> {
        let key = encode_cursor_key(group, repo)?;
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let tbl = match rtxn.open_table(REPO_CURSORS_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(db_err(e)),
        };
        let Some(guard) = tbl.get(key.as_slice()).map_err(db_err)? else {
            return Ok(None);
        };
        let cursor: PeerRepoCursor = serde_json::from_slice(guard.value())
            .map_err(|e| StorageError::Db(format!("corrupt repo_cursors row: {e}")))?;
        Ok(Some(cursor))
    }

    /// Persist a per-repository replication cursor with immediate durability.
    pub fn set_cursor(
        &self,
        group: &str,
        repo: &str,
        cursor: &PeerRepoCursor,
    ) -> Result<(), StorageError> {
        let key = encode_cursor_key(group, repo)?;
        let encoded = serde_json::to_vec(cursor).map_err(|e| StorageError::Db(e.to_string()))?;

        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            tbl.insert(key.as_slice(), encoded.as_slice())
                .map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;
        Ok(())
    }

    /// List all persisted `(group, repo, PeerRepoCursor)` entries.
    pub fn list_cursors(&self) -> Result<Vec<(String, String, PeerRepoCursor)>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let tbl = match rtxn.open_table(REPO_CURSORS_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(db_err(e)),
        };

        let mut out = Vec::new();
        for item in tbl.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            let (group, repo) = decode_cursor_key(k.value())?;
            let cursor: PeerRepoCursor = serde_json::from_slice(v.value())
                .map_err(|e| StorageError::Db(format!("corrupt repo_cursors row: {e}")))?;
            out.push((group, repo, cursor));
        }
        Ok(out)
    }

    /// Remove a per-repository cursor entry when soft-deleting a repository.
    pub fn delete_cursor(&self, group: &str, repo: &str) -> Result<bool, StorageError> {
        let key = encode_cursor_key(group, repo)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let removed = {
            let mut tbl = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            tbl.remove(key.as_slice()).map_err(db_err)?.is_some()
        };
        wtxn.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// Reset all per-repository cursors to `Bootstrapping` (`seq = 0`) prior to rebootstrap.
    pub fn reset_all_cursors_for_rebootstrap(&self) -> Result<(), StorageError> {
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            let keys: Vec<Vec<u8>> = tbl
                .iter()
                .map_err(db_err)?
                .map(|item| item.map(|(k, _)| k.value().to_vec()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            let reset = PeerRepoCursor {
                peer_pulled_seq: 0,
                peer_acked_seq: 0,
                last_full_reconcile_unix: 0,
                last_sync_unix: 0,
                state: RepoSyncState::Bootstrapping,
            };
            let encoded =
                serde_json::to_vec(&reset).map_err(|e| StorageError::Db(e.to_string()))?;
            for key in keys {
                tbl.insert(key.as_slice(), encoded.as_slice())
                    .map_err(db_err)?;
            }
        }
        wtxn.commit().map_err(db_err)?;
        Ok(())
    }
}

fn current_dir_dev(base_path: &Path) -> Result<u64, StorageError> {
    let meta = fs::metadata(base_path)?;
    if !meta.is_dir() {
        return Err(StorageError::InvalidInput(format!(
            "storage base_path {} is not a directory",
            base_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(meta.dev())
    }
    #[cfg(not(unix))]
    {
        Ok(0)
    }
}

fn encode_cursor_key(group: &str, repo: &str) -> Result<Vec<u8>, StorageError> {
    if group.is_empty() || repo.is_empty() || group.contains('\0') || repo.contains('\0') {
        return Err(StorageError::InvalidInput(
            "invalid group or repo name for peer cursor key".into(),
        ));
    }
    let mut key = Vec::with_capacity(group.len() + 1 + repo.len());
    key.extend_from_slice(group.as_bytes());
    key.push(0);
    key.extend_from_slice(repo.as_bytes());
    Ok(key)
}

fn decode_cursor_key(raw: &[u8]) -> Result<(String, String), StorageError> {
    let Some(pos) = raw.iter().position(|&b| b == 0) else {
        return Err(StorageError::Db("malformed repo_cursors key (missing NUL)".into()));
    };
    let group = std::str::from_utf8(&raw[..pos])
        .map_err(|e| StorageError::Db(format!("invalid UTF-8 group in cursor key: {e}")))?;
    let repo = std::str::from_utf8(&raw[pos + 1..])
        .map_err(|e| StorageError::Db(format!("invalid UTF-8 repo in cursor key: {e}")))?;
    if group.is_empty() || repo.is_empty() || repo.contains('\0') {
        return Err(StorageError::Db("malformed repo_cursors key parts".into()));
    }
    Ok((group.to_string(), repo.to_string()))
}

fn db_err<E: std::fmt::Display>(err: E) -> StorageError {
    StorageError::Db(err.to_string())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn peer_state_init_duplicate_rejected_and_open_existing_enforces_mount_guard() {
        let dir = TempDir::new().unwrap();

        // Missing .peer-state.redb must fail fast rather than silently creating one.
        let err = PeerStateStore::open_existing(dir.path())
            .err()
            .expect("open_existing on uninitialized dir must fail");
        assert!(matches!(err, StorageError::NotFound(_)));
        assert!(!dir.path().join(PEER_STATE_FILENAME).exists());

        // Init succeeds, populates epoch=1, non-zero node_id, standalone=false, init_dev.
        let store = PeerStateStore::init_on_base_path(dir.path()).unwrap();
        assert!(dir.path().join(PEER_STATE_FILENAME).is_file());
        let meta = store.meta();
        assert_eq!(meta.cluster_epoch, 1);
        assert!(!meta.standalone_mode);
        assert_ne!(meta.node_id, [0; 16]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let expected_dev = fs::metadata(dir.path()).unwrap().dev();
            assert_eq!(meta.init_dev, expected_dev);
        }

        // Duplicate init is rejected cleanly without disturbing state.
        let dup = PeerStateStore::init_on_base_path(dir.path())
            .err()
            .expect("duplicate init must fail");
        assert!(matches!(dup, StorageError::AlreadyExists(_)));
        drop(store);

        // Reopen succeeds and retains node_id.
        let reopened = PeerStateStore::open_existing(dir.path()).unwrap();
        assert_eq!(reopened.meta(), meta);
    }

    #[test]
    fn peer_state_bump_epoch_standalone_and_cursors_persist_across_reopen() {
        let dir = TempDir::new().unwrap();
        let store = PeerStateStore::init_on_base_path(dir.path()).unwrap();
        let initial_id = store.meta().node_id;

        let fenced = store.bump_epoch_standalone().unwrap();
        assert_eq!(fenced.cluster_epoch, 2);
        assert!(fenced.standalone_mode);
        assert_eq!(fenced.node_id, initial_id);

        let custom = store
            .update_meta(|m| {
                m.config_version = 7;
                m.config_conflict = true;
                Ok(())
            })
            .unwrap();
        assert_eq!(custom.config_version, 7);
        assert!(custom.config_conflict);

        assert!(store.get_cursor("alice", "laptop").unwrap().is_none());
        let c1 = PeerRepoCursor {
            peer_pulled_seq: 42,
            peer_acked_seq: 39,
            last_full_reconcile_unix: 1_700_000_000,
            last_sync_unix: 1_700_000_123,
            state: RepoSyncState::CatchingUp,
        };
        let c2 = PeerRepoCursor {
            peer_pulled_seq: 900,
            peer_acked_seq: 900,
            last_full_reconcile_unix: 1_700_000_050,
            last_sync_unix: 1_700_000_200,
            state: RepoSyncState::Synced,
        };
        store.set_cursor("alice", "laptop", &c1).unwrap();
        store.set_cursor("bob", "nas", &c2).unwrap();
        drop(store);

        let reopened = PeerStateStore::open_existing(dir.path()).unwrap();
        assert_eq!(reopened.meta().cluster_epoch, 2);
        assert!(reopened.meta().standalone_mode);
        assert_eq!(reopened.meta().config_version, 7);
        assert!(reopened.meta().config_conflict);
        assert_eq!(reopened.get_cursor("alice", "laptop").unwrap(), Some(c1.clone()));
        assert_eq!(reopened.get_cursor("bob", "nas").unwrap(), Some(c2.clone()));

        let all = reopened.list_cursors().unwrap();
        assert_eq!(
            all,
            vec![
                ("alice".to_string(), "laptop".to_string(), c1),
                ("bob".to_string(), "nas".to_string(), c2),
            ]
        );
    }
}
