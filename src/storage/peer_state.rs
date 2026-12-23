//! Cluster peer state database (`$MEGAREST_BASE_PATH/.peer-state.redb`).
//!
//! Used exclusively when `MEGAREST_PEER_ENABLED=true`. Canonical single-node
//! deployments (`MEGAREST_PEER_ENABLED=false`) never create or open this file.
//!
//! Schema v2 stores all durable peer-scoped tables keyed by immutable 16-byte
//! `peer_node_id` (never mutable `peer_name`) so renaming a peer or rotating its
//! certificate preserves cursors and config sync baselines.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use parking_lot::{Mutex, RwLock};
use redb::{Database, Durability, ReadTransaction, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::fd_cache::sync_dir;
use super::StorageError;

pub const PEER_STATE_FILENAME: &str = ".peer-state.redb";
pub const PEER_STATE_SCHEMA_VERSION: u32 = 2;
pub const RECENT_SHA256_CAP: usize = 32;

// 7 schema v2 tables.
const NODE_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("node_meta");
const PEER_IDENTITIES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("peer_identities");
const PEER_CONFIG_SYNC_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("peer_config_sync");
const GROUP_EPOCHS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("group_epochs");
const REPO_CURSORS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("repo_cursors");
const SOFT_DELETED_REPOS_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("soft_deleted_repos");
const TX_JOURNAL_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tx_journal");
const NODE_META_KEY: &str = "node";

// Legacy schema v1 table (removed during atomic v1 -> v2 migration).
const LEGACY_CLUSTER_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("cluster_meta");
const LEGACY_META_KEY: &str = "cluster";

// TODO(Phase 16-19): remove v1 compat bridge sentinels.
const LEGACY_PEER_KEY: [u8; 16] = [0u8; 16];
const LEGACY_GROUP_KEY: &str = "__legacy_cluster__";

/// Persistent local node identity, device guard, config metadata, and rolling ancestor history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeMeta {
    pub schema_version: u32,
    pub node_id: [u8; 16],
    pub init_dev: u64,
    pub config_version: u64,
    pub config_updated_unix: u64,
    pub config_origin_node: [u8; 16],
    pub config_sha256: [u8; 32],
    pub config_conflict: bool,
    #[serde(default)]
    pub recent_config_sha256s: Vec<[u8; 32]>,
    pub ui_users_version: u64,
    pub ui_users_updated_unix: u64,
    pub ui_users_origin_node: [u8; 16],
    pub ui_users_sha256: [u8; 32],
    pub ui_users_conflict: bool,
    #[serde(default)]
    pub recent_ui_users_sha256s: Vec<[u8; 32]>,
}

impl NodeMeta {
    fn new_initial(node_id: [u8; 16], init_dev: u64) -> Self {
        Self {
            schema_version: PEER_STATE_SCHEMA_VERSION,
            node_id,
            init_dev,
            config_version: 0,
            config_updated_unix: 0,
            config_origin_node: [0; 16],
            config_sha256: [0; 32],
            config_conflict: false,
            recent_config_sha256s: Vec::new(),
            ui_users_version: 0,
            ui_users_updated_unix: 0,
            ui_users_origin_node: [0; 16],
            ui_users_sha256: [0; 32],
            ui_users_conflict: false,
            recent_ui_users_sha256s: Vec::new(),
        }
    }
}

/// Record a non-zero SHA-256 in a rolling deduplicated FIFO list capped at
/// [`RECENT_SHA256_CAP`] entries, keeping the newest entry at the end.
pub fn push_recent_sha256(vec: &mut Vec<[u8; 32]>, sha: [u8; 32]) {
    if sha == [0u8; 32] {
        return;
    }
    if let Some(pos) = vec.iter().position(|entry| *entry == sha) {
        vec.remove(pos);
    }
    vec.push(sha);
    if vec.len() > RECENT_SHA256_CAP {
        let excess = vec.len() - RECENT_SHA256_CAP;
        vec.drain(0..excess);
    }
}

/// Per-peer last-known synced config and `ui-users.toml` baseline keyed by `peer_node_id`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerConfigSync {
    #[serde(default)]
    pub config_synced_sha256: [u8; 32],
    #[serde(default)]
    pub ui_users_synced_sha256: [u8; 32],
    #[serde(default)]
    pub last_push_unix: u64,
}

/// Independent per-group fencing epoch, fenced peer list, and soft-delete retention floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEpochState {
    pub group_epoch: u64,
    #[serde(default)]
    pub standalone_mode: bool,
    #[serde(default)]
    pub fenced_peers: BTreeSet<String>,
    #[serde(default)]
    pub needs_rebootstrap: bool,
    #[serde(default)]
    pub oldest_retained_soft_delete_unix: u64,
}

impl Default for GroupEpochState {
    fn default() -> Self {
        Self {
            group_epoch: 1,
            standalone_mode: false,
            fenced_peers: BTreeSet::new(),
            needs_rebootstrap: false,
            oldest_retained_soft_delete_unix: 0,
        }
    }
}

// TODO(Phase 16-19): remove v1 compat bridge
/// Legacy v1 cluster metadata view kept for compatibility until Phases 16–19.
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

fn cluster_meta_from_parts(
    node: &NodeMeta,
    cluster_epoch: u64,
    standalone_mode: bool,
    config_synced_sha256: [u8; 32],
    ui_users_synced_sha256: [u8; 32],
) -> ClusterMeta {
    ClusterMeta {
        node_id: node.node_id,
        cluster_epoch,
        standalone_mode,
        init_dev: node.init_dev,
        config_version: node.config_version,
        config_updated_unix: node.config_updated_unix,
        config_origin_node: node.config_origin_node,
        config_sha256: node.config_sha256,
        config_synced_sha256,
        config_conflict: node.config_conflict,
        ui_users_version: node.ui_users_version,
        ui_users_updated_unix: node.ui_users_updated_unix,
        ui_users_origin_node: node.ui_users_origin_node,
        ui_users_sha256: node.ui_users_sha256,
        ui_users_synced_sha256,
        ui_users_conflict: node.ui_users_conflict,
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

/// Per-`(peer_node_id, group, repo)` pull/ack cursor persisted in `repo_cursors`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerRepoCursor {
    pub peer_pulled_seq: u64,
    pub peer_acked_seq: u64,
    pub last_full_reconcile_unix: u64,
    pub last_sync_unix: u64,
    pub state: RepoSyncState,
}

/// Repo-level soft-delete tombstone propagated via `ListRepos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftDeletedRepo {
    pub group: String,
    pub repo: String,
    pub deleted_unix: u64,
    pub group_epoch: u64,
    pub origin_node: [u8; 16],
    pub source_node_id: [u8; 16],
}

/// Role played by this node in a 2PC transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxRole {
    Coordinator,
    Participant,
}

/// Durable lifecycle state of a 2PC journal record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxState {
    Prepared,
    Committed,
    Aborted,
}

/// Mutation payload recorded in `tx_journal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxMutation {
    DeleteBlob {
        kind: u8,
        sha256: Option<[u8; 32]>,
    },
    CreateRepo,
    PutConfig {
        sha256: [u8; 32],
        payload_len: u64,
    },
    SoftDeleteRepo,
}

/// Durable 2PC journal entry keyed by 16-byte `tx_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxJournalEntry {
    pub tx_id: [u8; 16],
    pub role: TxRole,
    pub coordinator_node_id: [u8; 16],
    pub group: String,
    pub repo: String,
    pub group_epoch: u64,
    pub mutation: TxMutation,
    pub state: TxState,
    pub lease_expires_unix_ms: u64,
    #[serde(default)]
    pub staged_path: Option<String>,
    pub updated_unix: u64,
}

/// Persistent store backed by `$MEGAREST_BASE_PATH/.peer-state.redb`.
pub struct PeerStateStore {
    db: Mutex<Database>,
    path: PathBuf,
    node_meta_cache: RwLock<NodeMeta>,
    // TODO(Phase 16-19): remove v1 compat bridge caches.
    legacy_epoch_cache: RwLock<(u64, bool)>,
    legacy_synced_cache: RwLock<([u8; 32], [u8; 32])>,
}

impl PeerStateStore {
    /// Initialize a new schema v2 `.peer-state.redb` on a mounted storage `base_path`.
    ///
    /// Fails with [`StorageError::AlreadyExists`] if already initialized so an
    /// operator cannot accidentally reset node identity or epochs on an active pool.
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
        let initial_meta = NodeMeta::new_initial(node_id, init_dev);
        let meta_bytes = encode_json(&initial_meta)?;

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
                let mut node_tbl = wtxn.open_table(NODE_META_TABLE).map_err(db_err)?;
                node_tbl
                    .insert(NODE_META_KEY, meta_bytes.as_slice())
                    .map_err(db_err)?;
            }
            {
                let _ = wtxn.open_table(PEER_IDENTITIES_TABLE).map_err(db_err)?;
                let _ = wtxn.open_table(PEER_CONFIG_SYNC_TABLE).map_err(db_err)?;
                let _ = wtxn.open_table(GROUP_EPOCHS_TABLE).map_err(db_err)?;
                let _ = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
                let _ = wtxn.open_table(SOFT_DELETED_REPOS_TABLE).map_err(db_err)?;
                let _ = wtxn.open_table(TX_JOURNAL_TABLE).map_err(db_err)?;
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
    /// Automatically migrates legacy v1 databases to schema v2 without seeding
    /// any specific group names (legacy `(cluster_epoch, standalone_mode)` is
    /// still retained for the v1 compat bridge).
    pub fn open_existing(base_path: &Path) -> Result<Self, StorageError> {
        Self::open_existing_and_seed_groups(base_path, &[])
    }

    /// Open an existing `.peer-state.redb` on `base_path`, migrating legacy v1
    /// databases atomically to schema v2 and seeding `group_epochs` for each
    /// group in `seed_groups` when migrating from v1.
    ///
    /// Never creates `.peer-state.redb` on an uninitialized directory or unmounted
    /// mountpoint so an empty root filesystem cannot trigger blank-replica pulls.
    pub fn open_existing_and_seed_groups(
        base_path: &Path,
        seed_groups: &[String],
    ) -> Result<Self, StorageError> {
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
        let maybe_node_bytes = read_optional_str_key(&rtxn, NODE_META_TABLE, NODE_META_KEY)?;

        if let Some(node_bytes) = maybe_node_bytes {
            let node_meta: NodeMeta = decode_json(&node_bytes, "node_meta")?;
            if node_meta.schema_version != PEER_STATE_SCHEMA_VERSION {
                return Err(StorageError::Db(format!(
                    "unsupported .peer-state.redb schema_version {} (expected {})",
                    node_meta.schema_version, PEER_STATE_SCHEMA_VERSION
                )));
            }
            let legacy_epoch = match read_optional_str_key(&rtxn, GROUP_EPOCHS_TABLE, LEGACY_GROUP_KEY)?
            {
                Some(raw) => {
                    let st: GroupEpochState = decode_json(&raw, "group_epochs")?;
                    (st.group_epoch.max(1), st.standalone_mode)
                }
                None => (1, false),
            };
            let legacy_synced = match read_optional_bytes_key(
                &rtxn,
                PEER_CONFIG_SYNC_TABLE,
                LEGACY_PEER_KEY.as_slice(),
            )? {
                Some(raw) => {
                    let sync: PeerConfigSync = decode_json(&raw, "peer_config_sync")?;
                    (sync.config_synced_sha256, sync.ui_users_synced_sha256)
                }
                None => ([0u8; 32], [0u8; 32]),
            };
            drop(rtxn);

            return Ok(Self {
                db: Mutex::new(db),
                path: db_path,
                node_meta_cache: RwLock::new(node_meta),
                legacy_epoch_cache: RwLock::new(legacy_epoch),
                legacy_synced_cache: RwLock::new(legacy_synced),
            });
        }

        // Legacy v1 -> v2 detection and atomic migration.
        let legacy_bytes = read_optional_str_key(&rtxn, LEGACY_CLUSTER_META_TABLE, LEGACY_META_KEY)?
            .ok_or_else(|| {
                StorageError::Db(
                    "missing node_meta and legacy cluster_meta row in .peer-state.redb".into(),
                )
            })?;
        drop(rtxn);

        let legacy: ClusterMeta = decode_json(&legacy_bytes, "cluster_meta")?;
        let mut node_meta = NodeMeta {
            schema_version: PEER_STATE_SCHEMA_VERSION,
            node_id: legacy.node_id,
            init_dev: legacy.init_dev,
            config_version: legacy.config_version,
            config_updated_unix: legacy.config_updated_unix,
            config_origin_node: legacy.config_origin_node,
            config_sha256: legacy.config_sha256,
            config_conflict: legacy.config_conflict,
            recent_config_sha256s: Vec::new(),
            ui_users_version: legacy.ui_users_version,
            ui_users_updated_unix: legacy.ui_users_updated_unix,
            ui_users_origin_node: legacy.ui_users_origin_node,
            ui_users_sha256: legacy.ui_users_sha256,
            ui_users_conflict: legacy.ui_users_conflict,
            recent_ui_users_sha256s: Vec::new(),
        };
        push_recent_sha256(&mut node_meta.recent_config_sha256s, legacy.config_sha256);
        push_recent_sha256(&mut node_meta.recent_ui_users_sha256s, legacy.ui_users_sha256);

        let legacy_epoch = (legacy.cluster_epoch.max(1), legacy.standalone_mode);
        let legacy_synced = (legacy.config_synced_sha256, legacy.ui_users_synced_sha256);
        let node_meta_bytes = encode_json(&node_meta)?;

        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut node_tbl = wtxn.open_table(NODE_META_TABLE).map_err(db_err)?;
            node_tbl
                .insert(NODE_META_KEY, node_meta_bytes.as_slice())
                .map_err(db_err)?;
        }
        {
            let _ = wtxn.open_table(PEER_IDENTITIES_TABLE).map_err(db_err)?;
        }
        {
            let mut sync_tbl = wtxn.open_table(PEER_CONFIG_SYNC_TABLE).map_err(db_err)?;
            if legacy_synced.0 != [0u8; 32] || legacy_synced.1 != [0u8; 32] {
                let sync_row = PeerConfigSync {
                    config_synced_sha256: legacy_synced.0,
                    ui_users_synced_sha256: legacy_synced.1,
                    last_push_unix: 0,
                };
                let encoded = encode_json(&sync_row)?;
                sync_tbl
                    .insert(LEGACY_PEER_KEY.as_slice(), encoded.as_slice())
                    .map_err(db_err)?;
            }
        }
        {
            let mut epochs_tbl = wtxn.open_table(GROUP_EPOCHS_TABLE).map_err(db_err)?;
            let seeded = GroupEpochState {
                group_epoch: legacy_epoch.0,
                standalone_mode: legacy_epoch.1,
                ..Default::default()
            };
            let encoded = encode_json(&seeded)?;
            for group in seed_groups {
                if validate_group_name(group).is_ok() {
                    let exists = epochs_tbl.get(group.as_str()).map_err(db_err)?.is_some();
                    if !exists {
                        epochs_tbl
                            .insert(group.as_str(), encoded.as_slice())
                            .map_err(db_err)?;
                    }
                }
            }
            epochs_tbl
                .insert(LEGACY_GROUP_KEY, encoded.as_slice())
                .map_err(db_err)?;
        }
        // Discard legacy unnamed repo_cursors ([group]\0[repo]) without guessing peer ownership.
        wtxn.delete_table(REPO_CURSORS_TABLE).map_err(db_err)?;
        {
            let _ = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            let _ = wtxn.open_table(SOFT_DELETED_REPOS_TABLE).map_err(db_err)?;
            let _ = wtxn.open_table(TX_JOURNAL_TABLE).map_err(db_err)?;
        }
        wtxn.delete_table(LEGACY_CLUSTER_META_TABLE)
            .map_err(db_err)?;
        wtxn.commit().map_err(db_err)?;

        Ok(Self {
            db: Mutex::new(db),
            path: db_path,
            node_meta_cache: RwLock::new(node_meta),
            legacy_epoch_cache: RwLock::new(legacy_epoch),
            legacy_synced_cache: RwLock::new(legacy_synced),
        })
    }

    /// Path to `.peer-state.redb`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    // ---------------------------------------------------------------------
    // Schema v2: node_meta
    // ---------------------------------------------------------------------

    /// Current cached [`NodeMeta`].
    pub fn node_meta(&self) -> NodeMeta {
        self.node_meta_cache.read().clone()
    }

    /// Atomically mutate and persist [`NodeMeta`] with immediate durability.
    pub fn update_node_meta<F>(&self, f: F) -> Result<NodeMeta, StorageError>
    where
        F: FnOnce(&mut NodeMeta) -> Result<(), StorageError>,
    {
        let db = self.db.lock();
        let mut updated = self.node_meta_cache.read().clone();
        f(&mut updated)?;
        let encoded = encode_json(&updated)?;

        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(NODE_META_TABLE).map_err(db_err)?;
            tbl.insert(NODE_META_KEY, encoded.as_slice())
                .map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;

        *self.node_meta_cache.write() = updated.clone();
        Ok(updated)
    }

    /// Clears the persisted concurrent-edit conflict flag for `config.toml` or `ui-users.toml`.
    // TODO(Phase 16-19): return NodeMeta once src/ui/peer.rs migrates off ClusterMeta.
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

    // ---------------------------------------------------------------------
    // Schema v2: peer_identities
    // ---------------------------------------------------------------------

    /// Record or update the cached `peer_name -> peer_node_id` mapping.
    ///
    /// Any previous name pointing to the same `peer_node_id` is removed so
    /// peer renames stay cleanly 1:1.
    pub fn record_peer_identity(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
    ) -> Result<(), StorageError> {
        if peer_name.is_empty() {
            return Err(StorageError::InvalidInput(
                "peer_name must not be empty".into(),
            ));
        }
        if peer_node_id == [0u8; 16] {
            return Err(StorageError::InvalidInput(
                "peer_node_id must not be all zeros".into(),
            ));
        }

        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(PEER_IDENTITIES_TABLE).map_err(db_err)?;
            let stale_names: Vec<String> = {
                let mut stale = Vec::new();
                for item in tbl.iter().map_err(db_err)? {
                    let (k, v) = item.map_err(db_err)?;
                    if k.value() != peer_name && v.value() == peer_node_id.as_slice() {
                        stale.push(k.value().to_string());
                    }
                }
                stale
            };
            for old in stale_names {
                tbl.remove(old.as_str()).map_err(db_err)?;
            }
            tbl.insert(peer_name, peer_node_id.as_slice())
                .map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Look up the cached 16-byte `peer_node_id` for `peer_name`.
    pub fn peer_node_id_by_name(&self, peer_name: &str) -> Result<Option<[u8; 16]>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let Some(raw) = read_optional_str_key(&rtxn, PEER_IDENTITIES_TABLE, peer_name)? else {
            return Ok(None);
        };
        let id = decode_node_id(&raw, "peer_identities")?;
        Ok(Some(id))
    }

    /// List all cached `(peer_name, peer_node_id)` mappings.
    pub fn list_peer_identities(&self) -> Result<Vec<(String, [u8; 16])>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let tbl = match rtxn.open_table(PEER_IDENTITIES_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(db_err(e)),
        };

        let mut out = Vec::new();
        for item in tbl.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            let id = decode_node_id(v.value(), "peer_identities")?;
            out.push((k.value().to_string(), id));
        }
        Ok(out)
    }

    // ---------------------------------------------------------------------
    // Schema v2: peer_config_sync
    // ---------------------------------------------------------------------

    /// Read the last-known synced config baseline for `peer_node_id`.
    pub fn get_peer_config_sync(
        &self,
        peer_node_id: [u8; 16],
    ) -> Result<Option<PeerConfigSync>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let Some(raw) = read_optional_bytes_key(
            &rtxn,
            PEER_CONFIG_SYNC_TABLE,
            peer_node_id.as_slice(),
        )?
        else {
            return Ok(None);
        };
        let sync: PeerConfigSync = decode_json(&raw, "peer_config_sync")?;
        Ok(Some(sync))
    }

    /// Persist the last-known synced config baseline for `peer_node_id`.
    pub fn set_peer_config_sync(
        &self,
        peer_node_id: [u8; 16],
        sync: &PeerConfigSync,
    ) -> Result<(), StorageError> {
        let encoded = encode_json(sync)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(PEER_CONFIG_SYNC_TABLE).map_err(db_err)?;
            tbl.insert(peer_node_id.as_slice(), encoded.as_slice())
                .map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;
        if peer_node_id == LEGACY_PEER_KEY {
            *self.legacy_synced_cache.write() =
                (sync.config_synced_sha256, sync.ui_users_synced_sha256);
        }
        Ok(())
    }

    // ---------------------------------------------------------------------
    // Schema v2: group_epochs
    // ---------------------------------------------------------------------

    /// Read the persisted [`GroupEpochState`] for `group`, if present.
    pub fn get_group_epoch(&self, group: &str) -> Result<Option<GroupEpochState>, StorageError> {
        validate_group_name(group)?;
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let Some(raw) = read_optional_str_key(&rtxn, GROUP_EPOCHS_TABLE, group)? else {
            return Ok(None);
        };
        let state: GroupEpochState = decode_json(&raw, "group_epochs")?;
        Ok(Some(state))
    }

    /// Return the existing [`GroupEpochState`] for `group`, or initialize it with
    /// `default_epoch.max(1)` if missing.
    pub fn ensure_group_epoch(
        &self,
        group: &str,
        default_epoch: u64,
    ) -> Result<GroupEpochState, StorageError> {
        validate_group_name(group)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let state = {
            let mut tbl = wtxn.open_table(GROUP_EPOCHS_TABLE).map_err(db_err)?;
            let existing = tbl
                .get(group)
                .map_err(db_err)?
                .map(|g| g.value().to_vec());
            if let Some(raw) = existing {
                decode_json(&raw, "group_epochs")?
            } else {
                let initial = GroupEpochState {
                    group_epoch: default_epoch.max(1),
                    ..Default::default()
                };
                let encoded = encode_json(&initial)?;
                tbl.insert(group, encoded.as_slice()).map_err(db_err)?;
                initial
            }
        };
        wtxn.commit().map_err(db_err)?;
        Ok(state)
    }

    /// Atomically mutate and persist [`GroupEpochState`] for `group`, initializing
    /// from [`GroupEpochState::default`] (`group_epoch = 1`) if not yet recorded.
    pub fn update_group_epoch<F>(&self, group: &str, f: F) -> Result<GroupEpochState, StorageError>
    where
        F: FnOnce(&mut GroupEpochState) -> Result<(), StorageError>,
    {
        validate_group_name(group)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let updated = {
            let mut tbl = wtxn.open_table(GROUP_EPOCHS_TABLE).map_err(db_err)?;
            let existing = tbl
                .get(group)
                .map_err(db_err)?
                .map(|g| g.value().to_vec());
            let mut state: GroupEpochState = match existing {
                Some(raw) => decode_json(&raw, "group_epochs")?,
                None => GroupEpochState::default(),
            };
            f(&mut state)?;
            let encoded = encode_json(&state)?;
            tbl.insert(group, encoded.as_slice()).map_err(db_err)?;
            state
        };
        wtxn.commit().map_err(db_err)?;
        Ok(updated)
    }

    /// List all persisted `(group, GroupEpochState)` entries (excluding the v1 compat row).
    pub fn list_group_epochs(&self) -> Result<Vec<(String, GroupEpochState)>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let tbl = match rtxn.open_table(GROUP_EPOCHS_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(db_err(e)),
        };

        let mut out = Vec::new();
        for item in tbl.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            if k.value() == LEGACY_GROUP_KEY {
                continue;
            }
            let state: GroupEpochState = decode_json(v.value(), "group_epochs")?;
            out.push((k.value().to_string(), state));
        }
        Ok(out)
    }

    /// Bump `group`'s epoch and add `peer_name` to `fenced_peers` (partial eviction).
    pub fn bump_group_epoch_fence_peer(
        &self,
        group: &str,
        peer_name: &str,
    ) -> Result<GroupEpochState, StorageError> {
        if peer_name.is_empty() {
            return Err(StorageError::InvalidInput(
                "peer_name must not be empty".into(),
            ));
        }
        self.update_group_epoch(group, |state| {
            state.group_epoch = state.group_epoch.saturating_add(1);
            state.fenced_peers.insert(peer_name.to_string());
            Ok(())
        })
    }

    /// Bump `group`'s epoch and enable `standalone_mode` for `group` only.
    pub fn bump_group_epoch_standalone(&self, group: &str) -> Result<GroupEpochState, StorageError> {
        self.update_group_epoch(group, |state| {
            state.group_epoch = state.group_epoch.saturating_add(1);
            state.standalone_mode = true;
            Ok(())
        })
    }

    // ---------------------------------------------------------------------
    // Schema v2: repo_cursors (keyed by [peer_node_id: 16B][group]\0[repo])
    // ---------------------------------------------------------------------

    /// Read the replication cursor for `(peer_node_id, group, repo)`.
    pub fn get_cursor_for_peer(
        &self,
        peer_node_id: [u8; 16],
        group: &str,
        repo: &str,
    ) -> Result<Option<PeerRepoCursor>, StorageError> {
        let key = encode_peer_cursor_key(peer_node_id, group, repo)?;
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let Some(raw) = read_optional_bytes_key(&rtxn, REPO_CURSORS_TABLE, key.as_slice())? else {
            return Ok(None);
        };
        let cursor: PeerRepoCursor = decode_json(&raw, "repo_cursors")?;
        Ok(Some(cursor))
    }

    /// Persist the replication cursor for `(peer_node_id, group, repo)` with immediate durability.
    pub fn set_cursor_for_peer(
        &self,
        peer_node_id: [u8; 16],
        group: &str,
        repo: &str,
        cursor: &PeerRepoCursor,
    ) -> Result<(), StorageError> {
        let key = encode_peer_cursor_key(peer_node_id, group, repo)?;
        let encoded = encode_json(cursor)?;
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

    /// Delete the replication cursor for `(peer_node_id, group, repo)`.
    pub fn delete_cursor_for_peer(
        &self,
        peer_node_id: [u8; 16],
        group: &str,
        repo: &str,
    ) -> Result<bool, StorageError> {
        let key = encode_peer_cursor_key(peer_node_id, group, repo)?;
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

    /// List all `(group, repo, PeerRepoCursor)` rows for `peer_node_id`.
    pub fn list_cursors_for_peer(
        &self,
        peer_node_id: [u8; 16],
    ) -> Result<Vec<(String, String, PeerRepoCursor)>, StorageError> {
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
            let (id, group, repo) = decode_peer_cursor_key(k.value())?;
            if id != peer_node_id {
                continue;
            }
            let cursor: PeerRepoCursor = decode_json(v.value(), "repo_cursors")?;
            out.push((group, repo, cursor));
        }
        Ok(out)
    }

    /// List all `(peer_node_id, group, repo, PeerRepoCursor)` rows across all v2 peers
    /// (excluding the v1 compat sentinel).
    pub fn list_all_peer_cursors(
        &self,
    ) -> Result<Vec<([u8; 16], String, String, PeerRepoCursor)>, StorageError> {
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
            let (id, group, repo) = decode_peer_cursor_key(k.value())?;
            if id == LEGACY_PEER_KEY {
                continue;
            }
            let cursor: PeerRepoCursor = decode_json(v.value(), "repo_cursors")?;
            out.push((id, group, repo, cursor));
        }
        Ok(out)
    }

    /// Clear all v2 peer cursors for `group` prior to targeted group rebootstrap.
    pub fn reset_group_cursors_for_rebootstrap(&self, group: &str) -> Result<usize, StorageError> {
        validate_group_name(group)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let removed = {
            let mut tbl = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            let keys: Vec<Vec<u8>> = {
                let mut matched = Vec::new();
                for item in tbl.iter().map_err(db_err)? {
                    let (k, _) = item.map_err(db_err)?;
                    let (id, k_group, _) = decode_peer_cursor_key(k.value())?;
                    if id != LEGACY_PEER_KEY && k_group == group {
                        matched.push(k.value().to_vec());
                    }
                }
                matched
            };
            let count = keys.len();
            for key in keys {
                tbl.remove(key.as_slice()).map_err(db_err)?;
            }
            count
        };
        wtxn.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// Clear all cursors for `(peer_node_id, group)` prior to targeted rebootstrap from a peer.
    pub fn reset_peer_group_cursors_for_rebootstrap(
        &self,
        peer_node_id: [u8; 16],
        group: &str,
    ) -> Result<usize, StorageError> {
        validate_group_name(group)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let removed = {
            let mut tbl = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            let keys: Vec<Vec<u8>> = {
                let mut matched = Vec::new();
                for item in tbl.iter().map_err(db_err)? {
                    let (k, _) = item.map_err(db_err)?;
                    let (id, k_group, _) = decode_peer_cursor_key(k.value())?;
                    if id == peer_node_id && k_group == group {
                        matched.push(k.value().to_vec());
                    }
                }
                matched
            };
            let count = keys.len();
            for key in keys {
                tbl.remove(key.as_slice()).map_err(db_err)?;
            }
            count
        };
        wtxn.commit().map_err(db_err)?;
        Ok(removed)
    }

    // ---------------------------------------------------------------------
    // Schema v2: soft_deleted_repos
    // ---------------------------------------------------------------------

    /// Persist a repo-level soft-delete tombstone.
    pub fn put_soft_deleted_repo(&self, entry: &SoftDeletedRepo) -> Result<(), StorageError> {
        let key = encode_group_repo_key(&entry.group, &entry.repo)?;
        let encoded = encode_json(entry)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(SOFT_DELETED_REPOS_TABLE).map_err(db_err)?;
            tbl.insert(key.as_slice(), encoded.as_slice())
                .map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Fetch a repo-level soft-delete tombstone for `(group, repo)`.
    pub fn get_soft_deleted_repo(
        &self,
        group: &str,
        repo: &str,
    ) -> Result<Option<SoftDeletedRepo>, StorageError> {
        let key = encode_group_repo_key(group, repo)?;
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let Some(raw) = read_optional_bytes_key(&rtxn, SOFT_DELETED_REPOS_TABLE, key.as_slice())?
        else {
            return Ok(None);
        };
        let entry: SoftDeletedRepo = decode_json(&raw, "soft_deleted_repos")?;
        Ok(Some(entry))
    }

    /// Remove a repo-level soft-delete tombstone (e.g. if the repo is recreated or restored).
    pub fn remove_soft_deleted_repo(&self, group: &str, repo: &str) -> Result<bool, StorageError> {
        let key = encode_group_repo_key(group, repo)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let removed = {
            let mut tbl = wtxn.open_table(SOFT_DELETED_REPOS_TABLE).map_err(db_err)?;
            tbl.remove(key.as_slice()).map_err(db_err)?.is_some()
        };
        wtxn.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// List all repo-level soft-delete tombstones for `group`.
    pub fn list_soft_deleted_repos(&self, group: &str) -> Result<Vec<SoftDeletedRepo>, StorageError> {
        validate_group_name(group)?;
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let tbl = match rtxn.open_table(SOFT_DELETED_REPOS_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(db_err(e)),
        };

        let mut out = Vec::new();
        for item in tbl.iter().map_err(db_err)? {
            let (k, v) = item.map_err(db_err)?;
            let (k_group, _) = decode_group_repo_key(k.value())?;
            if k_group != group {
                continue;
            }
            let entry: SoftDeletedRepo = decode_json(v.value(), "soft_deleted_repos")?;
            out.push(entry);
        }
        Ok(out)
    }

    /// Prune soft-delete tombstones for `group` older than `max_age_secs` relative
    /// to `now_unix`, atomically advancing `oldest_retained_soft_delete_unix` in
    /// `group_epochs` and returning the updated floor.
    pub fn prune_soft_deleted_repos(
        &self,
        group: &str,
        max_age_secs: u64,
        now_unix: u64,
    ) -> Result<u64, StorageError> {
        validate_group_name(group)?;
        let cutoff = now_unix.saturating_sub(max_age_secs);
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);

        let (to_remove, highest_pruned, oldest_retained) = {
            let mut tbl = wtxn.open_table(SOFT_DELETED_REPOS_TABLE).map_err(db_err)?;
            let mut remove_keys = Vec::new();
            let mut max_pruned: Option<u64> = None;
            let mut min_retained: Option<u64> = None;
            for item in tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                let (k_group, _) = decode_group_repo_key(k.value())?;
                if k_group != group {
                    continue;
                }
                let entry: SoftDeletedRepo = decode_json(v.value(), "soft_deleted_repos")?;
                if entry.deleted_unix < cutoff {
                    remove_keys.push(k.value().to_vec());
                    max_pruned = Some(
                        max_pruned.map_or(entry.deleted_unix, |prev| prev.max(entry.deleted_unix)),
                    );
                } else {
                    min_retained = Some(
                        min_retained
                            .map_or(entry.deleted_unix, |prev| prev.min(entry.deleted_unix)),
                    );
                }
            }
            for key in &remove_keys {
                tbl.remove(key.as_slice()).map_err(db_err)?;
            }
            (remove_keys.len(), max_pruned, min_retained)
        };

        let updated_floor = {
            let mut epochs_tbl = wtxn.open_table(GROUP_EPOCHS_TABLE).map_err(db_err)?;
            let existing = epochs_tbl
                .get(group)
                .map_err(db_err)?
                .map(|g| g.value().to_vec());
            let mut state: GroupEpochState = match existing {
                Some(raw) => decode_json(&raw, "group_epochs")?,
                None => GroupEpochState::default(),
            };
            if let Some(hp) = highest_pruned {
                let next_floor = oldest_retained.unwrap_or(hp);
                state.oldest_retained_soft_delete_unix =
                    state.oldest_retained_soft_delete_unix.max(next_floor);
                let encoded = encode_json(&state)?;
                epochs_tbl
                    .insert(group, encoded.as_slice())
                    .map_err(db_err)?;
            }
            state.oldest_retained_soft_delete_unix
        };

        if to_remove > 0 {
            wtxn.commit().map_err(db_err)?;
        }
        Ok(updated_floor)
    }

    // ---------------------------------------------------------------------
    // Schema v2: tx_journal
    // ---------------------------------------------------------------------

    /// Persist or overwrite a 2PC journal entry keyed by `entry.tx_id`.
    pub fn put_tx(&self, entry: &TxJournalEntry) -> Result<(), StorageError> {
        let encoded = encode_json(entry)?;
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(TX_JOURNAL_TABLE).map_err(db_err)?;
            tbl.insert(entry.tx_id.as_slice(), encoded.as_slice())
                .map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Fetch a 2PC journal entry by `tx_id`.
    pub fn get_tx(&self, tx_id: [u8; 16]) -> Result<Option<TxJournalEntry>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let Some(raw) = read_optional_bytes_key(&rtxn, TX_JOURNAL_TABLE, tx_id.as_slice())? else {
            return Ok(None);
        };
        let entry: TxJournalEntry = decode_json(&raw, "tx_journal")?;
        Ok(Some(entry))
    }

    /// Delete a 2PC journal entry by `tx_id`.
    pub fn delete_tx(&self, tx_id: [u8; 16]) -> Result<bool, StorageError> {
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let removed = {
            let mut tbl = wtxn.open_table(TX_JOURNAL_TABLE).map_err(db_err)?;
            tbl.remove(tx_id.as_slice()).map_err(db_err)?.is_some()
        };
        wtxn.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// List all persisted 2PC journal entries.
    pub fn list_txs(&self) -> Result<Vec<TxJournalEntry>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let tbl = match rtxn.open_table(TX_JOURNAL_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(db_err(e)),
        };

        let mut out = Vec::new();
        for item in tbl.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            let entry: TxJournalEntry = decode_json(v.value(), "tx_journal")?;
            out.push(entry);
        }
        Ok(out)
    }

    /// List all unresolved (`Prepared`) 2PC journal entries targeting `(group, repo)`.
    pub fn list_unresolved_txs_for_repo(
        &self,
        group: &str,
        repo: &str,
    ) -> Result<Vec<TxJournalEntry>, StorageError> {
        let db = self.db.lock();
        let rtxn = db.begin_read().map_err(db_err)?;
        let tbl = match rtxn.open_table(TX_JOURNAL_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(db_err(e)),
        };

        let mut out = Vec::new();
        for item in tbl.iter().map_err(db_err)? {
            let (_, v) = item.map_err(db_err)?;
            let entry: TxJournalEntry = decode_json(v.value(), "tx_journal")?;
            if entry.state == TxState::Prepared && entry.group == group && entry.repo == repo {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Remove resolved (`Committed` or `Aborted`) 2PC journal entries older than
    /// `max_age_secs` relative to `now_unix`, returning the number of entries removed.
    pub fn prune_resolved_txs(&self, max_age_secs: u64, now_unix: u64) -> Result<usize, StorageError> {
        let cutoff = now_unix.saturating_sub(max_age_secs);
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        let removed = {
            let mut tbl = wtxn.open_table(TX_JOURNAL_TABLE).map_err(db_err)?;
            let keys: Vec<Vec<u8>> = {
                let mut expired = Vec::new();
                for item in tbl.iter().map_err(db_err)? {
                    let (k, v) = item.map_err(db_err)?;
                    let entry: TxJournalEntry = decode_json(v.value(), "tx_journal")?;
                    if entry.state != TxState::Prepared && entry.updated_unix < cutoff {
                        expired.push(k.value().to_vec());
                    }
                }
                expired
            };
            let count = keys.len();
            for key in keys {
                tbl.remove(key.as_slice()).map_err(db_err)?;
            }
            count
        };
        if removed > 0 {
            wtxn.commit().map_err(db_err)?;
        }
        Ok(removed)
    }

    // ---------------------------------------------------------------------
    // TODO(Phase 16-19): remove v1 compat bridge
    // ---------------------------------------------------------------------

    /// Current cached legacy [`ClusterMeta`] view.
    pub fn meta(&self) -> ClusterMeta {
        let node = self.node_meta_cache.read().clone();
        let (cluster_epoch, standalone_mode) = *self.legacy_epoch_cache.read();
        let (config_synced_sha256, ui_users_synced_sha256) = *self.legacy_synced_cache.read();
        cluster_meta_from_parts(
            &node,
            cluster_epoch,
            standalone_mode,
            config_synced_sha256,
            ui_users_synced_sha256,
        )
    }

    /// Atomically mutate and persist legacy [`ClusterMeta`] across v2 tables.
    pub fn update_meta<F>(&self, f: F) -> Result<ClusterMeta, StorageError>
    where
        F: FnOnce(&mut ClusterMeta) -> Result<(), StorageError>,
    {
        let db = self.db.lock();
        let prev_node = self.node_meta_cache.read().clone();
        let prev_epoch = *self.legacy_epoch_cache.read();
        let prev_synced = *self.legacy_synced_cache.read();

        let mut updated = cluster_meta_from_parts(
            &prev_node,
            prev_epoch.0,
            prev_epoch.1,
            prev_synced.0,
            prev_synced.1,
        );
        f(&mut updated)?;

        let mut next_node = prev_node.clone();
        let config_sha_changed = updated.config_sha256 != prev_node.config_sha256;
        let ui_users_sha_changed = updated.ui_users_sha256 != prev_node.ui_users_sha256;
        next_node.node_id = updated.node_id;
        next_node.init_dev = updated.init_dev;
        next_node.config_version = updated.config_version;
        next_node.config_updated_unix = updated.config_updated_unix;
        next_node.config_origin_node = updated.config_origin_node;
        next_node.config_sha256 = updated.config_sha256;
        next_node.config_conflict = updated.config_conflict;
        if config_sha_changed {
            push_recent_sha256(&mut next_node.recent_config_sha256s, updated.config_sha256);
        }
        next_node.ui_users_version = updated.ui_users_version;
        next_node.ui_users_updated_unix = updated.ui_users_updated_unix;
        next_node.ui_users_origin_node = updated.ui_users_origin_node;
        next_node.ui_users_sha256 = updated.ui_users_sha256;
        next_node.ui_users_conflict = updated.ui_users_conflict;
        if ui_users_sha_changed {
            push_recent_sha256(
                &mut next_node.recent_ui_users_sha256s,
                updated.ui_users_sha256,
            );
        }

        let next_epoch = (updated.cluster_epoch, updated.standalone_mode);
        let next_synced = (updated.config_synced_sha256, updated.ui_users_synced_sha256);

        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        if next_node != prev_node {
            let encoded = encode_json(&next_node)?;
            let mut tbl = wtxn.open_table(NODE_META_TABLE).map_err(db_err)?;
            tbl.insert(NODE_META_KEY, encoded.as_slice())
                .map_err(db_err)?;
        }
        if next_epoch != prev_epoch {
            let mut tbl = wtxn.open_table(GROUP_EPOCHS_TABLE).map_err(db_err)?;
            let existing = tbl
                .get(LEGACY_GROUP_KEY)
                .map_err(db_err)?
                .map(|g| g.value().to_vec());
            let mut state: GroupEpochState = match existing {
                Some(raw) => decode_json(&raw, "group_epochs")?,
                None => GroupEpochState::default(),
            };
            state.group_epoch = next_epoch.0;
            state.standalone_mode = next_epoch.1;
            let encoded = encode_json(&state)?;
            tbl.insert(LEGACY_GROUP_KEY, encoded.as_slice())
                .map_err(db_err)?;
        }
        if next_synced != prev_synced {
            let mut tbl = wtxn.open_table(PEER_CONFIG_SYNC_TABLE).map_err(db_err)?;
            let existing = tbl
                .get(LEGACY_PEER_KEY.as_slice())
                .map_err(db_err)?
                .map(|g| g.value().to_vec());
            let mut sync: PeerConfigSync = match existing {
                Some(raw) => decode_json(&raw, "peer_config_sync")?,
                None => PeerConfigSync::default(),
            };
            sync.config_synced_sha256 = next_synced.0;
            sync.ui_users_synced_sha256 = next_synced.1;
            let encoded = encode_json(&sync)?;
            tbl.insert(LEGACY_PEER_KEY.as_slice(), encoded.as_slice())
                .map_err(db_err)?;
        }
        wtxn.commit().map_err(db_err)?;

        *self.node_meta_cache.write() = next_node;
        *self.legacy_epoch_cache.write() = next_epoch;
        *self.legacy_synced_cache.write() = next_synced;
        Ok(updated)
    }

    /// Fence the legacy cluster epoch and enable `standalone_mode`.
    pub fn bump_epoch_standalone(&self) -> Result<ClusterMeta, StorageError> {
        self.update_meta(|meta| {
            meta.cluster_epoch = meta.cluster_epoch.saturating_add(1);
            meta.standalone_mode = true;
            Ok(())
        })
    }

    /// Read the legacy per-repository replication cursor backed by `LEGACY_PEER_KEY`.
    pub fn get_cursor(
        &self,
        group: &str,
        repo: &str,
    ) -> Result<Option<PeerRepoCursor>, StorageError> {
        self.get_cursor_for_peer(LEGACY_PEER_KEY, group, repo)
    }

    /// Persist a legacy per-repository replication cursor backed by `LEGACY_PEER_KEY`.
    pub fn set_cursor(
        &self,
        group: &str,
        repo: &str,
        cursor: &PeerRepoCursor,
    ) -> Result<(), StorageError> {
        self.set_cursor_for_peer(LEGACY_PEER_KEY, group, repo, cursor)
    }

    /// List all legacy `(group, repo, PeerRepoCursor)` entries backed by `LEGACY_PEER_KEY`.
    pub fn list_cursors(&self) -> Result<Vec<(String, String, PeerRepoCursor)>, StorageError> {
        self.list_cursors_for_peer(LEGACY_PEER_KEY)
    }

    /// Remove a legacy per-repository cursor entry backed by `LEGACY_PEER_KEY`.
    pub fn delete_cursor(&self, group: &str, repo: &str) -> Result<bool, StorageError> {
        self.delete_cursor_for_peer(LEGACY_PEER_KEY, group, repo)
    }

    /// Reset all legacy per-repository cursors (`LEGACY_PEER_KEY`) to `Bootstrapping` (`seq = 0`).
    pub fn reset_all_cursors_for_rebootstrap(&self) -> Result<(), StorageError> {
        let db = self.db.lock();
        let mut wtxn = db.begin_write().map_err(db_err)?;
        wtxn.set_durability(Durability::Immediate);
        {
            let mut tbl = wtxn.open_table(REPO_CURSORS_TABLE).map_err(db_err)?;
            let keys: Vec<Vec<u8>> = {
                let mut matched = Vec::new();
                for item in tbl.iter().map_err(db_err)? {
                    let (k, _) = item.map_err(db_err)?;
                    let (id, _, _) = decode_peer_cursor_key(k.value())?;
                    if id == LEGACY_PEER_KEY {
                        matched.push(k.value().to_vec());
                    }
                }
                matched
            };
            let reset = PeerRepoCursor {
                peer_pulled_seq: 0,
                peer_acked_seq: 0,
                last_full_reconcile_unix: 0,
                last_sync_unix: 0,
                state: RepoSyncState::Bootstrapping,
            };
            let encoded = encode_json(&reset)?;
            for key in keys {
                tbl.insert(key.as_slice(), encoded.as_slice())
                    .map_err(db_err)?;
            }
        }
        wtxn.commit().map_err(db_err)?;
        Ok(())
    }
}

fn read_optional_str_key(
    rtxn: &ReadTransaction,
    table: TableDefinition<&str, &[u8]>,
    key: &str,
) -> Result<Option<Vec<u8>>, StorageError> {
    let tbl = match rtxn.open_table(table) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(db_err(e)),
    };
    let out = tbl.get(key).map_err(db_err)?.map(|g| g.value().to_vec());
    Ok(out)
}

fn read_optional_bytes_key(
    rtxn: &ReadTransaction,
    table: TableDefinition<&[u8], &[u8]>,
    key: &[u8],
) -> Result<Option<Vec<u8>>, StorageError> {
    let tbl = match rtxn.open_table(table) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(db_err(e)),
    };
    let out = tbl.get(key).map_err(db_err)?.map(|g| g.value().to_vec());
    Ok(out)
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

fn validate_group_name(group: &str) -> Result<(), StorageError> {
    if group.is_empty() || group.contains('\0') || group == LEGACY_GROUP_KEY {
        return Err(StorageError::InvalidInput(format!(
            "invalid group name for peer state: {group:?}"
        )));
    }
    Ok(())
}

fn encode_group_repo_key(group: &str, repo: &str) -> Result<Vec<u8>, StorageError> {
    if group.is_empty() || repo.is_empty() || group.contains('\0') || repo.contains('\0') {
        return Err(StorageError::InvalidInput(
            "invalid group or repo name for peer state key".into(),
        ));
    }
    let mut key = Vec::with_capacity(group.len() + 1 + repo.len());
    key.extend_from_slice(group.as_bytes());
    key.push(0);
    key.extend_from_slice(repo.as_bytes());
    Ok(key)
}

fn decode_group_repo_key(raw: &[u8]) -> Result<(String, String), StorageError> {
    let Some(pos) = raw.iter().position(|&b| b == 0) else {
        return Err(StorageError::Db(
            "malformed peer state key (missing NUL)".into(),
        ));
    };
    let group = std::str::from_utf8(&raw[..pos])
        .map_err(|e| StorageError::Db(format!("invalid UTF-8 group in key: {e}")))?;
    let repo = std::str::from_utf8(&raw[pos + 1..])
        .map_err(|e| StorageError::Db(format!("invalid UTF-8 repo in key: {e}")))?;
    if group.is_empty() || repo.is_empty() || repo.contains('\0') {
        return Err(StorageError::Db("malformed peer state key parts".into()));
    }
    Ok((group.to_string(), repo.to_string()))
}

fn encode_peer_cursor_key(
    peer_node_id: [u8; 16],
    group: &str,
    repo: &str,
) -> Result<Vec<u8>, StorageError> {
    let suffix = encode_group_repo_key(group, repo)?;
    let mut key = Vec::with_capacity(16 + suffix.len());
    key.extend_from_slice(&peer_node_id);
    key.extend_from_slice(&suffix);
    Ok(key)
}

fn decode_peer_cursor_key(raw: &[u8]) -> Result<([u8; 16], String, String), StorageError> {
    if raw.len() <= 16 {
        return Err(StorageError::Db(
            "malformed repo_cursors key (missing 16-byte peer_node_id prefix)".into(),
        ));
    }
    let peer_node_id: [u8; 16] = raw[..16]
        .try_into()
        .map_err(|_| StorageError::Db("malformed repo_cursors peer_node_id".into()))?;
    let (group, repo) = decode_group_repo_key(&raw[16..])?;
    Ok((peer_node_id, group, repo))
}

fn decode_node_id(raw: &[u8], table_name: &str) -> Result<[u8; 16], StorageError> {
    raw.try_into().map_err(|_| {
        StorageError::Db(format!(
            "corrupt {table_name} node_id length {} (expected 16)",
            raw.len()
        ))
    })
}

fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(value).map_err(|e| StorageError::Db(e.to_string()))
}

fn decode_json<T: for<'de> Deserialize<'de>>(
    raw: &[u8],
    table_name: &str,
) -> Result<T, StorageError> {
    serde_json::from_slice(raw)
        .map_err(|e| StorageError::Db(format!("corrupt {table_name} row: {e}")))
}

fn db_err<E: std::fmt::Display>(err: E) -> StorageError {
    StorageError::Db(err.to_string())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn test_sha(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    fn test_id(tag: u8) -> [u8; 16] {
        [tag; 16]
    }

    #[test]
    fn peer_state_init_duplicate_rejected_and_open_existing_enforces_mount_guard() {
        let dir = TempDir::new().unwrap();

        // Missing .peer-state.redb must fail fast rather than silently creating one.
        let err = PeerStateStore::open_existing(dir.path())
            .err()
            .expect("open_existing on uninitialized dir must fail");
        assert!(matches!(err, StorageError::NotFound(_)));
        assert!(!dir.path().join(PEER_STATE_FILENAME).exists());

        // Init succeeds, populates schema v2 NodeMeta and compat ClusterMeta.
        let store = PeerStateStore::init_on_base_path(dir.path()).unwrap();
        assert!(dir.path().join(PEER_STATE_FILENAME).is_file());
        let node_meta = store.node_meta();
        assert_eq!(node_meta.schema_version, PEER_STATE_SCHEMA_VERSION);
        assert_ne!(node_meta.node_id, [0; 16]);
        let meta = store.meta();
        assert_eq!(meta.cluster_epoch, 1);
        assert!(!meta.standalone_mode);
        assert_eq!(meta.node_id, node_meta.node_id);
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

        // Reopen succeeds and retains node_id and schema v2 metadata.
        let reopened = PeerStateStore::open_existing(dir.path()).unwrap();
        assert_eq!(reopened.node_meta(), node_meta);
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
                m.config_sha256 = test_sha(0xAA);
                m.config_synced_sha256 = test_sha(0xBB);
                Ok(())
            })
            .unwrap();
        assert_eq!(custom.config_version, 7);
        assert!(custom.config_conflict);
        assert_eq!(custom.config_synced_sha256, test_sha(0xBB));
        assert_eq!(store.node_meta().recent_config_sha256s, vec![test_sha(0xAA)]);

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
        assert_eq!(reopened.meta().config_synced_sha256, test_sha(0xBB));
        assert_eq!(
            reopened.get_cursor("alice", "laptop").unwrap(),
            Some(c1.clone())
        );
        assert_eq!(reopened.get_cursor("bob", "nas").unwrap(), Some(c2.clone()));
        assert!(reopened.list_group_epochs().unwrap().is_empty());
        assert!(reopened.list_all_peer_cursors().unwrap().is_empty());

        let all = reopened.list_cursors().unwrap();
        assert_eq!(
            all,
            vec![
                ("alice".to_string(), "laptop".to_string(), c1),
                ("bob".to_string(), "nas".to_string(), c2),
            ]
        );

        reopened.reset_all_cursors_for_rebootstrap().unwrap();
        let reset = reopened.list_cursors().unwrap();
        assert_eq!(reset.len(), 2);
        assert_eq!(reset[0].2.state, RepoSyncState::Bootstrapping);
        assert_eq!(reset[0].2.peer_pulled_seq, 0);
    }

    #[test]
    fn v2_peer_node_id_keying_survives_rename_and_cursor_resets_are_scoped() {
        let dir = TempDir::new().unwrap();
        let store = PeerStateStore::init_on_base_path(dir.path()).unwrap();

        let peer_a = test_id(0x11);
        let peer_b = test_id(0x22);

        store.record_peer_identity("colo-old", peer_a).unwrap();
        store.record_peer_identity("office", peer_b).unwrap();
        assert_eq!(store.peer_node_id_by_name("colo-old").unwrap(), Some(peer_a));
        assert_eq!(store.peer_node_id_by_name("office").unwrap(), Some(peer_b));

        let sync_a = PeerConfigSync {
            config_synced_sha256: test_sha(0x01),
            ui_users_synced_sha256: test_sha(0x02),
            last_push_unix: 1_700_000_500,
        };
        store.set_peer_config_sync(peer_a, &sync_a).unwrap();

        let cur_a_photos = PeerRepoCursor {
            peer_pulled_seq: 10,
            peer_acked_seq: 9,
            last_full_reconcile_unix: 100,
            last_sync_unix: 110,
            state: RepoSyncState::Synced,
        };
        let cur_a_docs = PeerRepoCursor {
            peer_pulled_seq: 20,
            peer_acked_seq: 20,
            last_full_reconcile_unix: 100,
            last_sync_unix: 120,
            state: RepoSyncState::CatchingUp,
        };
        let cur_b_photos = PeerRepoCursor {
            peer_pulled_seq: 30,
            peer_acked_seq: 30,
            last_full_reconcile_unix: 100,
            last_sync_unix: 130,
            state: RepoSyncState::Synced,
        };
        store
            .set_cursor_for_peer(peer_a, "photos", "r1", &cur_a_photos)
            .unwrap();
        store
            .set_cursor_for_peer(peer_a, "docs", "r2", &cur_a_docs)
            .unwrap();
        store
            .set_cursor_for_peer(peer_b, "photos", "r1", &cur_b_photos)
            .unwrap();

        // Also seed a legacy compat cursor to verify v2 list/reset ignore it.
        store
            .set_cursor("photos", "legacy-r", &cur_a_photos)
            .unwrap();

        // Rename peer_a in peer_identities; binary-keyed state must survive unchanged.
        store.record_peer_identity("colo-new", peer_a).unwrap();
        assert_eq!(store.peer_node_id_by_name("colo-old").unwrap(), None);
        assert_eq!(store.peer_node_id_by_name("colo-new").unwrap(), Some(peer_a));
        assert_eq!(
            store.list_peer_identities().unwrap(),
            vec![
                ("colo-new".to_string(), peer_a),
                ("office".to_string(), peer_b),
            ]
        );
        assert_eq!(store.get_peer_config_sync(peer_a).unwrap(), Some(sync_a));
        assert_eq!(
            store.get_cursor_for_peer(peer_a, "photos", "r1").unwrap(),
            Some(cur_a_photos.clone())
        );

        assert_eq!(store.list_all_peer_cursors().unwrap().len(), 3);
        assert_eq!(store.list_cursors_for_peer(peer_a).unwrap().len(), 2);

        // Resetting only (peer_a, photos) leaves (peer_b, photos) and (peer_a, docs).
        assert_eq!(
            store
                .reset_peer_group_cursors_for_rebootstrap(peer_a, "photos")
                .unwrap(),
            1
        );
        assert!(
            store
                .get_cursor_for_peer(peer_a, "photos", "r1")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.get_cursor_for_peer(peer_b, "photos", "r1").unwrap(),
            Some(cur_b_photos)
        );
        assert_eq!(
            store.get_cursor_for_peer(peer_a, "docs", "r2").unwrap(),
            Some(cur_a_docs)
        );

        // Resetting group "docs" across all peers clears peer_a's docs cursor.
        assert_eq!(store.reset_group_cursors_for_rebootstrap("docs").unwrap(), 1);
        assert!(store.list_cursors_for_peer(peer_a).unwrap().is_empty());

        // Legacy compat cursor was untouched by v2 resets.
        assert_eq!(store.list_cursors().unwrap().len(), 1);

        // Delete remaining cursor for peer_b.
        assert!(store.delete_cursor_for_peer(peer_b, "photos", "r1").unwrap());
        assert!(!store.delete_cursor_for_peer(peer_b, "photos", "r1").unwrap());
        assert!(store.list_all_peer_cursors().unwrap().is_empty());

        // Legacy unnamed keys must never decode as peer cursor keys.
        assert!(decode_peer_cursor_key(b"alice\0laptop").is_err());
        assert!(decode_peer_cursor_key(&[0u8; 16]).is_err());
        assert!(decode_peer_cursor_key(b"alice\0very-long-repo-name").is_err());
    }

    #[test]
    fn recent_sha256_fifo_cap_dedup_and_ignores_zero() {
        let mut hist = Vec::new();
        push_recent_sha256(&mut hist, [0u8; 32]);
        assert!(hist.is_empty());

        for i in 1u8..=40 {
            push_recent_sha256(&mut hist, test_sha(i));
        }
        assert_eq!(hist.len(), RECENT_SHA256_CAP);
        assert_eq!(hist.first(), Some(&test_sha(9)));
        assert_eq!(hist.last(), Some(&test_sha(40)));

        // Re-pushing an existing entry moves it to newest without changing length.
        push_recent_sha256(&mut hist, test_sha(15));
        assert_eq!(hist.len(), RECENT_SHA256_CAP);
        assert_eq!(hist.last(), Some(&test_sha(15)));
        assert_eq!(hist.iter().filter(|&&s| s == test_sha(15)).count(), 1);

        // Zero remains ignored even when non-empty.
        push_recent_sha256(&mut hist, [0u8; 32]);
        assert_eq!(hist.len(), RECENT_SHA256_CAP);
        assert_eq!(hist.last(), Some(&test_sha(15)));
    }

    #[test]
    fn group_epochs_partial_fence_standalone_and_clear_conflict() {
        let dir = TempDir::new().unwrap();
        let store = PeerStateStore::init_on_base_path(dir.path()).unwrap();

        assert!(store.get_group_epoch("critical").unwrap().is_none());
        let ensured = store.ensure_group_epoch("critical", 3).unwrap();
        assert_eq!(ensured.group_epoch, 3);
        assert!(!ensured.standalone_mode);
        assert!(ensured.fenced_peers.is_empty());

        // ensure_group_epoch must not overwrite an existing row.
        assert_eq!(store.ensure_group_epoch("critical", 99).unwrap().group_epoch, 3);

        let partial = store
            .bump_group_epoch_fence_peer("critical", "office")
            .unwrap();
        assert_eq!(partial.group_epoch, 4);
        assert!(!partial.standalone_mode);
        assert_eq!(partial.fenced_peers, BTreeSet::from(["office".to_string()]));

        let standalone = store.bump_group_epoch_standalone("media").unwrap();
        assert_eq!(standalone.group_epoch, 2);
        assert!(standalone.standalone_mode);

        // Compat standalone bump must not pollute v2 list_group_epochs().
        let _ = store.bump_epoch_standalone().unwrap();
        let listed = store.list_group_epochs().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].0, "critical");
        assert_eq!(listed[1].0, "media");

        // Conflict clearing via node_meta / clear_config_conflict.
        store
            .update_node_meta(|nm| {
                nm.config_conflict = true;
                nm.ui_users_conflict = true;
                Ok(())
            })
            .unwrap();
        let after_cfg = store.clear_config_conflict(false).unwrap();
        assert!(!after_cfg.config_conflict);
        assert!(after_cfg.ui_users_conflict);
        let after_ui = store.clear_config_conflict(true).unwrap();
        assert!(!after_ui.ui_users_conflict);
    }

    #[test]
    fn soft_deleted_repos_crud_and_prune_updates_floor() {
        let dir = TempDir::new().unwrap();
        let store = PeerStateStore::init_on_base_path(dir.path()).unwrap();

        let mk = |group: &str, repo: &str, deleted_unix: u64| SoftDeletedRepo {
            group: group.to_string(),
            repo: repo.to_string(),
            deleted_unix,
            group_epoch: 1,
            origin_node: test_id(1),
            source_node_id: test_id(2),
        };
        store.put_soft_deleted_repo(&mk("photos", "old", 100)).unwrap();
        store
            .put_soft_deleted_repo(&mk("photos", "fresh", 900))
            .unwrap();
        store.put_soft_deleted_repo(&mk("docs", "old", 50)).unwrap();

        assert_eq!(store.list_soft_deleted_repos("photos").unwrap().len(), 2);
        assert_eq!(
            store.get_soft_deleted_repo("photos", "old").unwrap().unwrap().deleted_unix,
            100
        );

        // Pruning at now=1000, max_age=500 (cutoff=500) removes photos/old and keeps photos/fresh.
        let floor = store.prune_soft_deleted_repos("photos", 500, 1000).unwrap();
        assert_eq!(floor, 900);
        assert_eq!(
            store
                .get_group_epoch("photos")
                .unwrap()
                .unwrap()
                .oldest_retained_soft_delete_unix,
            900
        );
        assert!(store.get_soft_deleted_repo("photos", "old").unwrap().is_none());
        assert!(store.get_soft_deleted_repo("photos", "fresh").unwrap().is_some());
        assert!(store.get_soft_deleted_repo("docs", "old").unwrap().is_some());

        // Pruning the last entry preserves the monotonic floor instead of resetting to 0.
        let floor2 = store.prune_soft_deleted_repos("photos", 50, 1000).unwrap();
        assert_eq!(floor2, 900);
        assert!(store.list_soft_deleted_repos("photos").unwrap().is_empty());

        assert!(store.remove_soft_deleted_repo("docs", "old").unwrap());
        assert!(!store.remove_soft_deleted_repo("docs", "old").unwrap());
    }

    #[test]
    fn tx_journal_crud_unresolved_and_prune() {
        let dir = TempDir::new().unwrap();
        let store = PeerStateStore::init_on_base_path(dir.path()).unwrap();

        let tx_prep = TxJournalEntry {
            tx_id: test_id(1),
            role: TxRole::Participant,
            coordinator_node_id: test_id(9),
            group: "critical".to_string(),
            repo: "r1".to_string(),
            group_epoch: 2,
            mutation: TxMutation::DeleteBlob {
                kind: 0,
                sha256: Some(test_sha(0x55)),
            },
            state: TxState::Prepared,
            lease_expires_unix_ms: 1_700_000_010_000,
            staged_path: None,
            updated_unix: 100,
        };
        let tx_committed_old = TxJournalEntry {
            tx_id: test_id(2),
            role: TxRole::Coordinator,
            coordinator_node_id: test_id(1),
            group: "critical".to_string(),
            repo: "r1".to_string(),
            group_epoch: 2,
            mutation: TxMutation::PutConfig {
                sha256: test_sha(0x66),
                payload_len: 256,
            },
            state: TxState::Committed,
            lease_expires_unix_ms: 0,
            staged_path: Some("/tmp/staged".to_string()),
            updated_unix: 100,
        };
        let tx_aborted_fresh = TxJournalEntry {
            tx_id: test_id(3),
            role: TxRole::Coordinator,
            coordinator_node_id: test_id(1),
            group: "critical".to_string(),
            repo: "r2".to_string(),
            group_epoch: 2,
            mutation: TxMutation::CreateRepo,
            state: TxState::Aborted,
            lease_expires_unix_ms: 0,
            staged_path: None,
            updated_unix: 950,
        };
        let tx_soft_del = TxJournalEntry {
            tx_id: test_id(4),
            role: TxRole::Participant,
            coordinator_node_id: test_id(9),
            group: "docs".to_string(),
            repo: "old".to_string(),
            group_epoch: 1,
            mutation: TxMutation::SoftDeleteRepo,
            state: TxState::Prepared,
            lease_expires_unix_ms: 1_700_000_020_000,
            staged_path: None,
            updated_unix: 200,
        };

        for tx in [&tx_prep, &tx_committed_old, &tx_aborted_fresh, &tx_soft_del] {
            store.put_tx(tx).unwrap();
        }
        assert_eq!(store.get_tx(test_id(1)).unwrap(), Some(tx_prep.clone()));
        assert_eq!(store.list_txs().unwrap().len(), 4);
        assert_eq!(
            store.list_unresolved_txs_for_repo("critical", "r1").unwrap(),
            vec![tx_prep]
        );

        // Only resolved entries older than cutoff=500 are pruned; Prepared entries stay.
        assert_eq!(store.prune_resolved_txs(500, 1000).unwrap(), 1);
        assert!(store.get_tx(test_id(2)).unwrap().is_none());
        assert!(store.get_tx(test_id(1)).unwrap().is_some());
        assert!(store.get_tx(test_id(3)).unwrap().is_some());
        assert!(store.get_tx(test_id(4)).unwrap().is_some());

        assert!(store.delete_tx(test_id(4)).unwrap());
        assert!(!store.delete_tx(test_id(4)).unwrap());
    }

    #[test]
    fn migrates_v1_cluster_meta_and_discards_unnamed_cursors_idempotently() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join(PEER_STATE_FILENAME);
        let legacy_node_id = test_id(0x42);
        let cfg_sha = test_sha(0x71);
        let cfg_synced = test_sha(0x72);
        let legacy_meta = ClusterMeta {
            node_id: legacy_node_id,
            cluster_epoch: 4,
            standalone_mode: true,
            init_dev: 123_456,
            config_version: 9,
            config_updated_unix: 1_700_000_009,
            config_origin_node: legacy_node_id,
            config_sha256: cfg_sha,
            config_synced_sha256: cfg_synced,
            config_conflict: true,
            ui_users_version: 3,
            ui_users_updated_unix: 1_700_000_003,
            ui_users_origin_node: test_id(0x99),
            ui_users_sha256: [0u8; 32],
            ui_users_synced_sha256: [0u8; 32],
            ui_users_conflict: false,
        };

        // Create a genuine schema v1 database with unnamed repo_cursors.
        {
            let db = Database::create(&db_path).unwrap();
            let mut wtxn = db.begin_write().unwrap();
            wtxn.set_durability(Durability::Immediate);
            {
                let mut tbl = wtxn.open_table(LEGACY_CLUSTER_META_TABLE).unwrap();
                let bytes = encode_json(&legacy_meta).unwrap();
                tbl.insert(LEGACY_META_KEY, bytes.as_slice()).unwrap();
            }
            {
                let mut cur_tbl = wtxn.open_table(REPO_CURSORS_TABLE).unwrap();
                let cur_bytes = encode_json(&PeerRepoCursor {
                    peer_pulled_seq: 55,
                    peer_acked_seq: 50,
                    last_full_reconcile_unix: 1,
                    last_sync_unix: 2,
                    state: RepoSyncState::Synced,
                })
                .unwrap();
                cur_tbl
                    .insert(b"a\0b".as_slice(), cur_bytes.as_slice())
                    .unwrap();
                cur_tbl
                    .insert(
                        b"alice\0very-long-repo-name".as_slice(),
                        cur_bytes.as_slice(),
                    )
                    .unwrap();
            }
            wtxn.commit().unwrap();
        }

        let seed_groups = vec!["photos".to_string(), "docs".to_string()];
        let store =
            PeerStateStore::open_existing_and_seed_groups(dir.path(), &seed_groups).unwrap();

        let nm = store.node_meta();
        assert_eq!(nm.schema_version, PEER_STATE_SCHEMA_VERSION);
        assert_eq!(nm.node_id, legacy_node_id);
        assert_eq!(nm.init_dev, 123_456);
        assert_eq!(nm.config_version, 9);
        assert_eq!(nm.config_sha256, cfg_sha);
        assert!(nm.config_conflict);
        assert_eq!(nm.recent_config_sha256s, vec![cfg_sha]);
        assert_eq!(nm.ui_users_version, 3);
        assert!(nm.recent_ui_users_sha256s.is_empty());

        let photos_epoch = store.get_group_epoch("photos").unwrap().unwrap();
        assert_eq!(photos_epoch.group_epoch, 4);
        assert!(photos_epoch.standalone_mode);
        let docs_epoch = store.get_group_epoch("docs").unwrap().unwrap();
        assert_eq!(docs_epoch.group_epoch, 4);
        assert!(docs_epoch.standalone_mode);
        assert_eq!(store.list_group_epochs().unwrap().len(), 2);

        // Legacy unnamed cursors must be completely discarded.
        assert!(store.list_all_peer_cursors().unwrap().is_empty());
        assert!(store.list_cursors().unwrap().is_empty());

        // Compat view preserves epoch, standalone_mode, and synced SHA.
        let compat = store.meta();
        assert_eq!(compat.cluster_epoch, 4);
        assert!(compat.standalone_mode);
        assert_eq!(compat.config_synced_sha256, cfg_synced);
        drop(store);

        // Legacy cluster_meta table must be physically removed.
        {
            let db = Database::open(&db_path).unwrap();
            let rtxn = db.begin_read().unwrap();
            assert!(matches!(
                rtxn.open_table(LEGACY_CLUSTER_META_TABLE),
                Err(redb::TableError::TableDoesNotExist(_))
            ));
        }

        // Subsequent reopen is idempotent and retains all migrated state.
        let reopened = PeerStateStore::open_existing(dir.path()).unwrap();
        assert_eq!(reopened.node_meta(), nm);
        assert_eq!(reopened.meta().cluster_epoch, 4);
        assert!(reopened.meta().standalone_mode);
        assert_eq!(reopened.list_group_epochs().unwrap().len(), 2);
        assert!(reopened.list_all_peer_cursors().unwrap().is_empty());
    }
}
