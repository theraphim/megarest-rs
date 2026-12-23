//! Disposable per-repo `index.redb` (schema v3) with `< 1 ms` watermark catch-up,
//! unified source-tracked `seq_index` (`Put` + `Delete`) replication delta feed, and
//! automatic full TOC-based rebuild from `.mrpk` v1/v2 packs and `deletes.log` v1/v2.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use parking_lot::RwLock;
use redb::{Database, Durability, ReadableTable, TableDefinition};

use super::fd_cache::{file_allocated_bytes, sync_dir};
use super::pack_format::{
    pack_filename, parse_pack_filename, read_deletes_log_header, scan_deletes_log,
    scan_pack_needles, stream_sealed_pack_toc, write_pack_toc_and_footer_versioned, DeleteRecord,
    DeletesLogHeader, DeletesLogVersion, NeedleHeader, PackFileHeader, PackVersion, TocEntry,
    NEEDLE_HEADER_LEN_V2, PACK_FILE_HEADER_LEN,
};
use super::{unix_now_secs, BlobEntry, ObjectId, ObjectKind, PackSummary, RepoStats, StorageError};

pub const INDEX_SCHEMA_VERSION: u32 = 3;

const BLOBS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blobs");
const PACKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("packs");
const LOCKS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("locks");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const SEQ_INDEX_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("seq_index");
const SEQ_ORIGINS_TABLE: TableDefinition<u16, &[u8]> = TableDefinition::new("seq_origins");

pub const LOCAL_SOURCE_SLOT: u16 = 0;
pub const LOCAL_NODE_ID: [u8; 16] = [0u8; 16];

pub(crate) const META_SCHEMA_VERSION: &str = "schema_version";
pub(crate) const META_WATERMARK: &str = "watermark";
pub(crate) const META_STATS: &str = "stats";
pub(crate) const META_MIN_RETAINED_DELETE_SEQ: &str = "min_retained_delete_seq";

pub const BLOB_LOC_LEN: usize = 40;
pub const PACK_REC_LEN: usize = 80;
pub const WATERMARK_LEN: usize = 40;
pub const STATS_LEN: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteSource {
    Local,
    Peer([u8; 16]),
}

impl WriteSource {
    pub const fn from_node_id(node_id: [u8; 16]) -> Self {
        if node_id[0] == 0
            && node_id[1] == 0
            && node_id[2] == 0
            && node_id[3] == 0
            && node_id[4] == 0
            && node_id[5] == 0
            && node_id[6] == 0
            && node_id[7] == 0
            && node_id[8] == 0
            && node_id[9] == 0
            && node_id[10] == 0
            && node_id[11] == 0
            && node_id[12] == 0
            && node_id[13] == 0
            && node_id[14] == 0
            && node_id[15] == 0
        {
            Self::Local
        } else {
            Self::Peer(node_id)
        }
    }

    pub const fn node_id(self) -> [u8; 16] {
        match self {
            Self::Local => LOCAL_NODE_ID,
            Self::Peer(id) => id,
        }
    }

    #[inline]
    pub const fn is_local(self) -> bool {
        matches!(self, Self::Local)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SeqEntryOp {
    Put = 0,
    Delete = 1,
}

impl SeqEntryOp {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Put),
            1 => Some(Self::Delete),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqEntry {
    pub seq: u64,
    pub op: SeqEntryOp,
    pub source: WriteSource,
    pub kind: ObjectKind,
    pub sha256: Option<[u8; 32]>,
    pub payload_len: u64,
}

/// Paginated result returned by `list_kind_hashes`: `(peer_max_local_seq, entries, has_more)`.
pub type KindHashesPage = (u64, Vec<(String, u64)>, bool);

pub fn encode_seq_value(
    op: SeqEntryOp,
    source_slot: u16,
    kind: ObjectKind,
    sha256: Option<[u8; 32]>,
) -> Vec<u8> {
    let slot_bytes = source_slot.to_le_bytes();
    match (kind, sha256) {
        (ObjectKind::Config, _) | (_, None) => {
            vec![op as u8, slot_bytes[0], slot_bytes[1], kind as u8, 0]
        }
        (_, Some(d)) => {
            let mut out = Vec::with_capacity(37);
            out.push(op as u8);
            out.extend_from_slice(&slot_bytes);
            out.push(kind as u8);
            out.push(32);
            out.extend_from_slice(&d);
            out
        }
    }
}

pub fn decode_seq_value(
    b: &[u8],
) -> Result<(SeqEntryOp, u16, ObjectKind, Option<[u8; 32]>), StorageError> {
    if b.len() < 5 {
        return Err(StorageError::Db(format!(
            "corrupt seq_index entry length {}",
            b.len()
        )));
    }
    let op = SeqEntryOp::from_u8(b[0])
        .ok_or_else(|| StorageError::Db(format!("unknown seq_index op {}", b[0])))?;
    let source_slot = u16::from_le_bytes([b[1], b[2]]);
    let kind = ObjectKind::from_u8(b[3])
        .ok_or_else(|| StorageError::Db(format!("unknown seq_index kind {}", b[3])))?;
    if !kind.is_pack_stored() {
        return Err(StorageError::Db(format!(
            "invalid pack-stored kind {kind:?} in seq_index"
        )));
    }
    let id_len = b[4];
    match (kind, id_len) {
        (ObjectKind::Config, 0) if b.len() == 5 => Ok((op, source_slot, kind, None)),
        (k, 32) if k != ObjectKind::Config && b.len() == 37 => {
            let mut d = [0u8; 32];
            d.copy_from_slice(&b[5..37]);
            Ok((op, source_slot, kind, Some(d)))
        }
        _ => Err(StorageError::Db(format!(
            "invalid seq_index entry (op={op:?}, slot={source_slot}, kind={kind:?}, id_len={id_len}, len={})",
            b.len()
        ))),
    }
}

pub(crate) fn intern_seq_origin(
    origins_tbl: &mut redb::Table<u16, &[u8]>,
    seq_tbl: &redb::Table<u64, &[u8]>,
    source: WriteSource,
) -> Result<u16, StorageError> {
    if source.is_local() {
        if origins_tbl
            .get(LOCAL_SOURCE_SLOT)
            .map_err(db_err)?
            .is_none()
        {
            origins_tbl
                .insert(LOCAL_SOURCE_SLOT, LOCAL_NODE_ID.as_slice())
                .map_err(db_err)?;
        }
        return Ok(LOCAL_SOURCE_SLOT);
    }

    let target = source.node_id();
    let mut occupied: HashSet<u16> = HashSet::new();
    let mut found_slot = None;
    for item in origins_tbl.iter().map_err(db_err)? {
        let (k, v) = item.map_err(db_err)?;
        let slot = k.value();
        occupied.insert(slot);
        if slot != LOCAL_SOURCE_SLOT && v.value() == target.as_slice() {
            found_slot = Some(slot);
            break;
        }
    }
    if let Some(slot) = found_slot {
        return Ok(slot);
    }
    for slot in 1..=u16::MAX {
        if !occupied.contains(&slot) {
            origins_tbl
                .insert(slot, target.as_slice())
                .map_err(db_err)?;
            return Ok(slot);
        }
    }

    // All 65535 non-zero slots are occupied: reclaim any slot no longer referenced by seq_index.
    let mut referenced: HashSet<u16> = HashSet::new();
    for item in seq_tbl.iter().map_err(db_err)? {
        let (_, v) = item.map_err(db_err)?;
        let (_, slot, _, _) = decode_seq_value(v.value())?;
        if slot != LOCAL_SOURCE_SLOT {
            referenced.insert(slot);
        }
    }
    let mut reclaimable = Vec::new();
    for slot in 1..=u16::MAX {
        if occupied.contains(&slot) && !referenced.contains(&slot) {
            reclaimable.push(slot);
        }
    }
    let Some(&chosen) = reclaimable.first() else {
        return Err(StorageError::Other(
            "seq_origins table exhausted (65535 active peer node IDs)".to_string(),
        ));
    };
    for slot in reclaimable {
        origins_tbl.remove(slot).map_err(db_err)?;
    }
    origins_tbl
        .insert(chosen, target.as_slice())
        .map_err(db_err)?;
    Ok(chosen)
}

fn load_origins_map(
    origins_tbl: &redb::ReadOnlyTable<u16, &[u8]>,
) -> Result<HashMap<u16, [u8; 16]>, StorageError> {
    let mut map = HashMap::new();
    map.insert(LOCAL_SOURCE_SLOT, LOCAL_NODE_ID);
    for item in origins_tbl.iter().map_err(db_err)? {
        let (k, v) = item.map_err(db_err)?;
        let raw = v.value();
        if raw.len() != 16 {
            return Err(StorageError::Db(format!(
                "corrupt seq_origins entry for slot {} (len {})",
                k.value(),
                raw.len()
            )));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(raw);
        map.insert(k.value(), id);
    }
    Ok(map)
}

fn read_min_retained_delete_seq_in_txn(
    meta_tbl: &redb::ReadOnlyTable<&str, &[u8]>,
) -> Result<u64, StorageError> {
    let Some(g) = meta_tbl.get(META_MIN_RETAINED_DELETE_SEQ).map_err(db_err)? else {
        return Err(StorageError::Db("missing min_retained_delete_seq".to_string()));
    };
    let bytes = g.value();
    if bytes.len() != 8 {
        return Err(StorageError::Db(format!(
            "corrupt min_retained_delete_seq length {}",
            bytes.len()
        )));
    }
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLocation {
    pub vol_id: u64,
    pub needle_offset: u64,
    pub payload_len: u64,
    pub seq: u64,
    pub pack_version: PackVersion,
}

impl BlobLocation {
    pub fn encode(&self) -> [u8; BLOB_LOC_LEN] {
        let mut b = [0u8; BLOB_LOC_LEN];
        b[0..8].copy_from_slice(&self.vol_id.to_le_bytes());
        b[8..16].copy_from_slice(&self.needle_offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.payload_len.to_le_bytes());
        b[24..32].copy_from_slice(&self.seq.to_le_bytes());
        b[32] = self.pack_version.as_u8();
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, StorageError> {
        if b.len() != BLOB_LOC_LEN {
            return Err(StorageError::Db(format!(
                "corrupt BlobLocation length {}",
                b.len()
            )));
        }
        let pack_version = PackVersion::from_u8(b[32])
            .ok_or_else(|| StorageError::Db(format!("unknown BlobLocation pack_version {}", b[32])))?;
        if b[33..40] != [0u8; 7] {
            return Err(StorageError::Db(
                "non-zero reserved bytes in BlobLocation".to_string(),
            ));
        }
        Ok(Self {
            vol_id: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            needle_offset: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            payload_len: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            seq: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            pack_version,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackRecord {
    pub sealed: bool,
    pub pack_version: PackVersion,
    pub live_blobs: u64,
    pub total_blobs: u64,
    pub live_bytes: u64,
    pub dead_bytes: u64,
    pub punched_bytes: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub created_unix: u64,
    pub sealed_unix: u64,
}

impl Default for PackRecord {
    fn default() -> Self {
        Self {
            sealed: false,
            pack_version: PackVersion::V2,
            live_blobs: 0,
            total_blobs: 0,
            live_bytes: 0,
            dead_bytes: 0,
            punched_bytes: 0,
            apparent_bytes: 0,
            allocated_bytes: 0,
            created_unix: 0,
            sealed_unix: 0,
        }
    }
}

impl PackRecord {
    pub fn encode(&self) -> [u8; PACK_REC_LEN] {
        let mut b = [0u8; PACK_REC_LEN];
        b[0] = u8::from(self.sealed);
        b[1] = self.pack_version.as_u8();
        b[8..16].copy_from_slice(&self.live_blobs.to_le_bytes());
        b[16..24].copy_from_slice(&self.total_blobs.to_le_bytes());
        b[24..32].copy_from_slice(&self.live_bytes.to_le_bytes());
        b[32..40].copy_from_slice(&self.dead_bytes.to_le_bytes());
        b[40..48].copy_from_slice(&self.punched_bytes.to_le_bytes());
        b[48..56].copy_from_slice(&self.apparent_bytes.to_le_bytes());
        b[56..64].copy_from_slice(&self.allocated_bytes.to_le_bytes());
        b[64..72].copy_from_slice(&self.created_unix.to_le_bytes());
        b[72..80].copy_from_slice(&self.sealed_unix.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, StorageError> {
        if b.len() != PACK_REC_LEN {
            return Err(StorageError::Db(format!(
                "corrupt PackRecord length {}",
                b.len()
            )));
        }
        let pack_version = PackVersion::from_u8(b[1])
            .ok_or_else(|| StorageError::Db(format!("unknown PackRecord pack_version {}", b[1])))?;
        Ok(Self {
            sealed: b[0] != 0,
            pack_version,
            live_blobs: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            total_blobs: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            live_bytes: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            dead_bytes: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            punched_bytes: u64::from_le_bytes(b[40..48].try_into().unwrap()),
            apparent_bytes: u64::from_le_bytes(b[48..56].try_into().unwrap()),
            allocated_bytes: u64::from_le_bytes(b[56..64].try_into().unwrap()),
            created_unix: u64::from_le_bytes(b[64..72].try_into().unwrap()),
            sealed_unix: u64::from_le_bytes(b[72..80].try_into().unwrap()),
        })
    }

    #[inline]
    pub fn reclaimable_bytes(&self) -> u64 {
        self.dead_bytes.saturating_sub(self.punched_bytes)
    }

    pub fn to_summary(&self, vol_id: u64) -> PackSummary {
        PackSummary {
            vol_id,
            sealed: self.sealed,
            live_blobs: self.live_blobs,
            total_blobs: self.total_blobs,
            live_bytes: self.live_bytes,
            dead_bytes: self.dead_bytes,
            punched_bytes: self.punched_bytes,
            reclaimable_bytes: self.reclaimable_bytes(),
            apparent_bytes: self.apparent_bytes,
            allocated_bytes: self.allocated_bytes,
            created_unix: self.created_unix,
            sealed_unix: self.sealed_unix,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Watermark {
    pub active_vol_id: u64,
    pub active_vol_offset: u64,
    pub deletes_log_gen: u64,
    pub deletes_log_offset: u64,
    pub next_seq: u64,
}

impl Watermark {
    pub fn encode(&self) -> [u8; WATERMARK_LEN] {
        let mut b = [0u8; WATERMARK_LEN];
        b[0..8].copy_from_slice(&self.active_vol_id.to_le_bytes());
        b[8..16].copy_from_slice(&self.active_vol_offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.deletes_log_gen.to_le_bytes());
        b[24..32].copy_from_slice(&self.deletes_log_offset.to_le_bytes());
        b[32..40].copy_from_slice(&self.next_seq.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, StorageError> {
        if b.len() != WATERMARK_LEN {
            return Err(StorageError::Db(format!(
                "corrupt Watermark length {}",
                b.len()
            )));
        }
        Ok(Self {
            active_vol_id: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            active_vol_offset: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            deletes_log_gen: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            deletes_log_offset: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            next_seq: u64::from_le_bytes(b[32..40].try_into().unwrap()),
        })
    }
}

pub fn encode_stats(s: &RepoStats) -> [u8; STATS_LEN] {
    let mut b = [0u8; STATS_LEN];
    b[0..8].copy_from_slice(&s.logical_bytes.to_le_bytes());
    b[8..16].copy_from_slice(&s.apparent_bytes.to_le_bytes());
    b[16..24].copy_from_slice(&s.allocated_bytes.to_le_bytes());
    b[24..32].copy_from_slice(&s.dead_bytes.to_le_bytes());
    b[32..40].copy_from_slice(&s.punched_bytes.to_le_bytes());
    b[40..48].copy_from_slice(&s.snapshot_count.to_le_bytes());
    b[48..56].copy_from_slice(&s.deletes_since_compaction.to_le_bytes());
    b[56..64].copy_from_slice(&s.last_modified_unix.to_le_bytes());
    b[64..72].copy_from_slice(&s.last_compaction_unix.to_le_bytes());
    b
}

pub fn decode_stats(b: &[u8], pack_count: u64) -> Result<RepoStats, StorageError> {
    if b.len() != STATS_LEN {
        return Err(StorageError::Db(format!(
            "corrupt RepoStats length {}",
            b.len()
        )));
    }
    Ok(RepoStats {
        initialized: true,
        logical_bytes: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        apparent_bytes: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        allocated_bytes: u64::from_le_bytes(b[16..24].try_into().unwrap()),
        dead_bytes: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        punched_bytes: u64::from_le_bytes(b[32..40].try_into().unwrap()),
        snapshot_count: u64::from_le_bytes(b[40..48].try_into().unwrap()),
        deletes_since_compaction: u64::from_le_bytes(b[48..56].try_into().unwrap()),
        last_modified_unix: u64::from_le_bytes(b[56..64].try_into().unwrap()),
        last_compaction_unix: u64::from_le_bytes(b[64..72].try_into().unwrap()),
        compaction_in_progress: false,
        pack_count,
    })
}

fn db_err(e: impl std::fmt::Display) -> StorageError {
    StorageError::Db(e.to_string())
}

pub fn make_blob_key(kind: ObjectKind, id_len: u8, sha256: &[u8; 32]) -> Vec<u8> {
    if kind == ObjectKind::Config || id_len == 0 {
        vec![kind as u8]
    } else {
        let mut k = Vec::with_capacity(33);
        k.push(kind as u8);
        k.extend_from_slice(sha256);
        k
    }
}

#[derive(Debug)]
pub struct OpenIndexResult {
    pub index: RedbIndex,
    pub watermark: Watermark,
    pub stats: RepoStats,
    pub max_vol_id: u64,
    pub min_retained_delete_seq: u64,
    pub deletes_log_version: DeletesLogVersion,
    pub rebuilt: bool,
    pub caught_up_needles: u64,
    pub caught_up_deletes: u64,
}

#[derive(Debug)]
pub struct RebuildOutcome {
    pub watermark: Watermark,
    pub stats: RepoStats,
    pub max_vol_id: u64,
    pub min_retained_delete_seq: u64,
    pub deletes_log_version: DeletesLogVersion,
}

#[derive(Debug)]
pub struct RedbIndex {
    repo_dir: PathBuf,
    db: RwLock<Option<Database>>,
}

pub(crate) type BatchLookupState = (HashMap<Vec<u8>, BlobLocation>, HashMap<[u8; 32], u64>);

impl RedbIndex {
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    pub fn open_or_rebuild(repo_dir: &Path) -> Result<OpenIndexResult, StorageError> {
        let packs_dir = repo_dir.join("packs");
        if !packs_dir.is_dir() {
            return Err(StorageError::NotFound(format!(
                "repository packs directory missing: {}",
                packs_dir.display()
            )));
        }

        cleanup_tmp_dir(&repo_dir.join("tmp"))?;

        match Self::try_fast_open_and_catch_up(repo_dir) {
            Ok(Some(res)) => Ok(res),
            Ok(None) => {
                let had_existing_state = repo_dir.join("index.redb").exists()
                    || !list_disk_packs(&packs_dir).unwrap_or_default().is_empty();
                if had_existing_state {
                    crate::telemetry::record_reindex("auto");
                }
                Self::full_rebuild_new(repo_dir, true)
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo_dir.display(),
                    error = %err,
                    "index.redb fast open/catch-up failed; rebuilding disposable index from pack files"
                );
                crate::telemetry::record_reindex("auto");
                Self::full_rebuild_new(repo_dir, true)
            }
        }
    }

    fn try_fast_open_and_catch_up(
        repo_dir: &Path,
    ) -> Result<Option<OpenIndexResult>, StorageError> {
        let db_path = repo_dir.join("index.redb");
        if !db_path.is_file() {
            return Ok(None);
        }

        let db = Database::open(&db_path).map_err(db_err)?;
        let (watermark, min_retained_delete_seq, mut stats, mut packs_map) = {
            let rtx = db.begin_read().map_err(db_err)?;
            let meta = rtx.open_table(META_TABLE).map_err(db_err)?;
            let sv_guard = meta
                .get(META_SCHEMA_VERSION)
                .map_err(db_err)?
                .ok_or_else(|| StorageError::Db("missing schema_version".to_string()))?;
            let sv_bytes = sv_guard.value();
            if sv_bytes.len() != 4
                || u32::from_le_bytes(sv_bytes.try_into().unwrap()) != INDEX_SCHEMA_VERSION
            {
                return Ok(None);
            }

            let wm_guard = meta
                .get(META_WATERMARK)
                .map_err(db_err)?
                .ok_or_else(|| StorageError::Db("missing watermark".to_string()))?;
            let watermark = Watermark::decode(wm_guard.value())?;
            let min_retained_delete_seq = read_min_retained_delete_seq_in_txn(&meta)?;

            // Verify seq_origins table exists for schema v3.
            let _origins_tbl = rtx.open_table(SEQ_ORIGINS_TABLE).map_err(db_err)?;

            let packs_tbl = rtx.open_table(PACKS_TABLE).map_err(db_err)?;
            let mut packs_map = BTreeMap::new();
            for item in packs_tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                packs_map.insert(k.value(), PackRecord::decode(v.value())?);
            }

            let stats_guard = meta
                .get(META_STATS)
                .map_err(db_err)?
                .ok_or_else(|| StorageError::Db("missing stats".to_string()))?;
            let stats = decode_stats(stats_guard.value(), packs_map.len() as u64)?;
            (watermark, min_retained_delete_seq, stats, packs_map)
        };

        // Check deletes.log matches watermark generation, retention floor, and size.
        let deletes_path = repo_dir.join("deletes.log");
        if !deletes_path.is_file() {
            return Ok(None);
        }
        let mut del_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&deletes_path)?;
        let del_len = del_file.metadata()?.len();
        if del_len < watermark.deletes_log_offset {
            return Ok(None);
        }
        let del_hdr = read_deletes_log_header(&mut del_file)?;
        if del_len < del_hdr.version.header_len()
            || del_hdr.log_gen != watermark.deletes_log_gen
            || del_hdr.min_retained_delete_seq != min_retained_delete_seq
        {
            return Ok(None);
        }

        // Compare on-disk pack files with PACKS_TABLE.
        let packs_dir = repo_dir.join("packs");
        let disk_packs = list_disk_packs(&packs_dir)?;
        for (&vid, prec) in &packs_map {
            let Some(&disk_len) = disk_packs.get(&vid) else {
                return Ok(None);
            };
            if prec.sealed {
                if prec.apparent_bytes > 0 && disk_len != prec.apparent_bytes {
                    return Ok(None);
                }
            } else {
                let exp = expected_unsealed_offset(vid, prec, &watermark);
                if disk_len < exp {
                    return Ok(None);
                }
            }
        }
        if watermark.active_vol_id != 0 {
            let Some(&active_len) = disk_packs.get(&watermark.active_vol_id) else {
                return Ok(None);
            };
            if active_len < watermark.active_vol_offset {
                return Ok(None);
            }
            if packs_map
                .get(&watermark.active_vol_id)
                .is_some_and(|p| p.sealed)
                && active_len != watermark.active_vol_offset
            {
                return Ok(None);
            }
        }

        // Fast return when nothing appended beyond watermark and at most one unsealed v2 pack exists.
        let has_new_packs = disk_packs
            .keys()
            .any(|&v| v > 0 && !packs_map.contains_key(&v));
        let unsealed_in_map: Vec<u64> = packs_map
            .iter()
            .filter_map(|(&vid, prec)| (!prec.sealed).then_some(vid))
            .collect();
        let any_unsealed_grew = unsealed_in_map.iter().any(|&vid| {
            let prec = &packs_map[&vid];
            let exp = expected_unsealed_offset(vid, prec, &watermark);
            disk_packs.get(&vid).is_some_and(|&len| len > exp)
        });
        let any_unsealed_v1 = unsealed_in_map
            .iter()
            .any(|&vid| packs_map[&vid].pack_version == PackVersion::V1);
        let multiple_unsealed = unsealed_in_map.len() > 1;
        let watermark_missing_active =
            watermark.active_vol_id == 0 && !unsealed_in_map.is_empty();
        let deletes_grew = del_len > watermark.deletes_log_offset;

        if !has_new_packs
            && !any_unsealed_grew
            && !any_unsealed_v1
            && !deletes_grew
            && !multiple_unsealed
            && !watermark_missing_active
        {
            let max_vol_id = disk_packs.keys().next_back().copied().unwrap_or(0);
            return Ok(Some(OpenIndexResult {
                index: Self {
                    repo_dir: repo_dir.to_path_buf(),
                    db: RwLock::new(Some(db)),
                },
                watermark,
                stats,
                max_vol_id,
                min_retained_delete_seq,
                deletes_log_version: del_hdr.version,
                rebuilt: false,
                caught_up_needles: 0,
                caught_up_deletes: 0,
            }));
        }

        // Incremental catch-up past watermark.
        let mut new_phys_deletes: HashSet<(u64, u64)> = HashSet::new();
        let mut new_logical_deletes: Vec<DeleteRecord> = Vec::new();
        let mut new_del_count = 0u64;
        let mut new_watermark = watermark;

        if deletes_grew {
            let scan = scan_deletes_log(
                &mut del_file,
                del_hdr.version,
                watermark.deletes_log_offset,
                del_len,
                |rec| {
                    if rec.vol_id != 0 {
                        new_phys_deletes.insert((rec.vol_id, rec.needle_offset));
                    }
                    if rec.is_logical() {
                        new_logical_deletes.push(rec);
                    }
                    new_del_count += 1;
                    new_watermark.next_seq = new_watermark
                        .next_seq
                        .max(rec.delete_seq.saturating_add(1))
                        .max(rec.target_seq.saturating_add(1));
                },
            )?;
            if scan.truncated_tail {
                del_file.set_len(scan.valid_end_offset)?;
                del_file.sync_data()?;
            }
            new_watermark.deletes_log_offset = scan.valid_end_offset;
        }
        let mut unapplied_phys = new_phys_deletes.clone();
        new_logical_deletes.sort_by_key(|r| r.delete_seq);

        let mut caught_up_needles = 0u64;
        let mut still_unsealed: Vec<(u64, PackVersion, u64)> = Vec::new();
        let mut wtx = db.begin_write().map_err(db_err)?;
        {
            let mut blobs_tbl = wtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let mut packs_tbl = wtx.open_table(PACKS_TABLE).map_err(db_err)?;
            let mut seq_tbl = wtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let mut origins_tbl = wtx.open_table(SEQ_ORIGINS_TABLE).map_err(db_err)?;

            if origins_tbl
                .get(LOCAL_SOURCE_SLOT)
                .map_err(db_err)?
                .is_none()
            {
                origins_tbl
                    .insert(LOCAL_SOURCE_SLOT, LOCAL_NODE_ID.as_slice())
                    .map_err(db_err)?;
            }

            let vols_to_catch_up: Vec<u64> = disk_packs
                .keys()
                .copied()
                .filter(|&v| {
                    v > 0
                        && (!packs_map.contains_key(&v)
                            || packs_map.get(&v).is_some_and(|p| !p.sealed))
                })
                .collect();

            for vid in vols_to_catch_up {
                let pack_path = packs_dir.join(pack_filename(vid));
                let mut pf = OpenOptions::new().read(true).write(true).open(&pack_path)?;
                let mut file_len = pf.metadata()?.len();
                let was_unsealed_in_map = packs_map.get(&vid).is_some_and(|p| !p.sealed);

                let fhdr_version = validate_pack_header_file(&mut pf, file_len, vid)?;
                let start_off = if was_unsealed_in_map {
                    if fhdr_version != packs_map[&vid].pack_version {
                        return Ok(None);
                    }
                    let exp = expected_unsealed_offset(vid, &packs_map[&vid], &watermark);
                    if exp < PACK_FILE_HEADER_LEN as u64 {
                        PACK_FILE_HEADER_LEN as u64
                    } else {
                        exp
                    }
                } else {
                    PACK_FILE_HEADER_LEN as u64
                };

                let mut prec = packs_map.get(&vid).copied().unwrap_or(PackRecord {
                    pack_version: fhdr_version,
                    created_unix: unix_now_secs(),
                    ..Default::default()
                });
                prec.pack_version = fhdr_version;

                let mut discovered: Vec<(u64, ObjectKind, u8, u64, u64, [u8; 32], [u8; 16])> =
                    Vec::new();
                let mut is_now_sealed = false;

                if !was_unsealed_in_map
                    && let Ok(_footer) =
                        stream_sealed_pack_toc(&mut pf, file_len, Some(vid), |entry| {
                            discovered.push((
                                entry.needle_offset,
                                entry.kind,
                                entry.id_len,
                                entry.payload_len,
                                entry.seq,
                                entry.sha256,
                                entry.source_node_id,
                            ));
                            Ok(())
                        })
                {
                    is_now_sealed = true;
                } else {
                    let scan =
                        scan_pack_needles(&mut pf, fhdr_version, start_off, file_len, |off, nh| {
                            discovered.push((
                                off,
                                nh.kind,
                                nh.id_len,
                                nh.payload_len,
                                nh.seq,
                                nh.sha256,
                                nh.source_node_id,
                            ));
                        })?;
                    if scan.saw_toc_marker {
                        if stream_sealed_pack_toc(&mut pf, file_len, Some(vid), |_| Ok(())).is_ok()
                        {
                            is_now_sealed = true;
                        } else {
                            pf.set_len(scan.valid_end_offset)?;
                            pf.sync_data()?;
                            file_len = scan.valid_end_offset;
                        }
                    } else if scan.truncated_tail {
                        pf.set_len(scan.valid_end_offset)?;
                        pf.sync_data()?;
                        file_len = scan.valid_end_offset;
                    }
                    if !is_now_sealed {
                        still_unsealed.push((vid, fhdr_version, file_len));
                    }
                }

                if is_now_sealed {
                    prec.sealed = true;
                    if prec.sealed_unix == 0 {
                        prec.sealed_unix = unix_now_secs();
                    }
                }

                for (off, kind, id_len, payload_len, seq, sha256, source_node_id) in discovered {
                    caught_up_needles += 1;
                    new_watermark.next_seq = new_watermark.next_seq.max(seq.saturating_add(1));
                    prec.total_blobs += 1;

                    if new_phys_deletes.contains(&(vid, off)) {
                        unapplied_phys.remove(&(vid, off));
                        prec.dead_bytes += payload_len;
                        stats.deletes_since_compaction += 1;
                        continue;
                    }

                    let key = make_blob_key(kind, id_len, &sha256);
                    let existing = blobs_tbl
                        .get(key.as_slice())
                        .map_err(db_err)?
                        .map(|g| BlobLocation::decode(g.value()))
                        .transpose()?;

                    if let Some(prev) = existing {
                        if seq >= prev.seq {
                            if prev.vol_id == vid {
                                prec.live_blobs = prec.live_blobs.saturating_sub(1);
                                prec.live_bytes = prec.live_bytes.saturating_sub(prev.payload_len);
                                prec.dead_bytes += prev.payload_len;
                            } else if let Some(prev_pack) = packs_map.get_mut(&prev.vol_id) {
                                prev_pack.live_blobs = prev_pack.live_blobs.saturating_sub(1);
                                prev_pack.live_bytes =
                                    prev_pack.live_bytes.saturating_sub(prev.payload_len);
                                prev_pack.dead_bytes += prev.payload_len;
                            }
                            let loc = BlobLocation {
                                vol_id: vid,
                                needle_offset: off,
                                payload_len,
                                seq,
                                pack_version: fhdr_version,
                            };
                            blobs_tbl
                                .insert(key.as_slice(), loc.encode().as_slice())
                                .map_err(db_err)?;
                            seq_tbl.remove(prev.seq).map_err(db_err)?;
                            let seq_sha = (id_len == 32).then_some(sha256);
                            let source_slot = intern_seq_origin(
                                &mut origins_tbl,
                                &seq_tbl,
                                WriteSource::from_node_id(source_node_id),
                            )?;
                            seq_tbl
                                .insert(
                                    seq,
                                    encode_seq_value(SeqEntryOp::Put, source_slot, kind, seq_sha)
                                        .as_slice(),
                                )
                                .map_err(db_err)?;
                            prec.live_blobs += 1;
                            prec.live_bytes += payload_len;
                            stats.last_modified_unix = stats.last_modified_unix.max(unix_now_secs());
                        } else {
                            prec.dead_bytes += payload_len;
                        }
                    } else {
                        let loc = BlobLocation {
                            vol_id: vid,
                            needle_offset: off,
                            payload_len,
                            seq,
                            pack_version: fhdr_version,
                        };
                        blobs_tbl
                            .insert(key.as_slice(), loc.encode().as_slice())
                            .map_err(db_err)?;
                        let seq_sha = (id_len == 32).then_some(sha256);
                        let source_slot = intern_seq_origin(
                            &mut origins_tbl,
                            &seq_tbl,
                            WriteSource::from_node_id(source_node_id),
                        )?;
                        seq_tbl
                            .insert(
                                seq,
                                encode_seq_value(SeqEntryOp::Put, source_slot, kind, seq_sha)
                                    .as_slice(),
                            )
                            .map_err(db_err)?;
                        prec.live_blobs += 1;
                        prec.live_bytes += payload_len;
                        if kind == ObjectKind::Snapshots {
                            stats.snapshot_count += 1;
                        }
                        stats.last_modified_unix = stats.last_modified_unix.max(unix_now_secs());
                    }
                }

                let meta = pf.metadata()?;
                prec.apparent_bytes = meta.len();
                prec.allocated_bytes = file_allocated_bytes(&meta);
                prec.punched_bytes = prec.punched_bytes.max(
                    prec.dead_bytes
                        .min(prec.apparent_bytes.saturating_sub(prec.allocated_bytes)),
                );
                packs_map.insert(vid, prec);
            }

            // Apply logical deletes (MRDEL002): remove pre-watermark target if still live, and
            // ALWAYS record the retained SeqEntryOp::Delete (even if written & deleted in the
            // same catch-up window!).
            for rec in new_logical_deletes {
                let Some(kind) = rec.kind else {
                    continue;
                };
                if rec.vol_id != 0 && unapplied_phys.remove(&(rec.vol_id, rec.needle_offset)) {
                    let key = make_blob_key(kind, rec.id_len, &rec.sha256);
                    let cur = blobs_tbl
                        .get(key.as_slice())
                        .map_err(db_err)?
                        .map(|g| BlobLocation::decode(g.value()))
                        .transpose()?;
                    if let Some(loc) = cur
                        && loc.vol_id == rec.vol_id
                        && loc.needle_offset == rec.needle_offset
                    {
                        blobs_tbl.remove(key.as_slice()).map_err(db_err)?;
                        seq_tbl.remove(loc.seq).map_err(db_err)?;
                        if let Some(prec) = packs_map.get_mut(&rec.vol_id) {
                            prec.live_blobs = prec.live_blobs.saturating_sub(1);
                            prec.live_bytes = prec.live_bytes.saturating_sub(loc.payload_len);
                            prec.dead_bytes += loc.payload_len;
                            let pack_path = packs_dir.join(pack_filename(rec.vol_id));
                            if let Ok(meta) = fs::metadata(&pack_path) {
                                prec.apparent_bytes = meta.len();
                                prec.allocated_bytes = file_allocated_bytes(&meta);
                                prec.punched_bytes = prec.punched_bytes.max(
                                    prec.dead_bytes.min(
                                        prec.apparent_bytes.saturating_sub(prec.allocated_bytes),
                                    ),
                                );
                            }
                        }
                        if kind == ObjectKind::Snapshots {
                            stats.snapshot_count = stats.snapshot_count.saturating_sub(1);
                        }
                        stats.deletes_since_compaction += 1;
                    }
                }
                if rec.delete_seq > min_retained_delete_seq {
                    let seq_sha = (kind != ObjectKind::Config).then_some(rec.sha256);
                    let source_slot = intern_seq_origin(
                        &mut origins_tbl,
                        &seq_tbl,
                        WriteSource::from_node_id(rec.source_node_id),
                    )?;
                    seq_tbl
                        .insert(
                            rec.delete_seq,
                            encode_seq_value(SeqEntryOp::Delete, source_slot, kind, seq_sha)
                                .as_slice(),
                        )
                        .map_err(db_err)?;
                }
            }

            // Apply remaining physical-only tombstones targeting pre-watermark needles.
            for (vid, needle_off) in unapplied_phys {
                let pack_path = packs_dir.join(pack_filename(vid));
                let Ok(mut pf) = File::open(&pack_path) else {
                    continue;
                };
                let pack_version = if let Some(p) = packs_map.get(&vid) {
                    p.pack_version
                } else {
                    let Ok(len) = pf.metadata().map(|m| m.len()) else {
                        continue;
                    };
                    let Ok(ver) = validate_pack_header_file(&mut pf, len, vid) else {
                        continue;
                    };
                    ver
                };
                let hdr_len = pack_version.needle_header_len() as usize;
                if pf.seek(SeekFrom::Start(needle_off)).is_err() {
                    continue;
                }
                let mut hbuf = [0u8; NEEDLE_HEADER_LEN_V2];
                if pf.read_exact(&mut hbuf[..hdr_len]).is_err() {
                    continue;
                }
                let Ok(nh) = NeedleHeader::decode_versioned(pack_version, &hbuf[..hdr_len]) else {
                    continue;
                };
                let key = make_blob_key(nh.kind, nh.id_len, &nh.sha256);
                let cur = blobs_tbl
                    .get(key.as_slice())
                    .map_err(db_err)?
                    .map(|g| BlobLocation::decode(g.value()))
                    .transpose()?;
                if let Some(loc) = cur
                    && loc.vol_id == vid
                    && loc.needle_offset == needle_off
                {
                    blobs_tbl.remove(key.as_slice()).map_err(db_err)?;
                    seq_tbl.remove(loc.seq).map_err(db_err)?;
                    if let Some(prec) = packs_map.get_mut(&vid) {
                        prec.live_blobs = prec.live_blobs.saturating_sub(1);
                        prec.live_bytes = prec.live_bytes.saturating_sub(loc.payload_len);
                        prec.dead_bytes += loc.payload_len;
                        if let Ok(meta) = pf.metadata() {
                            prec.apparent_bytes = meta.len();
                            prec.allocated_bytes = file_allocated_bytes(&meta);
                            prec.punched_bytes = prec.punched_bytes.max(
                                prec.dead_bytes
                                    .min(prec.apparent_bytes.saturating_sub(prec.allocated_bytes)),
                            );
                        }
                    }
                    if nh.kind == ObjectKind::Snapshots {
                        stats.snapshot_count = stats.snapshot_count.saturating_sub(1);
                    }
                    stats.deletes_since_compaction += 1;
                }
            }

            // Seal all non-final unsealed packs, AND any final unsealed MRPK0001 pack so write
            // lanes always open fresh MRPK0002 segments.
            let seal_count = if still_unsealed
                .last()
                .is_some_and(|&(_, v, _)| v == PackVersion::V1)
            {
                still_unsealed.len()
            } else {
                still_unsealed.len().saturating_sub(1)
            };
            if seal_count > 0 {
                for &(vid, pack_version, data_end) in &still_unsealed[..seal_count] {
                    let pack_path = packs_dir.join(pack_filename(vid));
                    let mut pf = OpenOptions::new().read(true).write(true).open(&pack_path)?;
                    let mut entries = Vec::new();
                    scan_pack_needles(
                        &mut pf,
                        pack_version,
                        PACK_FILE_HEADER_LEN as u64,
                        data_end,
                        |off, nh| {
                            entries.push(TocEntry {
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
                    pf.seek(SeekFrom::Start(data_end))?;
                    write_pack_toc_and_footer_versioned(&pf, pack_version, data_end, entries)?;
                    pf.sync_data()?;
                    let meta = pf.metadata()?;
                    if let Some(prec) = packs_map.get_mut(&vid) {
                        prec.sealed = true;
                        if prec.sealed_unix == 0 {
                            prec.sealed_unix = unix_now_secs();
                        }
                        prec.apparent_bytes = meta.len();
                        prec.allocated_bytes = file_allocated_bytes(&meta);
                        prec.punched_bytes = prec.punched_bytes.max(
                            prec.dead_bytes
                                .min(prec.apparent_bytes.saturating_sub(prec.allocated_bytes)),
                        );
                    }
                }
                sync_dir(&packs_dir)?;
            }
            if seal_count < still_unsealed.len() {
                let &(active_vid, _ver, active_off) = still_unsealed.last().unwrap();
                new_watermark.active_vol_id = active_vid;
                new_watermark.active_vol_offset = active_off;
            } else {
                new_watermark.active_vol_id = 0;
                new_watermark.active_vol_offset = 0;
            }

            recompute_stats_from_packs(&mut stats, &packs_map);

            for (&vid, prec) in &packs_map {
                packs_tbl
                    .insert(vid, prec.encode().as_slice())
                    .map_err(db_err)?;
            }
            drop(origins_tbl);
            drop(seq_tbl);
            drop(blobs_tbl);
            drop(packs_tbl);

            let mut meta_tbl = wtx.open_table(META_TABLE).map_err(db_err)?;
            meta_tbl
                .insert(META_WATERMARK, new_watermark.encode().as_slice())
                .map_err(db_err)?;
            meta_tbl
                .insert(META_STATS, encode_stats(&stats).as_slice())
                .map_err(db_err)?;
        }
        wtx.set_durability(Durability::Immediate);
        wtx.commit().map_err(db_err)?;

        let max_vol_id = disk_packs.keys().next_back().copied().unwrap_or(0);
        Ok(Some(OpenIndexResult {
            index: Self {
                repo_dir: repo_dir.to_path_buf(),
                db: RwLock::new(Some(db)),
            },
            watermark: new_watermark,
            stats,
            max_vol_id,
            min_retained_delete_seq,
            deletes_log_version: del_hdr.version,
            rebuilt: false,
            caught_up_needles,
            caught_up_deletes: new_del_count,
        }))
    }

    pub fn full_rebuild_new(repo_dir: &Path, preserve_locks: bool) -> Result<OpenIndexResult, StorageError> {
        let packs_dir = repo_dir.join("packs");
        if !packs_dir.is_dir() {
            return Err(StorageError::NotFound(format!(
                "repository packs directory missing: {}",
                packs_dir.display()
            )));
        }
        cleanup_tmp_dir(&repo_dir.join("tmp"))?;
        let mut idx = Self {
            repo_dir: repo_dir.to_path_buf(),
            db: RwLock::new(None),
        };
        let outcome = idx.rebuild_in_place(preserve_locks)?;
        Ok(OpenIndexResult {
            index: idx,
            watermark: outcome.watermark,
            stats: outcome.stats,
            max_vol_id: outcome.max_vol_id,
            min_retained_delete_seq: outcome.min_retained_delete_seq,
            deletes_log_version: outcome.deletes_log_version,
            rebuilt: true,
            caught_up_needles: 0,
            caught_up_deletes: 0,
        })
    }

    /// Rebuilds `index.redb` cleanly from `packs/*.mrpk` and `deletes.log`, preserving live
    /// locks if readable, and swaps the new `Database` handle in place.
    pub fn rebuild_in_place(&mut self, preserve_locks: bool) -> Result<RebuildOutcome, StorageError> {
        let mut guard = self.db.write();
        // Read locks while existing DB is open (if readable) before dropping it to free flock.
        let preserved_locks = if preserve_locks {
            if let Some(existing_db) = guard.as_ref() {
                snapshot_locks_from_db(existing_db).unwrap_or_default()
            } else {
                try_snapshot_locks_from_path(&self.repo_dir.join("index.redb"))
            }
        } else {
            Vec::new()
        };
        // Drop old handle first so any redb file lock is released.
        *guard = None;

        let outcome_and_db = rebuild_db_files(&self.repo_dir, preserved_locks)?;
        *guard = Some(outcome_and_db.0);
        Ok(outcome_and_db.1)
    }

    /// Exclusive rebuild callable through `&self` via internal `RwLock`.
    pub fn rebuild_exclusive(&self, preserve_locks: bool) -> Result<RebuildOutcome, StorageError> {
        let mut guard = self.db.write();
        let preserved_locks = if preserve_locks {
            if let Some(existing_db) = guard.as_ref() {
                snapshot_locks_from_db(existing_db).unwrap_or_default()
            } else {
                try_snapshot_locks_from_path(&self.repo_dir.join("index.redb"))
            }
        } else {
            Vec::new()
        };
        *guard = None;
        let (new_db, outcome) = rebuild_db_files(&self.repo_dir, preserved_locks)?;
        *guard = Some(new_db);
        Ok(outcome)
    }

    pub fn close(&self) {
        let mut guard = self.db.write();
        if let Some(db) = guard.take()
            && let Ok(wtx) = db.begin_write()
        {
            let mut wtx = wtx;
            wtx.set_durability(Durability::Immediate);
            let _ = wtx.commit();
        }
    }

    /// Drops the underlying `redb::Database` handle without performing an extra durable write
    /// transaction (for callers that already flushed or only opened read-only stats).
    pub fn close_without_flush(&self) {
        let _ = self.db.write().take();
    }

    pub fn with_read_db<T>(&self, f: impl FnOnce(&Database) -> Result<T, StorageError>) -> Result<T, StorageError> {
        let guard = self.db.read();
        let db = guard
            .as_ref()
            .ok_or_else(|| StorageError::Db("index database is closed".to_string()))?;
        f(db)
    }

    pub fn with_write_db<T>(&self, f: impl FnOnce(&Database) -> Result<T, StorageError>) -> Result<T, StorageError> {
        let guard = self.db.read();
        let db = guard
            .as_ref()
            .ok_or_else(|| StorageError::Db("index database is closed".to_string()))?;
        f(db)
    }

    pub(crate) fn lookup_batch_state(
        &self,
        blob_keys: &[Vec<u8>],
        lock_ids: &[[u8; 32]],
    ) -> Result<BatchLookupState, StorageError> {
        if blob_keys.is_empty() && lock_ids.is_empty() {
            return Ok((HashMap::new(), HashMap::new()));
        }
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let mut blobs_out = HashMap::with_capacity(blob_keys.len());
            if !blob_keys.is_empty() {
                let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
                for key in blob_keys {
                    if blobs_out.contains_key(key) {
                        continue;
                    }
                    if let Some(val) = blobs_tbl.get(key.as_slice()).map_err(db_err)? {
                        blobs_out.insert(key.clone(), BlobLocation::decode(val.value())?);
                    }
                }
            }
            let mut locks_out = HashMap::with_capacity(lock_ids.len());
            if !lock_ids.is_empty() {
                let locks_tbl = rtx.open_table(LOCKS_TABLE).map_err(db_err)?;
                for id in lock_ids {
                    if locks_out.contains_key(id) {
                        continue;
                    }
                    if let Some(val) = locks_tbl.get(id.as_slice()).map_err(db_err)? {
                        locks_out.insert(*id, val.value().len() as u64);
                    }
                }
            }
            Ok((blobs_out, locks_out))
        })
    }

    pub fn get_blob(&self, id: &ObjectId) -> Result<Option<BlobLocation>, StorageError> {
        let key = id.to_db_key();
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let Some(val) = tbl.get(key.as_slice()).map_err(db_err)? else {
                return Ok(None);
            };
            Ok(Some(BlobLocation::decode(val.value())?))
        })
    }

    pub fn list_blobs(&self, kind: ObjectKind) -> Result<Vec<BlobEntry>, StorageError> {
        if kind == ObjectKind::Locks {
            return self.list_locks();
        }
        let prefix = [kind as u8];
        let upper = [(kind as u8).saturating_add(1)];
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let mut out = Vec::new();
            for item in tbl
                .range::<&[u8]>(prefix.as_slice()..upper.as_slice())
                .map_err(db_err)?
            {
                let (k, v) = item.map_err(db_err)?;
                let k_bytes = k.value();
                if k_bytes.is_empty() || k_bytes[0] != prefix[0] {
                    continue;
                }
                let loc = BlobLocation::decode(v.value())?;
                let name = if k_bytes.len() == 1 {
                    "config".to_string()
                } else {
                    hex::encode(&k_bytes[1..])
                };
                out.push(BlobEntry {
                    name,
                    size: loc.payload_len,
                });
            }
            Ok(out)
        })
    }

    pub fn list_all_blobs(&self) -> Result<Vec<(ObjectKind, Option<[u8; 32]>, BlobLocation)>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let mut out = Vec::new();
            for item in tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                let kb = k.value();
                if kb.is_empty() {
                    continue;
                }
                let kind = ObjectKind::from_u8(kb[0]).ok_or_else(|| {
                    StorageError::Db(format!("unknown kind {} in blobs table", kb[0]))
                })?;
                let digest = if kb.len() == 33 {
                    let mut d = [0u8; 32];
                    d.copy_from_slice(&kb[1..]);
                    Some(d)
                } else {
                    None
                };
                out.push((kind, digest, BlobLocation::decode(v.value())?));
            }
            Ok(out)
        })
    }

    pub fn list_blobs_in_pack(
        &self,
        vol_id: u64,
    ) -> Result<Vec<(ObjectKind, Option<[u8; 32]>, BlobLocation)>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let mut out = Vec::new();
            for item in tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                let loc = BlobLocation::decode(v.value())?;
                if loc.vol_id != vol_id {
                    continue;
                }
                let kb = k.value();
                if kb.is_empty() {
                    continue;
                }
                let kind = ObjectKind::from_u8(kb[0]).ok_or_else(|| {
                    StorageError::Db(format!("unknown kind {} in blobs table", kb[0]))
                })?;
                let digest = if kb.len() == 33 {
                    let mut d = [0u8; 32];
                    d.copy_from_slice(&kb[1..]);
                    Some(d)
                } else {
                    None
                };
                out.push((kind, digest, loc));
            }
            out.sort_by_key(|(_, _, loc)| loc.needle_offset);
            Ok(out)
        })
    }

    pub fn get_pack(&self, vol_id: u64) -> Result<Option<PackRecord>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(PACKS_TABLE).map_err(db_err)?;
            let Some(v) = tbl.get(vol_id).map_err(db_err)? else {
                return Ok(None);
            };
            Ok(Some(PackRecord::decode(v.value())?))
        })
    }

    pub fn get_watermark(&self) -> Result<Watermark, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(META_TABLE).map_err(db_err)?;
            let Some(v) = tbl.get(META_WATERMARK).map_err(db_err)? else {
                return Ok(Watermark::default());
            };
            Watermark::decode(v.value())
        })
    }

    pub fn list_packs(&self) -> Result<Vec<PackSummary>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(PACKS_TABLE).map_err(db_err)?;
            let mut out = Vec::new();
            for item in tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                let prec = PackRecord::decode(v.value())?;
                out.push(prec.to_summary(k.value()));
            }
            Ok(out)
        })
    }

    pub fn get_lock(&self, sha256: &[u8; 32]) -> Result<Option<Vec<u8>>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(LOCKS_TABLE).map_err(db_err)?;
            Ok(tbl.get(sha256.as_slice()).map_err(db_err)?.map(|v| v.value().to_vec()))
        })
    }

    pub fn get_lock_size(&self, sha256: &[u8; 32]) -> Result<Option<u64>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(LOCKS_TABLE).map_err(db_err)?;
            Ok(tbl
                .get(sha256.as_slice())
                .map_err(db_err)?
                .map(|v| v.value().len() as u64))
        })
    }

    pub fn list_locks(&self) -> Result<Vec<BlobEntry>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(LOCKS_TABLE).map_err(db_err)?;
            let mut out = Vec::new();
            for item in tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                out.push(BlobEntry {
                    name: hex::encode(k.value()),
                    size: v.value().len() as u64,
                });
            }
            Ok(out)
        })
    }

    pub fn list_all_locks(&self) -> Result<Vec<([u8; 32], Vec<u8>)>, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let tbl = rtx.open_table(LOCKS_TABLE).map_err(db_err)?;
            let mut out = Vec::new();
            for item in tbl.iter().map_err(db_err)? {
                let (k, v) = item.map_err(db_err)?;
                if k.value().len() == 32 {
                    let mut id = [0u8; 32];
                    id.copy_from_slice(k.value());
                    out.push((id, v.value().to_vec()));
                }
            }
            Ok(out)
        })
    }

    /// Returns the highest sequence number currently allocated in the repository (`next_seq - 1`).
    pub fn max_seq(&self) -> Result<u64, StorageError> {
        Ok(self.get_watermark()?.next_seq.saturating_sub(1))
    }

    /// Returns the persisted `min_retained_delete_seq` retention floor from `meta`.
    pub fn min_retained_delete_seq(&self) -> u64 {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let meta_tbl = rtx.open_table(META_TABLE).map_err(db_err)?;
            read_min_retained_delete_seq_in_txn(&meta_tbl)
        })
        .unwrap_or(0)
    }

    /// Returns the highest sequence number written with [`WriteSource::Local`] (either a live
    /// `Put` in `blobs` or a retained local `Delete`).
    pub fn max_local_seq(&self) -> Result<u64, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let seq_tbl = rtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            compute_max_local_seq_in_txn(&seq_tbl, &blobs_tbl)
        })
    }

    /// Lists ordered local sequence entries (live `Put`s and retained `Delete`s) strictly after
    /// `after_seq`, returning `(peer_max_local_seq, entries, has_more)` in one consistent read txn.
    pub fn list_local_seq_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<(u64, Vec<SeqEntry>, bool), StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let seq_tbl = rtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let peer_max_local_seq = compute_max_local_seq_in_txn(&seq_tbl, &blobs_tbl)?;

            if limit == 0 || after_seq == u64::MAX {
                return Ok((peer_max_local_seq, Vec::new(), false));
            }

            let start = after_seq.saturating_add(1);
            let mut out = Vec::new();
            let mut has_more = false;
            for item in seq_tbl.range(start..).map_err(db_err)? {
                let (seq_k, val_g) = item.map_err(db_err)?;
                let seq = seq_k.value();
                let (op, source_slot, kind, sha256) = decode_seq_value(val_g.value())?;
                if source_slot != LOCAL_SOURCE_SLOT {
                    continue;
                }
                let payload_len = match op {
                    SeqEntryOp::Delete => 0,
                    SeqEntryOp::Put => {
                        let blob_key = make_blob_key(
                            kind,
                            if sha256.is_some() { 32 } else { 0 },
                            &sha256.unwrap_or([0u8; 32]),
                        );
                        let Some(loc_g) = blobs_tbl.get(blob_key.as_slice()).map_err(db_err)? else {
                            continue;
                        };
                        let loc = BlobLocation::decode(loc_g.value())?;
                        if loc.seq != seq {
                            continue;
                        }
                        loc.payload_len
                    }
                };
                if out.len() >= limit {
                    has_more = true;
                    break;
                }
                out.push(SeqEntry {
                    seq,
                    op,
                    source: WriteSource::Local,
                    kind,
                    sha256,
                    payload_len,
                });
            }
            Ok((peer_max_local_seq, out, has_more))
        })
    }

    /// Lists ordered `Put` and retained `Delete` sequence entries strictly after `after_seq` for
    /// replication peer `requester_node_id`, excluding entries originated by that exact peer
    /// (`LOCAL_SOURCE_SLOT` always matches all requesters).
    ///
    /// Returns `(max_seq, min_retained_delete_seq, entries, has_more)` in one consistent read txn.
    pub fn list_seq_since_for_peer(
        &self,
        requester_node_id: Option<[u8; 16]>,
        after_seq: u64,
        limit: usize,
    ) -> Result<(u64, u64, Vec<SeqEntry>, bool), StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let meta_tbl = rtx.open_table(META_TABLE).map_err(db_err)?;
            let wm_guard = meta_tbl
                .get(META_WATERMARK)
                .map_err(db_err)?
                .ok_or_else(|| StorageError::Db("missing watermark in index.redb".to_string()))?;
            let wm = Watermark::decode(wm_guard.value())?;
            let max_seq = wm.next_seq.saturating_sub(1);
            let min_retained_delete_seq = read_min_retained_delete_seq_in_txn(&meta_tbl)?;

            if limit == 0 || after_seq == u64::MAX {
                return Ok((max_seq, min_retained_delete_seq, Vec::new(), false));
            }

            let origins_tbl = rtx.open_table(SEQ_ORIGINS_TABLE).map_err(db_err)?;
            let origins = load_origins_map(&origins_tbl)?;
            let seq_tbl = rtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;

            let start = after_seq.saturating_add(1);
            let mut out = Vec::new();
            let mut has_more = false;
            for item in seq_tbl.range(start..).map_err(db_err)? {
                let (seq_k, val_g) = item.map_err(db_err)?;
                let seq = seq_k.value();
                let (op, source_slot, kind, sha256) = decode_seq_value(val_g.value())?;
                let node_id = *origins.get(&source_slot).ok_or_else(|| {
                    StorageError::Db(format!("missing seq_origins slot {source_slot}"))
                })?;
                if source_slot != LOCAL_SOURCE_SLOT
                    && requester_node_id == Some(node_id)
                {
                    continue;
                }
                let payload_len = match op {
                    SeqEntryOp::Delete => 0,
                    SeqEntryOp::Put => {
                        let blob_key = make_blob_key(
                            kind,
                            if sha256.is_some() { 32 } else { 0 },
                            &sha256.unwrap_or([0u8; 32]),
                        );
                        let Some(loc_g) = blobs_tbl.get(blob_key.as_slice()).map_err(db_err)? else {
                            continue;
                        };
                        let loc = BlobLocation::decode(loc_g.value())?;
                        if loc.seq != seq {
                            continue;
                        }
                        loc.payload_len
                    }
                };
                if out.len() >= limit {
                    has_more = true;
                    break;
                }
                out.push(SeqEntry {
                    seq,
                    op,
                    source: if source_slot == LOCAL_SOURCE_SLOT {
                        WriteSource::Local
                    } else {
                        WriteSource::Peer(node_id)
                    },
                    kind,
                    sha256,
                    payload_len,
                });
            }
            Ok((max_seq, min_retained_delete_seq, out, has_more))
        })
    }

    /// Lists paginated live `(hex_hash, payload_len)` entries for `kind` sorted by hash key,
    /// returning `(peer_max_local_seq, entries, has_more)` in a single consistent read transaction.
    pub fn list_kind_hashes(
        &self,
        kind: ObjectKind,
        after_hex: Option<&str>,
        limit: usize,
    ) -> Result<KindHashesPage, StorageError> {
        if kind == ObjectKind::Locks {
            return Err(StorageError::InvalidInput(
                "list_kind_hashes does not support locks".to_string(),
            ));
        }
        let after_digest = match after_hex {
            Some(h) if !h.is_empty() => {
                if kind == ObjectKind::Config {
                    None
                } else {
                    Some(
                        super::parse_hex_sha256(h)
                            .map_err(StorageError::InvalidInput)?,
                    )
                }
            }
            _ => None,
        };

        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let seq_tbl = rtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let peer_max_local_seq = compute_max_local_seq_in_txn(&seq_tbl, &blobs_tbl)?;

            if limit == 0 {
                return Ok((peer_max_local_seq, Vec::new(), false));
            }

            if kind == ObjectKind::Config {
                if after_hex.is_some() {
                    return Ok((peer_max_local_seq, Vec::new(), false));
                }
                let key = [ObjectKind::Config as u8];
                if let Some(loc_g) = blobs_tbl.get(key.as_slice()).map_err(db_err)? {
                    let loc = BlobLocation::decode(loc_g.value())?;
                    return Ok((
                        peer_max_local_seq,
                        vec![(String::new(), loc.payload_len)],
                        false,
                    ));
                }
                return Ok((peer_max_local_seq, Vec::new(), false));
            }

            let mut start = Vec::with_capacity(33);
            start.push(kind as u8);
            if let Some(ref dig) = after_digest {
                start.extend_from_slice(dig);
            }
            let upper = [(kind as u8).saturating_add(1)];

            let mut out = Vec::new();
            let mut has_more = false;
            for item in blobs_tbl
                .range::<&[u8]>(start.as_slice()..upper.as_slice())
                .map_err(db_err)?
            {
                let (k, v) = item.map_err(db_err)?;
                let kb = k.value();
                if kb.is_empty() || kb[0] != kind as u8 {
                    continue;
                }
                if kb.len() != 33 {
                    continue;
                }
                if let Some(ref dig) = after_digest
                    && &kb[1..] == dig.as_slice()
                {
                    continue;
                }
                if out.len() >= limit {
                    has_more = true;
                    break;
                }
                let loc = BlobLocation::decode(v.value())?;
                out.push((hex::encode(&kb[1..]), loc.payload_len));
            }
            Ok((peer_max_local_seq, out, has_more))
        })
    }

    /// Lists ordered sequence entries (`Put` + retained `Delete`) strictly after `after_seq`,
    /// skipping peer-origin writes when `local_only` is true.
    pub fn list_seq_since(
        &self,
        after_seq: u64,
        limit: usize,
        local_only: bool,
    ) -> Result<(u64, Vec<SeqEntry>), StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let meta_tbl = rtx.open_table(META_TABLE).map_err(db_err)?;
            let wm_guard = meta_tbl
                .get(META_WATERMARK)
                .map_err(db_err)?
                .ok_or_else(|| StorageError::Db("missing watermark in index.redb".to_string()))?;
            let wm = Watermark::decode(wm_guard.value())?;
            let max_seq = wm.next_seq.saturating_sub(1);

            if limit == 0 || after_seq == u64::MAX {
                return Ok((max_seq, Vec::new()));
            }

            let origins_tbl = rtx.open_table(SEQ_ORIGINS_TABLE).map_err(db_err)?;
            let origins = load_origins_map(&origins_tbl)?;
            let seq_tbl = rtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let start = after_seq.saturating_add(1);
            let mut out = Vec::new();
            for item in seq_tbl.range(start..).map_err(db_err)? {
                let (seq_k, val_g) = item.map_err(db_err)?;
                let seq = seq_k.value();
                let (op, source_slot, kind, sha256) = decode_seq_value(val_g.value())?;
                if local_only && source_slot != LOCAL_SOURCE_SLOT {
                    continue;
                }
                let node_id = *origins.get(&source_slot).ok_or_else(|| {
                    StorageError::Db(format!("missing seq_origins slot {source_slot}"))
                })?;
                let payload_len = match op {
                    SeqEntryOp::Delete => 0,
                    SeqEntryOp::Put => {
                        let blob_key = make_blob_key(
                            kind,
                            if sha256.is_some() { 32 } else { 0 },
                            &sha256.unwrap_or([0u8; 32]),
                        );
                        let Some(loc_g) = blobs_tbl.get(blob_key.as_slice()).map_err(db_err)? else {
                            continue;
                        };
                        let loc = BlobLocation::decode(loc_g.value())?;
                        if loc.seq != seq {
                            continue;
                        }
                        loc.payload_len
                    }
                };
                out.push(SeqEntry {
                    seq,
                    op,
                    source: if source_slot == LOCAL_SOURCE_SLOT {
                        WriteSource::Local
                    } else {
                        WriteSource::Peer(node_id)
                    },
                    kind,
                    sha256,
                    payload_len,
                });
                if out.len() >= limit {
                    break;
                }
            }
            Ok((max_seq, out))
        })
    }

    pub fn flush_durable(&self) -> Result<(), StorageError> {
        self.with_write_db(|db| {
            let mut wtx = db.begin_write().map_err(db_err)?;
            wtx.set_durability(Durability::Immediate);
            wtx.commit().map_err(db_err)?;
            Ok(())
        })
    }

    /// Helper used by `writer_actor` to apply a batch inside a single transaction.
    pub fn write_txn<T>(
        &self,
        durable: bool,
        f: impl FnOnce(
            &mut redb::Table<&[u8], &[u8]>,
            &mut redb::Table<u64, &[u8]>,
            &mut redb::Table<&[u8], &[u8]>,
            &mut redb::Table<&str, &[u8]>,
            &mut redb::Table<u64, &[u8]>,
            &mut redb::Table<u16, &[u8]>,
        ) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        self.with_write_db(|db| {
            let mut wtx = db.begin_write().map_err(db_err)?;
            wtx.set_durability(if durable {
                Durability::Immediate
            } else {
                Durability::None
            });
            let res = {
                let mut blobs = wtx.open_table(BLOBS_TABLE).map_err(db_err)?;
                let mut packs = wtx.open_table(PACKS_TABLE).map_err(db_err)?;
                let mut locks = wtx.open_table(LOCKS_TABLE).map_err(db_err)?;
                let mut meta = wtx.open_table(META_TABLE).map_err(db_err)?;
                let mut seq_idx = wtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
                let mut seq_origins = wtx.open_table(SEQ_ORIGINS_TABLE).map_err(db_err)?;
                f(
                    &mut blobs,
                    &mut packs,
                    &mut locks,
                    &mut meta,
                    &mut seq_idx,
                    &mut seq_origins,
                )?
            };
            wtx.commit().map_err(db_err)?;
            Ok(res)
        })
    }
}

#[inline]
fn expected_unsealed_offset(vid: u64, prec: &PackRecord, watermark: &Watermark) -> u64 {
    if vid == watermark.active_vol_id {
        watermark.active_vol_offset.max(prec.apparent_bytes)
    } else {
        prec.apparent_bytes.max(PACK_FILE_HEADER_LEN as u64)
    }
}

fn validate_pack_header_file(
    pf: &mut File,
    file_len: u64,
    vid: u64,
) -> Result<PackVersion, StorageError> {
    if file_len < PACK_FILE_HEADER_LEN as u64 {
        return Err(StorageError::Db(format!(
            "pack {vid} smaller than 16B header"
        )));
    }
    let mut fhdr = [0u8; PACK_FILE_HEADER_LEN];
    pf.seek(SeekFrom::Start(0))?;
    pf.read_exact(&mut fhdr)?;
    let hdr = PackFileHeader::decode(&fhdr)?;
    if hdr.vol_id != vid {
        return Err(StorageError::Db("pack vol_id mismatch".to_string()));
    }
    Ok(hdr.version)
}

pub fn cleanup_tmp_dir(tmp_dir: &Path) -> Result<(), StorageError> {
    if !tmp_dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(tmp_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

pub fn list_disk_packs(packs_dir: &Path) -> Result<BTreeMap<u64, u64>, StorageError> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(packs_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(vid) = parse_pack_filename(name_str) else {
            continue;
        };
        let len = entry.metadata()?.len();
        out.insert(vid, len);
    }
    Ok(out)
}

fn snapshot_locks_from_db(db: &Database) -> Result<Vec<([u8; 32], Vec<u8>)>, StorageError> {
    let rtx = db.begin_read().map_err(db_err)?;
    let Ok(tbl) = rtx.open_table(LOCKS_TABLE) else {
        return Ok(Vec::new());
    };
    let mut locks = Vec::new();
    for item in tbl.iter().map_err(db_err)? {
        let (k, v) = item.map_err(db_err)?;
        if k.value().len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(k.value());
            locks.push((key, v.value().to_vec()));
        }
    }
    Ok(locks)
}

pub(crate) fn try_snapshot_locks_from_path(db_path: &Path) -> Vec<([u8; 32], Vec<u8>)> {
    if !db_path.is_file() {
        return Vec::new();
    }
    let Ok(db) = Database::open(db_path) else {
        return Vec::new();
    };
    snapshot_locks_from_db(&db).unwrap_or_default()
}

pub fn recompute_stats_from_packs(stats: &mut RepoStats, packs: &BTreeMap<u64, PackRecord>) {
    stats.initialized = true;
    stats.pack_count = packs.len() as u64;
    stats.logical_bytes = packs.values().map(|p| p.live_bytes).sum();
    stats.apparent_bytes = packs.values().map(|p| p.apparent_bytes).sum();
    stats.allocated_bytes = packs.values().map(|p| p.allocated_bytes).sum();
    stats.dead_bytes = packs.values().map(|p| p.dead_bytes).sum();
    stats.punched_bytes = packs.values().map(|p| p.punched_bytes).sum();
}

#[derive(Debug, Clone)]
struct CandidateNeedle {
    vol_id: u64,
    pack_version: PackVersion,
    needle_offset: u64,
    payload_len: u64,
    seq: u64,
    kind: ObjectKind,
    source_node_id: [u8; 16],
}

fn rebuild_db_files(
    repo_dir: &Path,
    preserved_locks: Vec<([u8; 32], Vec<u8>)>,
) -> Result<(Database, RebuildOutcome), StorageError> {
    let packs_dir = repo_dir.join("packs");
    let tmp_dir = repo_dir.join("tmp");
    fs::create_dir_all(&tmp_dir)?;

    // 1. Open/create and scan `deletes.log` (creating MRDEL002 when absent; reading v1 or v2).
    let deletes_path = repo_dir.join("deletes.log");
    let (
        deletes_log_version,
        log_gen,
        min_retained_delete_seq,
        deletes_end_offset,
        deleted_set,
        logical_deletes,
        max_del_seq,
    ) = open_and_scan_deletes_log(&deletes_path, repo_dir)?;

    // 2. Discover and scan all pack files sorted by vol_id ascending.
    let disk_packs = list_disk_packs(&packs_dir)?;
    let max_vol_id = disk_packs.keys().next_back().copied().unwrap_or(0);

    let mut packs_map: BTreeMap<u64, PackRecord> = BTreeMap::new();
    let mut live_winners: HashMap<Vec<u8>, CandidateNeedle> = HashMap::new();
    let mut max_seq = max_del_seq;
    let mut active_vol_id = 0u64;
    let mut active_vol_offset = 0u64;

    let vol_ids: Vec<u64> = disk_packs.keys().copied().collect();
    for (idx, vid) in vol_ids.iter().copied().enumerate() {
        let is_last = idx + 1 == vol_ids.len();
        let pack_path = packs_dir.join(pack_filename(vid));
        let mut pf = OpenOptions::new().read(true).write(true).open(&pack_path)?;
        let mut file_len = pf.metadata()?.len();
        if file_len < PACK_FILE_HEADER_LEN as u64 {
            return Err(StorageError::Db(format!(
                "corrupt pack {}: shorter than 16B header",
                pack_path.display()
            )));
        }

        let mut fhdr_buf = [0u8; PACK_FILE_HEADER_LEN];
        pf.seek(SeekFrom::Start(0))?;
        pf.read_exact(&mut fhdr_buf)?;
        let fhdr = PackFileHeader::decode(&fhdr_buf)?;
        if fhdr.vol_id != vid {
            return Err(StorageError::Db(format!(
                "pack {} header vol_id {} != filename vol_id {vid}",
                pack_path.display(),
                fhdr.vol_id
            )));
        }
        let pack_version = fhdr.version;

        let mut raw_entries: Vec<TocEntry> = Vec::new();
        let mut sealed = false;

        if let Ok(_footer) = stream_sealed_pack_toc(&mut pf, file_len, Some(vid), |entry| {
            raw_entries.push(entry);
            Ok(())
        }) {
            sealed = true;
        } else {
            let scan = scan_pack_needles(
                &mut pf,
                pack_version,
                PACK_FILE_HEADER_LEN as u64,
                file_len,
                |off, nh| {
                    raw_entries.push(TocEntry {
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
            if scan.truncated_tail {
                pf.set_len(scan.valid_end_offset)?;
                pf.sync_data()?;
                file_len = scan.valid_end_offset;
            }
            // Enforce invariant: any non-final unsealed pack (and any unsealed v1 pack) is sealed
            // with its own PackVersion so write lanes always open fresh MRPK0002 segments.
            if !is_last || pack_version == PackVersion::V1 {
                pf.seek(SeekFrom::Start(file_len))?;
                write_pack_toc_and_footer_versioned(
                    &pf,
                    pack_version,
                    file_len,
                    raw_entries.iter().copied(),
                )?;
                pf.sync_data()?;
                sync_dir(&packs_dir)?;
                sealed = true;
            } else {
                active_vol_id = vid;
                active_vol_offset = file_len;
            }
        }

        let meta = pf.metadata()?;
        let apparent_bytes = meta.len();
        let allocated_bytes = file_allocated_bytes(&meta);
        let now_secs = unix_now_secs();
        let mut prec = PackRecord {
            sealed,
            pack_version,
            total_blobs: raw_entries.len() as u64,
            apparent_bytes,
            allocated_bytes,
            created_unix: now_secs,
            sealed_unix: if sealed { now_secs } else { 0 },
            ..Default::default()
        };

        for entry in raw_entries {
            max_seq = max_seq.max(entry.seq);
            if deleted_set.contains(&(vid, entry.needle_offset)) {
                prec.dead_bytes += entry.payload_len;
                continue;
            }
            let cand = CandidateNeedle {
                vol_id: vid,
                pack_version,
                needle_offset: entry.needle_offset,
                payload_len: entry.payload_len,
                seq: entry.seq,
                kind: entry.kind,
                source_node_id: entry.source_node_id,
            };
            let key = make_blob_key(entry.kind, entry.id_len, &entry.sha256);
            if let Some(prev) = live_winners.get_mut(&key) {
                if (cand.seq, cand.vol_id) > (prev.seq, prev.vol_id) {
                    if let Some(prev_pack) = packs_map.get_mut(&prev.vol_id) {
                        prev_pack.live_blobs = prev_pack.live_blobs.saturating_sub(1);
                        prev_pack.live_bytes = prev_pack.live_bytes.saturating_sub(prev.payload_len);
                        prev_pack.dead_bytes += prev.payload_len;
                    } else if prev.vol_id == vid {
                        prec.live_blobs = prec.live_blobs.saturating_sub(1);
                        prec.live_bytes = prec.live_bytes.saturating_sub(prev.payload_len);
                        prec.dead_bytes += prev.payload_len;
                    }
                    *prev = cand;
                    prec.live_blobs += 1;
                    prec.live_bytes += entry.payload_len;
                } else {
                    prec.dead_bytes += entry.payload_len;
                }
            } else {
                live_winners.insert(key, cand);
                prec.live_blobs += 1;
                prec.live_bytes += entry.payload_len;
            }
        }

        packs_map.insert(vid, prec);
    }

    // Reconstruct punched_bytes conservatively for sparse packs.
    for prec in packs_map.values_mut() {
        let sparse_gap = prec.apparent_bytes.saturating_sub(prec.allocated_bytes);
        prec.punched_bytes = prec.dead_bytes.min(sparse_gap);
    }

    let snapshot_count = live_winners
        .values()
        .filter(|c| c.kind == ObjectKind::Snapshots)
        .count() as u64;

    let watermark = Watermark {
        active_vol_id,
        active_vol_offset,
        deletes_log_gen: log_gen,
        deletes_log_offset: deletes_end_offset,
        next_seq: max_seq.saturating_add(1).max(1),
    };

    let mut stats = RepoStats {
        initialized: true,
        snapshot_count,
        last_modified_unix: unix_now_secs(),
        ..Default::default()
    };
    recompute_stats_from_packs(&mut stats, &packs_map);

    // 3. Populate fresh `index.redb.tmp` and atomically swap into place.
    let tmp_db_path = tmp_dir.join("index.redb.tmp");
    if tmp_db_path.exists() {
        fs::remove_file(&tmp_db_path)?;
    }
    let db = Database::create(&tmp_db_path).map_err(db_err)?;
    {
        let mut wtx = db.begin_write().map_err(db_err)?;
        wtx.set_durability(Durability::Immediate);
        {
            let mut blobs_tbl = wtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let mut seq_tbl = wtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let mut origins_tbl = wtx.open_table(SEQ_ORIGINS_TABLE).map_err(db_err)?;
            origins_tbl
                .insert(LOCAL_SOURCE_SLOT, LOCAL_NODE_ID.as_slice())
                .map_err(db_err)?;

            for (key, cand) in &live_winners {
                let loc = BlobLocation {
                    vol_id: cand.vol_id,
                    needle_offset: cand.needle_offset,
                    payload_len: cand.payload_len,
                    seq: cand.seq,
                    pack_version: cand.pack_version,
                };
                blobs_tbl
                    .insert(key.as_slice(), loc.encode().as_slice())
                    .map_err(db_err)?;
                let sha256 = if key.len() == 33 {
                    let mut d = [0u8; 32];
                    d.copy_from_slice(&key[1..]);
                    Some(d)
                } else {
                    None
                };
                let source_slot = intern_seq_origin(
                    &mut origins_tbl,
                    &seq_tbl,
                    WriteSource::from_node_id(cand.source_node_id),
                )?;
                seq_tbl
                    .insert(
                        cand.seq,
                        encode_seq_value(SeqEntryOp::Put, source_slot, cand.kind, sha256)
                            .as_slice(),
                    )
                    .map_err(db_err)?;
            }

            for rec in &logical_deletes {
                let Some(kind) = rec.kind else {
                    continue;
                };
                let sha256 = (kind != ObjectKind::Config).then_some(rec.sha256);
                let source_slot = intern_seq_origin(
                    &mut origins_tbl,
                    &seq_tbl,
                    WriteSource::from_node_id(rec.source_node_id),
                )?;
                seq_tbl
                    .insert(
                        rec.delete_seq,
                        encode_seq_value(SeqEntryOp::Delete, source_slot, kind, sha256).as_slice(),
                    )
                    .map_err(db_err)?;
            }

            let mut packs_tbl = wtx.open_table(PACKS_TABLE).map_err(db_err)?;
            for (&vid, prec) in &packs_map {
                packs_tbl
                    .insert(vid, prec.encode().as_slice())
                    .map_err(db_err)?;
            }

            let mut locks_tbl = wtx.open_table(LOCKS_TABLE).map_err(db_err)?;
            for (k, v) in &preserved_locks {
                locks_tbl
                    .insert(k.as_slice(), v.as_slice())
                    .map_err(db_err)?;
            }

            let mut meta_tbl = wtx.open_table(META_TABLE).map_err(db_err)?;
            meta_tbl
                .insert(
                    META_SCHEMA_VERSION,
                    INDEX_SCHEMA_VERSION.to_le_bytes().as_slice(),
                )
                .map_err(db_err)?;
            meta_tbl
                .insert(META_WATERMARK, watermark.encode().as_slice())
                .map_err(db_err)?;
            meta_tbl
                .insert(META_STATS, encode_stats(&stats).as_slice())
                .map_err(db_err)?;
            meta_tbl
                .insert(
                    META_MIN_RETAINED_DELETE_SEQ,
                    min_retained_delete_seq.to_le_bytes().as_slice(),
                )
                .map_err(db_err)?;
        }
        wtx.commit().map_err(db_err)?;
    }
    drop(db);

    let final_db_path = repo_dir.join("index.redb");
    fs::rename(&tmp_db_path, &final_db_path)?;
    sync_dir(repo_dir)?;

    let reopened = Database::open(&final_db_path).map_err(db_err)?;
    Ok((
        reopened,
        RebuildOutcome {
            watermark,
            stats,
            max_vol_id,
            min_retained_delete_seq,
            deletes_log_version,
        },
    ))
}

#[allow(clippy::type_complexity)]
fn open_and_scan_deletes_log(
    deletes_path: &Path,
    repo_dir: &Path,
) -> Result<
    (
        DeletesLogVersion,
        u64,
        u64,
        u64,
        HashSet<(u64, u64)>,
        Vec<DeleteRecord>,
        u64,
    ),
    StorageError,
> {
    if !deletes_path.exists() {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(deletes_path)?;
        let hdr = DeletesLogHeader::new_v2(1, 0);
        let encoded = hdr.encode_v2();
        f.write_all(&encoded)?;
        f.sync_data()?;
        sync_dir(repo_dir)?;
        return Ok((
            DeletesLogVersion::V2,
            1,
            0,
            encoded.len() as u64,
            HashSet::new(),
            Vec::new(),
            0,
        ));
    }

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(deletes_path)?;
    let len = f.metadata()?.len();
    let hdr = read_deletes_log_header(&mut f)?;
    let hdr_len = hdr.version.header_len();
    if len < hdr_len {
        return Err(StorageError::Db(format!(
            "corrupt deletes.log header (len {len})"
        )));
    }

    let mut deleted = HashSet::new();
    let mut logical_deletes = Vec::new();
    let mut max_seq = hdr.min_retained_delete_seq;
    let scan = scan_deletes_log(&mut f, hdr.version, hdr_len, len, |rec| {
        if rec.vol_id != 0 {
            deleted.insert((rec.vol_id, rec.needle_offset));
        }
        if rec.is_logical() && rec.delete_seq > hdr.min_retained_delete_seq {
            logical_deletes.push(rec);
        }
        max_seq = max_seq.max(rec.target_seq).max(rec.delete_seq);
    })?;
    if scan.truncated_tail {
        f.set_len(scan.valid_end_offset)?;
        f.sync_data()?;
    }
    Ok((
        hdr.version,
        hdr.log_gen,
        hdr.min_retained_delete_seq,
        scan.valid_end_offset,
        deleted,
        logical_deletes,
        max_seq,
    ))
}

fn compute_max_local_seq_in_txn(
    seq_tbl: &redb::ReadOnlyTable<u64, &[u8]>,
    blobs_tbl: &redb::ReadOnlyTable<&[u8], &[u8]>,
) -> Result<u64, StorageError> {
    for item in seq_tbl.iter().map_err(db_err)?.rev() {
        let (seq_k, val_g) = item.map_err(db_err)?;
        let seq = seq_k.value();
        let (op, source_slot, kind, sha256) = decode_seq_value(val_g.value())?;
        if source_slot != LOCAL_SOURCE_SLOT {
            continue;
        }
        if op == SeqEntryOp::Delete {
            return Ok(seq);
        }
        let blob_key = make_blob_key(
            kind,
            if sha256.is_some() { 32 } else { 0 },
            &sha256.unwrap_or([0u8; 32]),
        );
        if let Some(loc_g) = blobs_tbl.get(blob_key.as_slice()).map_err(db_err)? {
            let loc = BlobLocation::decode(loc_g.value())?;
            if loc.seq == seq {
                return Ok(seq);
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256_bytes;
    use crate::storage::pack_format::{
        DELETES_LOG_HEADER_LEN_V2, NEEDLE_HEADER_LEN_V1, TOC_MARKER_V1, TOC_MARKER_V2,
    };

    fn write_test_pack_with_needles(
        packs_dir: &Path,
        vid: u64,
        version: PackVersion,
        needles: &[(u64, ObjectKind, &[u8], [u8; 16])],
        torn_tail: &[u8],
    ) -> Vec<(u64, [u8; 32], u64)> {
        let pack_path = packs_dir.join(pack_filename(vid));
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&pack_path)
            .unwrap();
        f.write_all(&PackFileHeader { version, vol_id: vid }.encode())
            .unwrap();
        let mut off = PACK_FILE_HEADER_LEN as u64;
        let mut written = Vec::new();
        for &(seq, kind, payload, src) in needles {
            let digest = sha256_bytes(payload);
            let nh = NeedleHeader::new_with_source(kind, seq, payload.len() as u64, digest, src)
                .unwrap();
            match version {
                PackVersion::V1 => f.write_all(&nh.encode_v1().unwrap()).unwrap(),
                PackVersion::V2 => f.write_all(&nh.encode_v2().unwrap()).unwrap(),
            }
            f.write_all(payload).unwrap();
            written.push((off, digest, payload.len() as u64));
            off += version.needle_header_len() + payload.len() as u64;
        }
        if !torn_tail.is_empty() {
            f.write_all(torn_tail).unwrap();
        }
        f.sync_data().unwrap();
        written
    }

    #[test]
    fn fast_catchup_handles_multiple_unsealed_packs_and_torn_tails() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path();
        let packs_dir = repo_dir.join("packs");
        fs::create_dir_all(&packs_dir).unwrap();
        fs::create_dir_all(repo_dir.join("tmp")).unwrap();

        let peer_a = [0x11u8; 16];
        let peer_b = [0x22u8; 16];

        // Create initial pack 1 (v2) with one blob and build initial index.redb.
        let p1_a = b"pack1-initial-blob";
        let _ = write_test_pack_with_needles(
            &packs_dir,
            1,
            PackVersion::V2,
            &[(1, ObjectKind::Data, p1_a, LOCAL_NODE_ID)],
            &[],
        );
        let open1 = RedbIndex::open_or_rebuild(repo_dir).unwrap();
        assert!(open1.rebuilt);
        assert_eq!(open1.deletes_log_version, DeletesLogVersion::V2);
        let p1_len_before = fs::metadata(packs_dir.join(pack_filename(1)))
            .unwrap()
            .len();

        // Record a second unsealed pack (vol 2, v2) in PACKS_TABLE.
        let p2_a = b"pack2-initial-blob";
        let _ = write_test_pack_with_needles(
            &packs_dir,
            2,
            PackVersion::V2,
            &[(2, ObjectKind::Data, p2_a, peer_a)],
            &[],
        );
        let p2_meta = fs::metadata(packs_dir.join(pack_filename(2))).unwrap();
        let p2_prec = PackRecord {
            sealed: false,
            pack_version: PackVersion::V2,
            live_blobs: 1,
            total_blobs: 1,
            live_bytes: p2_a.len() as u64,
            apparent_bytes: p2_meta.len(),
            allocated_bytes: file_allocated_bytes(&p2_meta),
            created_unix: unix_now_secs(),
            ..Default::default()
        };
        let mut p2_loc_key = vec![ObjectKind::Data as u8];
        let d2a = sha256_bytes(p2_a);
        p2_loc_key.extend_from_slice(&d2a);
        let p2_loc = BlobLocation {
            vol_id: 2,
            needle_offset: PACK_FILE_HEADER_LEN as u64,
            payload_len: p2_a.len() as u64,
            seq: 2,
            pack_version: PackVersion::V2,
        };
        let mut wm2 = open1.watermark;
        wm2.active_vol_id = 2;
        wm2.active_vol_offset = p2_meta.len();
        wm2.next_seq = 3;
        open1
            .index
            .write_txn(
                true,
                |blobs_tbl, packs_tbl, _, meta_tbl, seq_tbl, origins_tbl| {
                    let slot_a =
                        intern_seq_origin(origins_tbl, seq_tbl, WriteSource::Peer(peer_a)).unwrap();
                    blobs_tbl
                        .insert(p2_loc_key.as_slice(), p2_loc.encode().as_slice())
                        .unwrap();
                    seq_tbl
                        .insert(
                            2,
                            encode_seq_value(
                                SeqEntryOp::Put,
                                slot_a,
                                ObjectKind::Data,
                                Some(d2a),
                            )
                            .as_slice(),
                        )
                        .unwrap();
                    packs_tbl.insert(2, p2_prec.encode().as_slice()).unwrap();
                    meta_tbl
                        .insert(META_WATERMARK, wm2.encode().as_slice())
                        .unwrap();
                    Ok(())
                },
            )
            .unwrap();
        open1.index.close_without_flush();

        // Simulate abrupt crash after appending:
        // - pack 1 got another needle + torn tail
        // - pack 2 got another needle + partial MRTOC002 marker torn tail
        // - brand-new pack 3 appeared on disk with a committed needle (peer_b) + torn tail
        // - AND a blob written in pack 3 was logically deleted in the same catch-up window!
        let p1_b = b"pack1-appended-after-ckpt";
        {
            let mut f1 = OpenOptions::new()
                .append(true)
                .open(packs_dir.join(pack_filename(1)))
                .unwrap();
            let d = sha256_bytes(p1_b);
            let nh = NeedleHeader::new(ObjectKind::Data, 3, p1_b.len() as u64, d).unwrap();
            f1.write_all(&nh.encode_v2().unwrap()).unwrap();
            f1.write_all(p1_b).unwrap();
            f1.write_all(&[0xDEu8; 19]).unwrap();
            f1.sync_data().unwrap();
        }
        let p2_b = b"pack2-appended-after-ckpt";
        {
            let mut f2 = OpenOptions::new()
                .append(true)
                .open(packs_dir.join(pack_filename(2)))
                .unwrap();
            let d = sha256_bytes(p2_b);
            let nh = NeedleHeader::new(ObjectKind::Data, 4, p2_b.len() as u64, d).unwrap();
            f2.write_all(&nh.encode_v2().unwrap()).unwrap();
            f2.write_all(p2_b).unwrap();
            f2.write_all(&TOC_MARKER_V2).unwrap();
            f2.write_all(&[0xAAu8; 12]).unwrap();
            f2.sync_data().unwrap();
        }
        let p3_a = b"pack3-brand-new-lane";
        let p3_del = b"pack3-written-and-deleted";
        let p3_del_sha = sha256_bytes(p3_del);
        let p3_written = write_test_pack_with_needles(
            &packs_dir,
            3,
            PackVersion::V2,
            &[
                (5, ObjectKind::Data, p3_a, peer_b),
                (6, ObjectKind::Data, p3_del, peer_a),
            ],
            &[0xBBu8; 25],
        );
        {
            let mut df = OpenOptions::new()
                .append(true)
                .open(repo_dir.join("deletes.log"))
                .unwrap();
            let drec = DeleteRecord::logical(
                3,
                p3_written[1].0,
                6,
                7,
                ObjectKind::Data,
                Some(p3_del_sha),
                LOCAL_NODE_ID,
                unix_now_secs(),
            )
            .unwrap();
            df.write_all(&drec.encode_v2().unwrap()).unwrap();
            df.sync_data().unwrap();
        }

        let reopened = RedbIndex::open_or_rebuild(repo_dir).unwrap();
        assert!(!reopened.rebuilt, "should use incremental catch-up, not full rebuild");
        assert_eq!(reopened.caught_up_needles, 4);
        assert_eq!(reopened.watermark.active_vol_id, 3);
        assert_eq!(reopened.watermark.next_seq, 8);

        let packs = reopened.index.list_packs().unwrap();
        assert_eq!(packs.len(), 3);
        assert!(packs[0].sealed);
        assert!(packs[1].sealed);
        assert!(!packs[2].sealed);
        assert!(reopened.index.get_pack(1).unwrap().unwrap().apparent_bytes > p1_len_before);

        // Live 5 blobs must be indexed; p3_del must NOT be in blobs_tbl.
        for payload in [
            p1_a.as_slice(),
            p1_b.as_slice(),
            p2_a.as_slice(),
            p2_b.as_slice(),
            p3_a.as_slice(),
        ] {
            let id = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(payload)).unwrap();
            assert!(reopened.index.get_blob(&id).unwrap().is_some());
        }
        let del_id = ObjectId::with_digest(ObjectKind::Data, p3_del_sha).unwrap();
        assert!(reopened.index.get_blob(&del_id).unwrap().is_none());

        // Local delete at seq 7 MUST count in max_local_seq() even though p3_del is absent from blobs_tbl!
        assert_eq!(reopened.index.max_local_seq().unwrap(), 7);

        // list_seq_since_for_peer excludes requester's own writes/deletes and includes deletes.
        let (max_s, min_ret, for_peer_b, has_more) = reopened
            .index
            .list_seq_since_for_peer(Some(peer_b), 0, 100)
            .unwrap();
        assert_eq!(max_s, 7);
        assert_eq!(min_ret, 0);
        assert!(!has_more);
        assert!(!for_peer_b.iter().any(|e| e.seq == 5)); // peer_b excluded
        assert!(for_peer_b.iter().any(|e| e.seq == 2 && e.source == WriteSource::Peer(peer_a)));
        assert!(for_peer_b.iter().any(|e| {
            e.seq == 7
                && e.op == SeqEntryOp::Delete
                && e.source == WriteSource::Local
                && e.sha256 == Some(p3_del_sha)
        }));

        let k1 = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(p1_b))
            .unwrap()
            .to_db_key();
        let k3 = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(p3_a))
            .unwrap()
            .to_db_key();
        let (found_blobs, found_locks) = reopened
            .index
            .lookup_batch_state(&[k1, k3], &[])
            .unwrap();
        assert_eq!(found_blobs.len(), 2);
        assert!(found_locks.is_empty());

        reopened.index.close_without_flush();
    }

    #[test]
    fn mixed_v1_v2_rebuild_seals_unsealed_v1_and_reconstructs_origins_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path();
        let packs_dir = repo_dir.join("packs");
        fs::create_dir_all(&packs_dir).unwrap();
        fs::create_dir_all(repo_dir.join("tmp")).unwrap();

        let peer_x = [0xAAu8; 16];
        let v1_payload = b"legacy-v1-blob";
        let v2_payload = b"modern-v2-blob";
        let del_payload = b"deleted-v2-blob";
        let del_sha = sha256_bytes(del_payload);

        // Unsealed v1 pack (must be sealed with MRTOC001 + 64B entries during rebuild!)
        write_test_pack_with_needles(
            &packs_dir,
            1,
            PackVersion::V1,
            &[(1, ObjectKind::Data, v1_payload, LOCAL_NODE_ID)],
            &[],
        );
        // Unsealed v2 pack with peer-origin Put and a deleted blob
        let v2_written = write_test_pack_with_needles(
            &packs_dir,
            2,
            PackVersion::V2,
            &[
                (2, ObjectKind::Data, v2_payload, peer_x),
                (3, ObjectKind::Data, del_payload, LOCAL_NODE_ID),
            ],
            &[],
        );
        // Write MRDEL002 with min_retained_delete_seq = 1 and logical delete at seq 4
        let mut df = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(repo_dir.join("deletes.log"))
            .unwrap();
        df.write_all(&DeletesLogHeader::new_v2(2, 1).encode_v2())
            .unwrap();
        let drec = DeleteRecord::logical(
            2,
            v2_written[1].0,
            3,
            4,
            ObjectKind::Data,
            Some(del_sha),
            peer_x,
            1_700_000_000,
        )
        .unwrap();
        df.write_all(&drec.encode_v2().unwrap()).unwrap();
        df.sync_data().unwrap();
        assert_eq!(DELETES_LOG_HEADER_LEN_V2, 24);

        let rebuilt = RedbIndex::open_or_rebuild(repo_dir).unwrap();
        assert!(rebuilt.rebuilt);
        assert_eq!(rebuilt.min_retained_delete_seq, 1);
        assert_eq!(rebuilt.index.min_retained_delete_seq(), 1);
        assert_eq!(rebuilt.watermark.active_vol_id, 2);

        // Verify v1 pack was sealed with MRTOC001 and 64B entry (NOT MRTOC002!).
        let v1_bytes = fs::read(packs_dir.join(pack_filename(1))).unwrap();
        let expected_v1_toc_off =
            PACK_FILE_HEADER_LEN + NEEDLE_HEADER_LEN_V1 + v1_payload.len();
        assert_eq!(
            &v1_bytes[expected_v1_toc_off..expected_v1_toc_off + 8],
            &TOC_MARKER_V1
        );
        assert_ne!(
            &v1_bytes[expected_v1_toc_off..expected_v1_toc_off + 8],
            &TOC_MARKER_V2
        );

        let p1 = rebuilt.index.get_pack(1).unwrap().unwrap();
        assert!(p1.sealed);
        assert_eq!(p1.pack_version, PackVersion::V1);
        let p2 = rebuilt.index.get_pack(2).unwrap().unwrap();
        assert!(!p2.sealed);
        assert_eq!(p2.pack_version, PackVersion::V2);

        // BlobLocation carries exact pack_version.
        let v1_id = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(v1_payload)).unwrap();
        let v2_id = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(v2_payload)).unwrap();
        assert_eq!(
            rebuilt.index.get_blob(&v1_id).unwrap().unwrap().pack_version,
            PackVersion::V1
        );
        assert_eq!(
            rebuilt.index.get_blob(&v2_id).unwrap().unwrap().pack_version,
            PackVersion::V2
        );

        // Origins and logical delete preserved across rebuild.
        let (max_s, min_ret, all_entries, _) = rebuilt
            .index
            .list_seq_since_for_peer(None, 0, 100)
            .unwrap();
        assert_eq!(max_s, 4);
        assert_eq!(min_ret, 1);
        assert_eq!(all_entries.len(), 3);
        assert_eq!(all_entries[0].source, WriteSource::Local);
        assert_eq!(all_entries[1].source, WriteSource::Peer(peer_x));
        assert_eq!(all_entries[2].op, SeqEntryOp::Delete);
        assert_eq!(all_entries[2].source, WriteSource::Peer(peer_x));

        // max_local_seq skips peer_x's Put (2) and Delete (4), returning Local Put (1).
        assert_eq!(rebuilt.index.max_local_seq().unwrap(), 1);
        rebuilt.index.close_without_flush();
    }
}
