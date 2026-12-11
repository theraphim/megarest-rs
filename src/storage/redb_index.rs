//! Disposable per-repo `index.redb` (schema v2) with `< 1 ms` watermark catch-up,
//! ordered `seq_index` replication delta feed, and automatic full TOC-based rebuild
//! from `.mrpk` packs and `deletes.log`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use parking_lot::RwLock;
use redb::{Database, Durability, ReadableTable, TableDefinition};

use super::fd_cache::{file_allocated_bytes, sync_dir};
use super::pack_format::{
    pack_filename, parse_pack_filename, scan_deletes_log, scan_pack_needles,
    stream_sealed_pack_toc, write_pack_toc_and_footer, DeletesLogHeader,
    NeedleHeader, PackFileHeader, TocEntry, DELETES_LOG_HEADER_LEN, NEEDLE_HEADER_LEN,
    PACK_FILE_HEADER_LEN,
};
use super::{unix_now_secs, BlobEntry, ObjectId, ObjectKind, PackSummary, RepoStats, StorageError};

pub const INDEX_SCHEMA_VERSION: u32 = 2;

const BLOBS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blobs");
const PACKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("packs");
const LOCKS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("locks");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const SEQ_INDEX_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("seq_index");

pub(crate) const META_SCHEMA_VERSION: &str = "schema_version";
pub(crate) const META_WATERMARK: &str = "watermark";
pub(crate) const META_STATS: &str = "stats";

pub const BLOB_LOC_LEN: usize = 32;
pub const PACK_REC_LEN: usize = 80;
pub const WATERMARK_LEN: usize = 40;
pub const STATS_LEN: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WriteOrigin {
    Local = 0,
    Replicated = 1,
}

impl WriteOrigin {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Local),
            1 => Some(Self::Replicated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqEntry {
    pub seq: u64,
    pub origin: WriteOrigin,
    pub kind: ObjectKind,
    pub sha256: Option<[u8; 32]>,
    pub payload_len: u64,
}

/// Paginated result returned by `list_kind_hashes`: `(peer_max_local_seq, entries, has_more)`.
pub type KindHashesPage = (u64, Vec<(String, u64)>, bool);

pub fn encode_seq_value(origin: WriteOrigin, kind: ObjectKind, sha256: Option<[u8; 32]>) -> Vec<u8> {
    match (kind, sha256) {
        (ObjectKind::Config, _) | (_, None) => vec![origin as u8, kind as u8, 0],
        (_, Some(d)) => {
            let mut out = Vec::with_capacity(35);
            out.push(origin as u8);
            out.push(kind as u8);
            out.push(32);
            out.extend_from_slice(&d);
            out
        }
    }
}

pub fn decode_seq_value(b: &[u8]) -> Result<(WriteOrigin, ObjectKind, Option<[u8; 32]>), StorageError> {
    if b.len() < 3 {
        return Err(StorageError::Db(format!(
            "corrupt seq_index entry length {}",
            b.len()
        )));
    }
    let origin = WriteOrigin::from_u8(b[0])
        .ok_or_else(|| StorageError::Db(format!("unknown seq_index origin {}", b[0])))?;
    let kind = ObjectKind::from_u8(b[1])
        .ok_or_else(|| StorageError::Db(format!("unknown seq_index kind {}", b[1])))?;
    let id_len = b[2];
    match (kind, id_len) {
        (ObjectKind::Config, 0) if b.len() == 3 => Ok((origin, kind, None)),
        (k, 32) if k != ObjectKind::Config && b.len() == 35 => {
            let mut d = [0u8; 32];
            d.copy_from_slice(&b[3..35]);
            Ok((origin, kind, Some(d)))
        }
        _ => Err(StorageError::Db(format!(
            "invalid seq_index entry (kind={kind:?}, id_len={id_len}, len={})",
            b.len()
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLocation {
    pub vol_id: u64,
    pub needle_offset: u64,
    pub payload_len: u64,
    pub seq: u64,
}

impl BlobLocation {
    pub fn encode(&self) -> [u8; BLOB_LOC_LEN] {
        let mut b = [0u8; BLOB_LOC_LEN];
        b[0..8].copy_from_slice(&self.vol_id.to_le_bytes());
        b[8..16].copy_from_slice(&self.needle_offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.payload_len.to_le_bytes());
        b[24..32].copy_from_slice(&self.seq.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, StorageError> {
        if b.len() != BLOB_LOC_LEN {
            return Err(StorageError::Db(format!(
                "corrupt BlobLocation length {}",
                b.len()
            )));
        }
        Ok(Self {
            vol_id: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            needle_offset: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            payload_len: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            seq: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackRecord {
    pub sealed: bool,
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

impl PackRecord {
    pub fn encode(&self) -> [u8; PACK_REC_LEN] {
        let mut b = [0u8; PACK_REC_LEN];
        b[0] = u8::from(self.sealed);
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
        Ok(Self {
            sealed: b[0] != 0,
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
    pub rebuilt: bool,
    pub caught_up_needles: u64,
    pub caught_up_deletes: u64,
}

#[derive(Debug)]
pub struct RebuildOutcome {
    pub watermark: Watermark,
    pub stats: RepoStats,
    pub max_vol_id: u64,
}

#[derive(Debug)]
pub struct RedbIndex {
    repo_dir: PathBuf,
    db: RwLock<Option<Database>>,
}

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
            Ok(None) => Self::full_rebuild_new(repo_dir, true),
            Err(err) => {
                tracing::warn!(
                    repo = %repo_dir.display(),
                    error = %err,
                    "index.redb fast open/catch-up failed; rebuilding disposable index from pack files"
                );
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
        let (watermark, mut stats, mut packs_map) = {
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
            (watermark, stats, packs_map)
        };

        // Check deletes.log matches watermark generation and size.
        let deletes_path = repo_dir.join("deletes.log");
        if !deletes_path.is_file() {
            return Ok(None);
        }
        let mut del_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&deletes_path)?;
        let del_len = del_file.metadata()?.len();
        if del_len < DELETES_LOG_HEADER_LEN as u64 || del_len < watermark.deletes_log_offset {
            return Ok(None);
        }
        let mut del_hdr_buf = [0u8; DELETES_LOG_HEADER_LEN];
        del_file.read_exact(&mut del_hdr_buf)?;
        let del_hdr = DeletesLogHeader::decode(&del_hdr_buf)?;
        if del_hdr.log_gen != watermark.deletes_log_gen {
            return Ok(None);
        }

        // Compare on-disk pack files with PACKS_TABLE.
        let disk_packs = list_disk_packs(&repo_dir.join("packs"))?;
        for &vid in packs_map.keys() {
            if !disk_packs.contains_key(&vid) {
                return Ok(None);
            }
        }
        if watermark.active_vol_id != 0 {
            let Some(&active_len) = disk_packs.get(&watermark.active_vol_id) else {
                return Ok(None);
            };
            if active_len < watermark.active_vol_offset {
                return Ok(None);
            }
        }
        for (&vid, _) in &disk_packs {
            if vid < watermark.active_vol_id && !packs_map.contains_key(&vid) {
                return Ok(None);
            }
            if !packs_map.contains_key(&vid) && watermark.active_vol_id == 0 {
                // OK: new pack(s) created after a clean sealed/empty state
            }
        }

        // Fast return when nothing appended to packs or deletes.log beyond watermark.
        let has_new_packs = disk_packs.keys().any(|&v| v > watermark.active_vol_id);
        let active_grew = watermark.active_vol_id != 0
            && disk_packs
                .get(&watermark.active_vol_id)
                .is_some_and(|&len| len > watermark.active_vol_offset);
        let deletes_grew = del_len > watermark.deletes_log_offset;

        if !has_new_packs && !active_grew && !deletes_grew {
            let max_vol_id = disk_packs.keys().next_back().copied().unwrap_or(0);
            return Ok(Some(OpenIndexResult {
                index: Self {
                    repo_dir: repo_dir.to_path_buf(),
                    db: RwLock::new(Some(db)),
                },
                watermark,
                stats,
                max_vol_id,
                rebuilt: false,
                caught_up_needles: 0,
                caught_up_deletes: 0,
            }));
        }

        // Incremental catch-up past watermark.
        let mut new_deletes_set: HashSet<(u64, u64)> = HashSet::new();
        let mut new_del_count = 0u64;
        let mut new_watermark = watermark;

        if deletes_grew {
            let scan = scan_deletes_log(
                &mut del_file,
                watermark.deletes_log_offset,
                del_len,
                |rec| {
                    new_deletes_set.insert((rec.vol_id, rec.needle_offset));
                    new_del_count += 1;
                    new_watermark.next_seq = new_watermark.next_seq.max(rec.seq.saturating_add(1));
                },
            )?;
            if scan.truncated_tail {
                del_file.set_len(scan.valid_end_offset)?;
                del_file.sync_data()?;
            }
            new_watermark.deletes_log_offset = scan.valid_end_offset;
        }

        let mut caught_up_needles = 0u64;
        let mut wtx = db.begin_write().map_err(db_err)?;
        {
            let mut blobs_tbl = wtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let mut packs_tbl = wtx.open_table(PACKS_TABLE).map_err(db_err)?;
            let mut seq_tbl = wtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;

            let tail_vols: Vec<u64> = disk_packs
                .keys()
                .copied()
                .filter(|&v| v >= watermark.active_vol_id && v > 0)
                .collect();

            for vid in tail_vols {
                let pack_path = repo_dir.join("packs").join(pack_filename(vid));
                let mut pf = OpenOptions::new().read(true).write(true).open(&pack_path)?;
                let mut file_len = pf.metadata()?.len();
                let was_active_tail =
                    vid == watermark.active_vol_id && packs_map.get(&vid).is_some_and(|p| !p.sealed);

                if !was_active_tail && packs_map.contains_key(&vid) {
                    // Already-sealed pack with vol_id == active_vol_id should not grow.
                    if file_len != watermark.active_vol_offset && vid == watermark.active_vol_id {
                        return Ok(None);
                    }
                    continue;
                }

                let start_off = if was_active_tail {
                    watermark.active_vol_offset
                } else {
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
                    PACK_FILE_HEADER_LEN as u64
                };

                let mut prec = packs_map.get(&vid).copied().unwrap_or(PackRecord {
                    created_unix: unix_now_secs(),
                    ..Default::default()
                });

                let mut discovered: Vec<(u64, ObjectKind, u8, u64, u64, [u8; 32])> = Vec::new();
                let mut is_now_sealed = false;

                if !was_active_tail
                    && let Ok(_footer) =
                        stream_sealed_pack_toc(&mut pf, file_len, Some(vid), |entry| {
                            discovered.push((
                                entry.needle_offset,
                                entry.kind,
                                entry.id_len,
                                entry.payload_len,
                                entry.seq,
                                entry.sha256,
                            ));
                            Ok(())
                        })
                {
                    is_now_sealed = true;
                } else {
                    let scan = scan_pack_needles(&mut pf, start_off, file_len, |off, nh| {
                        discovered.push((
                            off,
                            nh.kind,
                            nh.id_len,
                            nh.payload_len,
                            nh.seq,
                            nh.sha256,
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
                        new_watermark.active_vol_id = vid;
                        new_watermark.active_vol_offset = file_len;
                    }
                }

                if is_now_sealed {
                    prec.sealed = true;
                    if prec.sealed_unix == 0 {
                        prec.sealed_unix = unix_now_secs();
                    }
                    if new_watermark.active_vol_id == vid {
                        new_watermark.active_vol_id = 0;
                        new_watermark.active_vol_offset = 0;
                    }
                }

                for (off, kind, id_len, payload_len, seq, sha256) in discovered {
                    caught_up_needles += 1;
                    new_watermark.next_seq = new_watermark.next_seq.max(seq.saturating_add(1));
                    prec.total_blobs += 1;

                    if new_deletes_set.remove(&(vid, off)) {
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
                            // Displace previous needle (e.g. overwritten Config)
                            if let Some(prev_pack) = packs_map.get_mut(&prev.vol_id) {
                                prev_pack.live_blobs = prev_pack.live_blobs.saturating_sub(1);
                                prev_pack.live_bytes = prev_pack.live_bytes.saturating_sub(prev.payload_len);
                                prev_pack.dead_bytes += prev.payload_len;
                            } else if prev.vol_id == vid {
                                prec.live_blobs = prec.live_blobs.saturating_sub(1);
                                prec.live_bytes = prec.live_bytes.saturating_sub(prev.payload_len);
                                prec.dead_bytes += prev.payload_len;
                            }
                            let loc = BlobLocation {
                                vol_id: vid,
                                needle_offset: off,
                                payload_len,
                                seq,
                            };
                            blobs_tbl
                                .insert(key.as_slice(), loc.encode().as_slice())
                                .map_err(db_err)?;
                            seq_tbl.remove(prev.seq).map_err(db_err)?;
                            let seq_sha = (id_len == 32).then_some(sha256);
                            seq_tbl
                                .insert(
                                    seq,
                                    encode_seq_value(WriteOrigin::Local, kind, seq_sha).as_slice(),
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
                        };
                        blobs_tbl
                            .insert(key.as_slice(), loc.encode().as_slice())
                            .map_err(db_err)?;
                        let seq_sha = (id_len == 32).then_some(sha256);
                        seq_tbl
                            .insert(
                                seq,
                                encode_seq_value(WriteOrigin::Local, kind, seq_sha).as_slice(),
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
                prec.punched_bytes = prec
                    .punched_bytes
                    .max(prec.dead_bytes.min(prec.apparent_bytes.saturating_sub(prec.allocated_bytes)));
                packs_map.insert(vid, prec);
            }

            // Apply remaining tombstones that target pre-watermark needles.
            for (vid, needle_off) in new_deletes_set {
                let pack_path = repo_dir.join("packs").join(pack_filename(vid));
                let Ok(mut pf) = File::open(&pack_path) else {
                    continue;
                };
                pf.seek(SeekFrom::Start(needle_off))?;
                let mut hbuf = [0u8; NEEDLE_HEADER_LEN];
                if pf.read_exact(&mut hbuf).is_err() {
                    continue;
                }
                let Ok(nh) = NeedleHeader::decode(&hbuf) else {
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

            recompute_stats_from_packs(&mut stats, &packs_map);

            for (&vid, prec) in &packs_map {
                packs_tbl
                    .insert(vid, prec.encode().as_slice())
                    .map_err(db_err)?;
            }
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

    /// Returns the highest live sequence number written with [`WriteOrigin::Local`].
    pub fn max_local_seq(&self) -> Result<u64, StorageError> {
        self.with_read_db(|db| {
            let rtx = db.begin_read().map_err(db_err)?;
            let seq_tbl = rtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            compute_max_local_seq_in_txn(&seq_tbl, &blobs_tbl)
        })
    }

    /// Lists ordered live local sequence entries strictly after `after_seq`, returning
    /// `(peer_max_local_seq, entries, has_more)` in a single consistent read transaction.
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
                let (origin, kind, sha256) = decode_seq_value(val_g.value())?;
                if origin != WriteOrigin::Local {
                    continue;
                }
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
                if out.len() >= limit {
                    has_more = true;
                    break;
                }
                out.push(SeqEntry {
                    seq,
                    origin,
                    kind,
                    sha256,
                    payload_len: loc.payload_len,
                });
            }
            Ok((peer_max_local_seq, out, has_more))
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

    /// Lists ordered sequence entries strictly after `after_seq`, skipping `Replicated` writes
    /// when `local_only` is true (to prevent replication echo loops).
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

            let seq_tbl = rtx.open_table(SEQ_INDEX_TABLE).map_err(db_err)?;
            let blobs_tbl = rtx.open_table(BLOBS_TABLE).map_err(db_err)?;
            let start = after_seq.saturating_add(1);
            let mut out = Vec::new();
            for item in seq_tbl.range(start..).map_err(db_err)? {
                let (seq_k, val_g) = item.map_err(db_err)?;
                let seq = seq_k.value();
                let (origin, kind, sha256) = decode_seq_value(val_g.value())?;
                if local_only && origin != WriteOrigin::Local {
                    continue;
                }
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
                out.push(SeqEntry {
                    seq,
                    origin,
                    kind,
                    sha256,
                    payload_len: loc.payload_len,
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
                f(&mut blobs, &mut packs, &mut locks, &mut meta, &mut seq_idx)?
            };
            wtx.commit().map_err(db_err)?;
            Ok(res)
        })
    }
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
    needle_offset: u64,
    payload_len: u64,
    seq: u64,
    kind: ObjectKind,
}

fn rebuild_db_files(
    repo_dir: &Path,
    preserved_locks: Vec<([u8; 32], Vec<u8>)>,
) -> Result<(Database, RebuildOutcome), StorageError> {
    let packs_dir = repo_dir.join("packs");
    let tmp_dir = repo_dir.join("tmp");
    fs::create_dir_all(&tmp_dir)?;

    // 1. Open/create and scan `deletes.log`, truncating any torn trailing record.
    let deletes_path = repo_dir.join("deletes.log");
    let (log_gen, deletes_end_offset, deleted_set, max_del_seq) =
        open_and_scan_deletes_log(&deletes_path, repo_dir)?;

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

        let mut raw_entries: Vec<TocEntry> = Vec::new();
        let mut sealed = false;

        if let Ok(_footer) = stream_sealed_pack_toc(&mut pf, file_len, Some(vid), |entry| {
            raw_entries.push(entry);
            Ok(())
        }) {
            sealed = true;
        } else {
            let scan = scan_pack_needles(&mut pf, PACK_FILE_HEADER_LEN as u64, file_len, |off, nh| {
                raw_entries.push(TocEntry {
                    needle_offset: off,
                    payload_len: nh.payload_len,
                    seq: nh.seq,
                    kind: nh.kind,
                    id_len: nh.id_len,
                    sha256: nh.sha256,
                });
            })?;
            if scan.truncated_tail {
                pf.set_len(scan.valid_end_offset)?;
                pf.sync_data()?;
                file_len = scan.valid_end_offset;
            }
            // Enforce invariant: any non-final unsealed pack is sealed cleanly during rebuild.
            if !is_last {
                pf.seek(SeekFrom::Start(file_len))?;
                write_pack_toc_and_footer(&pf, file_len, raw_entries.iter().copied())?;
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
                needle_offset: entry.needle_offset,
                payload_len: entry.payload_len,
                seq: entry.seq,
                kind: entry.kind,
            };
            let key = make_blob_key(entry.kind, entry.id_len, &entry.sha256);
            if let Some(prev) = live_winners.get_mut(&key) {
                if (cand.seq, cand.vol_id) > (prev.seq, prev.vol_id) {
                    // Shadowed older copy becomes dead in its owning pack.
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
            for (key, cand) in &live_winners {
                let loc = BlobLocation {
                    vol_id: cand.vol_id,
                    needle_offset: cand.needle_offset,
                    payload_len: cand.payload_len,
                    seq: cand.seq,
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
                seq_tbl
                    .insert(
                        cand.seq,
                        encode_seq_value(WriteOrigin::Local, cand.kind, sha256).as_slice(),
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
        },
    ))
}

fn open_and_scan_deletes_log(
    deletes_path: &Path,
    repo_dir: &Path,
) -> Result<(u64, u64, HashSet<(u64, u64)>, u64), StorageError> {
    if !deletes_path.exists() {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(deletes_path)?;
        let hdr = DeletesLogHeader { log_gen: 1 };
        f.write_all(&hdr.encode())?;
        f.sync_data()?;
        sync_dir(repo_dir)?;
        return Ok((1, DELETES_LOG_HEADER_LEN as u64, HashSet::new(), 0));
    }

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(deletes_path)?;
    let len = f.metadata()?.len();
    if len < DELETES_LOG_HEADER_LEN as u64 {
        return Err(StorageError::Db(format!(
            "corrupt deletes.log header (len {len})"
        )));
    }
    let mut hdr_buf = [0u8; DELETES_LOG_HEADER_LEN];
    f.read_exact(&mut hdr_buf)?;
    let hdr = DeletesLogHeader::decode(&hdr_buf)?;

    let mut deleted = HashSet::new();
    let mut max_seq = 0u64;
    let scan = scan_deletes_log(&mut f, DELETES_LOG_HEADER_LEN as u64, len, |rec| {
        deleted.insert((rec.vol_id, rec.needle_offset));
        max_seq = max_seq.max(rec.seq);
    })?;
    if scan.truncated_tail {
        f.set_len(scan.valid_end_offset)?;
        f.sync_data()?;
    }
    Ok((hdr.log_gen, scan.valid_end_offset, deleted, max_seq))
}

fn compute_max_local_seq_in_txn(
    seq_tbl: &redb::ReadOnlyTable<u64, &[u8]>,
    blobs_tbl: &redb::ReadOnlyTable<&[u8], &[u8]>,
) -> Result<u64, StorageError> {
    for item in seq_tbl.iter().map_err(db_err)?.rev() {
        let (seq_k, val_g) = item.map_err(db_err)?;
        let seq = seq_k.value();
        let (origin, kind, sha256) = decode_seq_value(val_g.value())?;
        if origin != WriteOrigin::Local {
            continue;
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
