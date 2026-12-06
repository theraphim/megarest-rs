//! Offline repository verification and reindexing entrypoints.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::fd_cache::pread_exact_into;
use super::pack_format::{
    pack_filename, scan_deletes_log, scan_pack_needles, stream_sealed_pack_toc, DeletesLogHeader,
    NeedleHeader, PackFileHeader, TocEntry, DELETES_LOG_HEADER_LEN, NEEDLE_HEADER_LEN,
    PACK_FILE_HEADER_LEN,
};
use super::redb_index::{
    list_disk_packs, make_blob_key, try_snapshot_locks_from_path, OpenIndexResult, RedbIndex,
};
use super::{ObjectKind, StorageError, VerifyReport};

const VERIFY_BUF_BYTES: usize = 256 * 1024;

/// Rebuilds `<repo_dir>/index.redb` offline from `packs/*.mrpk` + `deletes.log`
/// (preserving readable `locks`), optionally running full SHA-256 verification afterwards.
pub fn reindex_repo_dir(
    repo_dir: &Path,
    verify_checksums: bool,
) -> Result<(OpenIndexResult, Option<VerifyReport>), StorageError> {
    let open_res = RedbIndex::full_rebuild_new(repo_dir, true)?;
    let report = if verify_checksums {
        open_res.index.close();
        Some(verify_repo_dir(repo_dir)?)
    } else {
        open_res.index.close();
        None
    };
    Ok((open_res, report))
}

/// Verifies all live pack objects (read-only directly against `packs/*.mrpk` and `deletes.log`,
/// plus any readable `locks` in `index.redb`) without modifying on-disk state.
pub fn verify_repo_dir(repo_dir: &Path) -> Result<VerifyReport, StorageError> {
    let packs_dir = repo_dir.join("packs");
    if !packs_dir.is_dir() {
        return Err(StorageError::NotFound(format!(
            "repository packs directory missing: {}",
            packs_dir.display()
        )));
    }

    let mut deleted_set: HashSet<(u64, u64)> = HashSet::new();
    let deletes_path = repo_dir.join("deletes.log");
    if deletes_path.is_file() {
        let mut df = File::open(&deletes_path)?;
        let len = df.metadata()?.len();
        if len < DELETES_LOG_HEADER_LEN as u64 {
            return Err(StorageError::Db(format!(
                "corrupt deletes.log header (len {len})"
            )));
        }
        let mut hbuf = [0u8; DELETES_LOG_HEADER_LEN];
        df.read_exact(&mut hbuf)?;
        DeletesLogHeader::decode(&hbuf)?;
        scan_deletes_log(&mut df, DELETES_LOG_HEADER_LEN as u64, len, |rec| {
            deleted_set.insert((rec.vol_id, rec.needle_offset));
        })?;
    }

    let disk_packs = list_disk_packs(&packs_dir)?;
    #[derive(Clone)]
    struct LiveLoc {
        vol_id: u64,
        offset: u64,
        payload_len: u64,
        seq: u64,
        kind: ObjectKind,
        sha256: [u8; 32],
    }

    let mut winners: HashMap<Vec<u8>, LiveLoc> = HashMap::new();
    for (&vid, &file_len) in &disk_packs {
        let ppath = packs_dir.join(pack_filename(vid));
        let mut pf = File::open(&ppath)?;
        if file_len < PACK_FILE_HEADER_LEN as u64 {
            return Err(StorageError::Db(format!(
                "pack {} shorter than header",
                ppath.display()
            )));
        }
        let mut fhdr = [0u8; PACK_FILE_HEADER_LEN];
        pf.read_exact(&mut fhdr)?;
        let hdr = PackFileHeader::decode(&fhdr)?;
        if hdr.vol_id != vid {
            return Err(StorageError::Db(format!(
                "pack {} vol_id mismatch",
                ppath.display()
            )));
        }

        let mut entries: Vec<TocEntry> = Vec::new();
        if stream_sealed_pack_toc(&mut pf, file_len, Some(vid), |e| {
            entries.push(e);
            Ok(())
        })
        .is_err()
        {
            entries.clear();
            scan_pack_needles(&mut pf, PACK_FILE_HEADER_LEN as u64, file_len, |off, nh| {
                entries.push(TocEntry {
                    needle_offset: off,
                    payload_len: nh.payload_len,
                    seq: nh.seq,
                    kind: nh.kind,
                    id_len: nh.id_len,
                    sha256: nh.sha256,
                });
            })?;
        }

        for e in entries {
            if deleted_set.contains(&(vid, e.needle_offset)) {
                continue;
            }
            let key = make_blob_key(e.kind, e.id_len, &e.sha256);
            let cand = LiveLoc {
                vol_id: vid,
                offset: e.needle_offset,
                payload_len: e.payload_len,
                seq: e.seq,
                kind: e.kind,
                sha256: e.sha256,
            };
            match winners.get_mut(&key) {
                Some(prev) => {
                    if (cand.seq, cand.vol_id) > (prev.seq, prev.vol_id) {
                        *prev = cand;
                    }
                }
                None => {
                    winners.insert(key, cand);
                }
            }
        }
    }

    let mut report = VerifyReport::default();
    let mut open_files: HashMap<u64, File> = HashMap::new();
    let mut buf = vec![0u8; VERIFY_BUF_BYTES];

    let mut items: Vec<LiveLoc> = winners.into_values().collect();
    items.sort_by_key(|x| (x.vol_id, x.offset));

    for item in items {
        let file = match open_files.entry(item.vol_id) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(File::open(packs_dir.join(pack_filename(item.vol_id)))?)
            }
        };

        let label = if item.kind == ObjectKind::Config {
            "config".to_string()
        } else {
            format!("{}/{}", item.kind, hex::encode(item.sha256))
        };

        let mut hbuf = [0u8; NEEDLE_HEADER_LEN];
        if let Err(e) = pread_exact_into(file, item.offset, &mut hbuf) {
            report.corrupt_items.push(format!("{label}: {e}"));
            continue;
        }
        let Ok(nh) = NeedleHeader::decode(&hbuf) else {
            report
                .corrupt_items
                .push(format!("{label}: corrupt needle header"));
            continue;
        };
        if nh.kind != item.kind || nh.payload_len != item.payload_len || nh.sha256 != item.sha256 {
            report
                .corrupt_items
                .push(format!("{label}: needle header/TOC mismatch"));
            continue;
        }

        let mut hasher = Sha256::new();
        let mut cur = item.offset + NEEDLE_HEADER_LEN as u64;
        let mut rem = item.payload_len;
        let mut io_err = None;
        while rem > 0 {
            let chunk = rem.min(buf.len() as u64) as usize;
            if let Err(e) = pread_exact_into(file, cur, &mut buf[..chunk]) {
                io_err = Some(e);
                break;
            }
            hasher.update(&buf[..chunk]);
            cur += chunk as u64;
            rem -= chunk as u64;
        }
        if let Some(e) = io_err {
            report.corrupt_items.push(format!("{label}: {e}"));
            continue;
        }

        let actual: [u8; 32] = hasher.finalize().into();
        if actual != item.sha256 {
            report
                .corrupt_items
                .push(format!("{label}: SHA-256 mismatch"));
        } else {
            report.blobs_verified += 1;
            report.bytes_verified += item.payload_len;
        }
    }

    // Verify locks if index.redb exists and is readable (purely read-only, zero mutation).
    let db_path = repo_dir.join("index.redb");
    if db_path.is_file() {
        for (lock_id, payload) in try_snapshot_locks_from_path(&db_path) {
            let actual: [u8; 32] = Sha256::digest(&payload).into();
            if actual == lock_id {
                report.locks_verified += 1;
                report.bytes_verified += payload.len() as u64;
            } else {
                report.corrupt_items.push(format!(
                    "locks/{}: SHA-256 mismatch",
                    hex::encode(lock_id)
                ));
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DurabilityMode;
    use crate::storage::fd_cache::FdCache;
    use crate::storage::local_repo::{LocalRepo, LocalRepoConfig};
    use crate::storage::ObjectId;
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn offline_reindex_and_verify_work() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("r");
        fs::create_dir_all(repo_dir.join("packs")).unwrap();
        fs::create_dir_all(repo_dir.join("tmp")).unwrap();

        let fd_cache = Arc::new(FdCache::new(32));
        let cfg = LocalRepoConfig {
            pack_target_size: 1024 * 1024,
            durability: DurabilityMode::GroupCommit,
            group_commit_window: Duration::ZERO,
            stage_mem_limit: 64 * 1024,
            max_upload_size: 16 * 1024 * 1024,
            punch_hole: false,
            punch_hole_min_bytes: 1024 * 1024,
        };
        let repo = LocalRepo::open(&repo_dir, cfg, fd_cache).unwrap();
        let p = b"offline-verify-data";
        let d: [u8; 32] = Sha256::digest(p).into();
        repo.put_blob_bytes(ObjectId::with_digest(ObjectKind::Data, d).unwrap(), p)
            .await
            .unwrap();
        repo.put_blob_bytes(ObjectId::config(), b"cfg").await.unwrap();
        repo.close().await.unwrap();

        fs::remove_file(repo_dir.join("index.redb")).unwrap();
        let (rebuilt, report_opt) = reindex_repo_dir(&repo_dir, true).unwrap();
        assert!(rebuilt.rebuilt);
        let report = report_opt.unwrap();
        assert!(report.corrupt_items.is_empty());
        assert_eq!(report.blobs_verified, 2);
    }
}
