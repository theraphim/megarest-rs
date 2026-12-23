//! Offline repository verification and reindexing entrypoints.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::hash::{Sha256Hasher, sha256_bytes};

use super::fd_cache::pread_exact_into;
use super::pack_format::{
    pack_filename, read_deletes_log_header, scan_deletes_log, scan_pack_needles,
    stream_sealed_pack_toc, NeedleHeader, PackFileHeader, PackVersion, TocEntry,
    NEEDLE_HEADER_LEN_V2, PACK_FILE_HEADER_LEN,
};
use super::redb_index::{
    list_disk_packs, make_blob_key, try_snapshot_locks_from_path, OpenIndexResult, RedbIndex,
};
use super::{ObjectKind, StorageError, VerifyReport};

const VERIFY_BUF_BYTES: usize = 256 * 1024;

/// Probes an exclusive non-blocking `flock` on `<repo_dir>/index.redb` (when it exists)
/// to fail fast before offline reindex if an active daemon holds the repository open.
pub fn check_offline_index_flock(repo_dir: &Path) -> Result<(), StorageError> {
    let db_path = repo_dir.join("index.redb");
    if !db_path.is_file() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let f = File::open(&db_path)?;
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error();
            if raw == Some(libc::EWOULDBLOCK) || raw == Some(libc::EAGAIN) {
                return Err(StorageError::RepoBusy(
                    "index.redb is locked by an active megarest process".to_string(),
                ));
            }
            return Err(StorageError::Io(err));
        }
        // Release the probe lock immediately before RedbIndex::full_rebuild_new snapshots locks.
        let _ = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
    }
    Ok(())
}

/// Rebuilds `<repo_dir>/index.redb` offline from `packs/*.mrpk` + `deletes.log`
/// (preserving readable `locks`), optionally running full SHA-256 verification afterwards.
pub fn reindex_repo_dir(
    repo_dir: &Path,
    verify_checksums: bool,
) -> Result<(OpenIndexResult, Option<VerifyReport>), StorageError> {
    check_offline_index_flock(repo_dir)?;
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
    verify_repo_dir_with_concurrency(repo_dir, 1)
}

#[derive(Clone)]
struct LiveVerifyLoc {
    vol_id: u64,
    pack_version: PackVersion,
    offset: u64,
    payload_len: u64,
    seq: u64,
    kind: ObjectKind,
    sha256: [u8; 32],
}

fn verify_one_live_item(
    packs_dir: &Path,
    open_files: &mut HashMap<u64, File>,
    buf: &mut [u8],
    item: &LiveVerifyLoc,
    report: &mut VerifyReport,
) -> Result<(), StorageError> {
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

    let hdr_len = item.pack_version.needle_header_len() as usize;
    let mut hbuf = [0u8; NEEDLE_HEADER_LEN_V2];
    if let Err(e) = pread_exact_into(file, item.offset, &mut hbuf[..hdr_len]) {
        report.corrupt_items.push(format!("{label}: {e}"));
        return Ok(());
    }
    let Ok(nh) = NeedleHeader::decode_versioned(item.pack_version, &hbuf[..hdr_len]) else {
        report
            .corrupt_items
            .push(format!("{label}: corrupt needle header"));
        return Ok(());
    };
    if nh.kind != item.kind || nh.payload_len != item.payload_len || nh.sha256 != item.sha256 {
        report
            .corrupt_items
            .push(format!("{label}: needle header/TOC mismatch"));
        return Ok(());
    }

    let mut hasher = Sha256Hasher::new();
    let mut cur = item.offset + hdr_len as u64;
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
        return Ok(());
    }

    let actual = hasher.finalize();
    if actual != item.sha256 {
        report
            .corrupt_items
            .push(format!("{label}: SHA-256 mismatch"));
    } else {
        report.blobs_verified += 1;
        report.bytes_verified += item.payload_len;
    }
    Ok(())
}

/// Parallel variant of `verify_repo_dir` verifying packs across up to `concurrency` worker threads.
pub fn verify_repo_dir_with_concurrency(
    repo_dir: &Path,
    concurrency: usize,
) -> Result<VerifyReport, StorageError> {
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
        let del_hdr = read_deletes_log_header(&mut df)?;
        let hdr_len = del_hdr.version.header_len();
        if len < hdr_len {
            return Err(StorageError::Db(format!(
                "corrupt deletes.log header (len {len})"
            )));
        }
        scan_deletes_log(&mut df, del_hdr.version, hdr_len, len, |rec| {
            if rec.vol_id != 0 {
                deleted_set.insert((rec.vol_id, rec.needle_offset));
            }
        })?;
    }

    let disk_packs = list_disk_packs(&packs_dir)?;
    let mut winners: HashMap<Vec<u8>, LiveVerifyLoc> = HashMap::new();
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
        let pack_version = hdr.version;

        let mut entries: Vec<TocEntry> = Vec::new();
        if stream_sealed_pack_toc(&mut pf, file_len, Some(vid), |e| {
            entries.push(e);
            Ok(())
        })
        .is_err()
        {
            entries.clear();
            scan_pack_needles(
                &mut pf,
                pack_version,
                PACK_FILE_HEADER_LEN as u64,
                file_len,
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
        }

        for e in entries {
            if deleted_set.contains(&(vid, e.needle_offset)) {
                continue;
            }
            let key = make_blob_key(e.kind, e.id_len, &e.sha256);
            let cand = LiveVerifyLoc {
                vol_id: vid,
                pack_version,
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
    let mut items: Vec<LiveVerifyLoc> = winners.into_values().collect();
    items.sort_by_key(|x| (x.vol_id, x.offset));

    let workers = concurrency.max(1).min(items.len().max(1));
    if workers <= 1 {
        let mut open_files: HashMap<u64, File> = HashMap::new();
        let mut buf = vec![0u8; VERIFY_BUF_BYTES];
        for item in &items {
            verify_one_live_item(&packs_dir, &mut open_files, &mut buf, item, &mut report)?;
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        let worker_results: Vec<Result<VerifyReport, StorageError>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let items_ref = &items;
                let packs_ref = &packs_dir;
                let idx_ref = &next_idx;
                handles.push(s.spawn(move || {
                    let mut local = VerifyReport::default();
                    let mut open_files: HashMap<u64, File> = HashMap::new();
                    let mut buf = vec![0u8; VERIFY_BUF_BYTES];
                    loop {
                        let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items_ref.get(i) else {
                            break;
                        };
                        verify_one_live_item(
                            packs_ref,
                            &mut open_files,
                            &mut buf,
                            item,
                            &mut local,
                        )?;
                    }
                    Ok(local)
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(StorageError::Other("verify worker thread panicked".to_string()))
                    })
                })
                .collect()
        });
        for res in worker_results {
            let part = res?;
            report.blobs_verified += part.blobs_verified;
            report.bytes_verified += part.bytes_verified;
            report.corrupt_items.extend(part.corrupt_items);
        }
        report.corrupt_items.sort();
    }

    // Verify locks if index.redb exists and is readable (purely read-only, zero mutation).
    let db_path = repo_dir.join("index.redb");
    if db_path.is_file() {
        for (lock_id, payload) in try_snapshot_locks_from_path(&db_path) {
            let actual = sha256_bytes(&payload);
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
            write_lanes: 4,
            stage_mem_limit: 64 * 1024,
            max_upload_size: 16 * 1024 * 1024,
            punch_hole: false,
            punch_hole_min_bytes: 1024 * 1024,
            tombstone_max_age: crate::config::DEFAULT_TOMBSTONE_MAX_AGE,
            tombstone_max_entries: crate::config::DEFAULT_TOMBSTONE_MAX_ENTRIES,
        };
        let repo = LocalRepo::open(&repo_dir, cfg, fd_cache).unwrap();
        let p = b"offline-verify-data";
        let d = sha256_bytes(p);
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
