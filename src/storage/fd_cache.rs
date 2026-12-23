//! Sharded CLOCK read-only file descriptor cache, `pread`, `statvfs`, atomic FS helpers,
//! and Linux `FALLOC_FL_PUNCH_HOLE` support.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use parking_lot::RwLock;

pub const DEFAULT_FD_CACHE_CAPACITY: usize = 512;

const FD_CACHE_SHARDS: usize = 16;
const MAX_RECENT_INVALIDATIONS: usize = 128;

static PUNCH_UNSUPPORTED_LOGGED: OnceLock<()> = OnceLock::new();

fn effective_fd_cache_capacity(requested: usize) -> usize {
    if requested == 0 {
        return 0;
    }
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rlim` is a valid mutable `libc::rlimit` passed to `getrlimit`.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
    if rc == 0 && rlim.rlim_cur != libc::RLIM_INFINITY {
        let cur = usize::try_from(rlim.rlim_cur).unwrap_or(usize::MAX);
        let max_safe = (cur / 4).min(cur.saturating_sub(256));
        if requested > max_safe {
            tracing::warn!(
                requested,
                rlimit_nofile = cur,
                clamped = max_safe,
                "clamping FD cache capacity below RLIMIT_NOFILE"
            );
            return max_safe;
        }
    }
    requested
}

#[inline]
fn hash_path(path: &Path) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_os_str().as_encoded_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

#[inline]
fn is_fd_exhausted(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

struct FdSlot {
    path: PathBuf,
    file: Arc<File>,
    referenced: AtomicBool,
}

struct FdCacheShardState {
    cap: usize,
    index: HashMap<PathBuf, usize>,
    slots: Vec<Option<FdSlot>>,
    free_slots: Vec<usize>,
    hand: usize,
    epoch: u64,
    recent_invalidations: VecDeque<(u64, PathBuf)>,
}

impl FdCacheShardState {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            index: HashMap::with_capacity(cap),
            slots: Vec::with_capacity(cap),
            free_slots: Vec::new(),
            hand: 0,
            epoch: 0,
            recent_invalidations: VecDeque::new(),
        }
    }

    fn evict_one_clock(&mut self) -> Option<Arc<File>> {
        if self.index.is_empty() || self.slots.is_empty() {
            return None;
        }
        let n = self.slots.len();
        if self.hand >= n {
            self.hand = 0;
        }
        loop {
            let idx = self.hand;
            self.hand = (idx + 1) % n;
            if let Some(slot) = self.slots[idx].as_mut() {
                if slot.referenced.swap(false, Ordering::Relaxed) {
                    continue;
                }
                let evicted = self.slots[idx].take().expect("just checked Some");
                self.index.remove(&evicted.path);
                self.free_slots.push(idx);
                return Some(evicted.file);
            }
        }
    }
}

#[repr(align(64))]
struct FdCacheShard {
    state: RwLock<FdCacheShardState>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FdCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub open_fds: usize,
}

/// Bounded 16-shard CLOCK cache of read-only `Arc<File>` pack file descriptors.
pub struct FdCache {
    shards: Box<[FdCacheShard]>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl FdCache {
    pub fn new(requested: usize) -> Self {
        let effective = effective_fd_cache_capacity(requested);
        let shard_count = if effective == 0 {
            0
        } else if effective < FD_CACHE_SHARDS {
            1
        } else {
            FD_CACHE_SHARDS
        };
        let mut shards = Vec::with_capacity(shard_count);
        if shard_count > 0 {
            let base = effective / shard_count;
            let rem = effective % shard_count;
            for i in 0..shard_count {
                let cap = base + usize::from(i < rem);
                shards.push(FdCacheShard {
                    state: RwLock::new(FdCacheShardState::new(cap)),
                });
            }
        }
        Self {
            shards: shards.into_boxed_slice(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    #[inline]
    fn shard_for(&self, path: &Path) -> Option<&FdCacheShard> {
        match self.shards.len() {
            0 => None,
            1 => Some(&self.shards[0]),
            n => Some(&self.shards[(hash_path(path) as usize) % n]),
        }
    }

    #[inline]
    pub fn get_cached(&self, path: &Path) -> Option<Arc<File>> {
        let shard = self.shard_for(path)?;
        let state = shard.state.read();
        let &idx = state.index.get(path)?;
        let slot = state.slots[idx]
            .as_ref()
            .expect("index points to live FD slot");
        if !slot.referenced.load(Ordering::Relaxed) {
            slot.referenced.store(true, Ordering::Relaxed);
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(Arc::clone(&slot.file))
    }

    fn get_or_epoch(&self, path: &Path) -> Result<Arc<File>, u64> {
        let Some(shard) = self.shard_for(path) else {
            return Err(0);
        };
        let state = shard.state.read();
        if let Some(&idx) = state.index.get(path) {
            let slot = state.slots[idx]
                .as_ref()
                .expect("index points to live FD slot");
            if !slot.referenced.load(Ordering::Relaxed) {
                slot.referenced.store(true, Ordering::Relaxed);
            }
            Ok(Arc::clone(&slot.file))
        } else {
            Err(state.epoch)
        }
    }

    fn insert(&self, path: PathBuf, file: Arc<File>, gen_before: u64) {
        let Some(shard) = self.shard_for(&path) else {
            return;
        };
        let mut dropped_files: Vec<Arc<File>> = Vec::new();
        let mut evicted_count = 0u64;

        let mut state = shard.state.write();
        if state.cap == 0 {
            return;
        }
        let delta = state.epoch.wrapping_sub(gen_before);
        if delta > state.recent_invalidations.len() as u64 {
            return;
        }
        if delta > 0
            && state
                .recent_invalidations
                .iter()
                .rev()
                .take(delta as usize)
                .any(|(_, p)| p == &path)
        {
            return;
        }

        if let Some(&idx) = state.index.get(&path) {
            let slot = state.slots[idx]
                .as_mut()
                .expect("index points to live FD slot");
            let old_file = std::mem::replace(&mut slot.file, file);
            slot.referenced.store(true, Ordering::Relaxed);
            dropped_files.push(old_file);
        } else {
            while state.index.len() >= state.cap {
                let Some(evicted_file) = state.evict_one_clock() else {
                    break;
                };
                dropped_files.push(evicted_file);
                evicted_count += 1;
            }
            let slot = FdSlot {
                path: path.clone(),
                file,
                referenced: AtomicBool::new(false),
            };
            let idx = if let Some(free_idx) = state.free_slots.pop() {
                debug_assert!(state.slots[free_idx].is_none());
                state.slots[free_idx] = Some(slot);
                free_idx
            } else {
                let idx = state.slots.len();
                state.slots.push(Some(slot));
                idx
            };
            state.index.insert(path, idx);
        }

        drop(state);
        drop(dropped_files);
        if evicted_count > 0 {
            self.evictions.fetch_add(evicted_count, Ordering::Relaxed);
        }
    }

    pub fn open_or_get(&self, path: &Path) -> io::Result<Arc<File>> {
        match self.get_or_epoch(path) {
            Ok(file) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Ok(file)
            }
            Err(epoch_before) => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let opened = retry_on_fd_exhausted(self, || OpenOptions::new().read(true).open(path))?;
                let arc = Arc::new(opened);
                self.insert(path.to_path_buf(), Arc::clone(&arc), epoch_before);
                Ok(arc)
            }
        }
    }

    pub fn invalidate(&self, path: &Path) {
        let Some(shard) = self.shard_for(path) else {
            return;
        };
        let removed = {
            let mut state = shard.state.write();
            if state.cap == 0 {
                return;
            }
            state.epoch = state.epoch.wrapping_add(1);
            let epoch = state.epoch;
            state
                .recent_invalidations
                .push_back((epoch, path.to_path_buf()));
            if state.recent_invalidations.len() > MAX_RECENT_INVALIDATIONS {
                state.recent_invalidations.pop_front();
            }
            if let Some(idx) = state.index.remove(path) {
                state.free_slots.push(idx);
                state.slots[idx].take().map(|s| s.file)
            } else {
                None
            }
        };
        drop(removed);
    }

    /// Invalidates all cached descriptors under `dir_prefix` and advances shard epochs past
    /// `MAX_RECENT_INVALIDATIONS` so concurrent in-flight misses cannot reinsert stale FDs.
    pub fn invalidate_prefix(&self, dir_prefix: &Path) {
        let mut dropped: Vec<Arc<File>> = Vec::new();
        for shard in &*self.shards {
            let mut state = shard.state.write();
            if state.cap == 0 {
                continue;
            }
            state.epoch = state
                .epoch
                .wrapping_add(MAX_RECENT_INVALIDATIONS as u64 + 1);
            let matching: Vec<(PathBuf, usize)> = state
                .index
                .iter()
                .filter(|(p, _)| p.starts_with(dir_prefix))
                .map(|(p, &idx)| (p.clone(), idx))
                .collect();
            for (path, idx) in matching {
                state.index.remove(&path);
                state.free_slots.push(idx);
                if let Some(slot) = state.slots[idx].take() {
                    dropped.push(slot.file);
                }
            }
        }
        drop(dropped);
    }

    pub fn evict_for_emfile(&self) -> usize {
        if self.shards.is_empty() {
            return 0;
        }
        let mut evicted_files: Vec<Arc<File>> = Vec::new();
        for shard in &*self.shards {
            let mut state = shard.state.write();
            let live = state.index.len();
            if live == 0 {
                continue;
            }
            let target = live.div_ceil(2);
            for _ in 0..target {
                let Some(evicted_file) = state.evict_one_clock() else {
                    break;
                };
                evicted_files.push(evicted_file);
            }
        }
        let evicted_count = evicted_files.len();
        drop(evicted_files);
        if evicted_count > 0 {
            self.evictions
                .fetch_add(evicted_count as u64, Ordering::Relaxed);
        }
        evicted_count
    }

    pub fn stats(&self) -> FdCacheStats {
        let open_fds = self.shards.iter().map(|s| s.state.read().index.len()).sum();
        FdCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            open_fds,
        }
    }
}

#[inline]
fn retry_on_fd_exhausted<T>(
    fd_cache: &FdCache,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    match op() {
        Ok(v) => Ok(v),
        Err(e) if is_fd_exhausted(&e) && fd_cache.evict_for_emfile() > 0 => op(),
        Err(e) => Err(e),
    }
}

pub fn pread_exact_into(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let off = offset
            .checked_add(filled as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pread offset overflow"))?;
        match file.read_at(&mut buf[filled..], off) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during pread",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn pread_exact(file: &File, offset: u64, target: usize) -> io::Result<Bytes> {
    let mut buf = vec![0u8; target];
    pread_exact_into(file, offset, &mut buf)?;
    Ok(Bytes::from(buf))
}

/// Writes `buf` completely starting at `offset` via `pwrite` (`FileExt::write_at`) without
/// modifying `file`'s seek cursor.
pub fn pwrite_all_at(file: &File, offset: u64, mut buf: &[u8]) -> io::Result<()> {
    let mut cur = offset;
    while !buf.is_empty() {
        match file.write_at(buf, cur) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_at wrote 0 bytes",
                ));
            }
            Ok(n) => {
                cur = cur
                    .checked_add(n as u64)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pwrite offset overflow"))?;
                buf = &buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Copies `len` bytes from `src` starting at offset `0` to `dst` starting at `dst_offset`
/// without mutating either file's seek cursor. Uses Linux `copy_file_range` when supported and
/// falls back seamlessly to `pread_exact_into` + `pwrite_all_at`.
pub fn copy_file_range_to_offset(
    src: &File,
    dst: &File,
    dst_offset: u64,
    len: u64,
    scratch: &mut [u8],
) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let mut src_pos: u64 = 0;
    let mut dst_pos: u64 = dst_offset;
    let mut rem = len;

    #[cfg(target_os = "linux")]
    {
        let mut src_off: libc::loff_t = 0;
        let mut dst_off = libc::loff_t::try_from(dst_offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dst offset overflow"))?;
        let mut fallback = false;
        while rem > 0 {
            let chunk = usize::try_from(rem).unwrap_or(usize::MAX);
            // SAFETY: `src` and `dst` are valid open file descriptors and `src_off`/`dst_off` are valid mutable offsets.
            let rc = unsafe {
                libc::copy_file_range(
                    src.as_raw_fd(),
                    &mut src_off,
                    dst.as_raw_fd(),
                    &mut dst_off,
                    chunk,
                    0,
                )
            };
            if rc > 0 {
                let n = rc as u64;
                rem = rem.saturating_sub(n);
                src_pos = u64::try_from(src_off)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "src offset negative"))?;
                dst_pos = u64::try_from(dst_off)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dst offset negative"))?;
                continue;
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during copy_file_range",
                ));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                err.raw_os_error(),
                Some(
                    libc::EXDEV
                        | libc::ENOSYS
                        | libc::EINVAL
                        | libc::EOPNOTSUPP
                        | libc::EBADF
                        | libc::EPERM
                )
            ) {
                fallback = true;
                break;
            }
            return Err(err);
        }
        if !fallback {
            return Ok(());
        }
    }

    let mut owned_scratch;
    let buf: &mut [u8] = if scratch.is_empty() {
        owned_scratch = vec![0u8; 64 * 1024];
        &mut owned_scratch
    } else {
        scratch
    };
    while rem > 0 {
        let chunk = rem.min(buf.len() as u64) as usize;
        pread_exact_into(src, src_pos, &mut buf[..chunk])?;
        pwrite_all_at(dst, dst_pos, &buf[..chunk])?;
        src_pos = src_pos
            .checked_add(chunk as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "src offset overflow"))?;
        dst_pos = dst_pos
            .checked_add(chunk as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "dst offset overflow"))?;
        rem -= chunk as u64;
    }
    Ok(())
}

/// Hints the kernel to drop 4 KiB-aligned interior page cache pages in `[offset, offset + len)`
/// via `POSIX_FADV_DONTNEED`, leaving partial boundary pages shared with adjacent needles intact.
pub fn advise_dontneed_range(file: &File, offset: u64, len: u64) {
    #[cfg(target_os = "linux")]
    {
        const PAGE: u64 = 4096;
        if len < PAGE {
            return;
        }
        let Some(aligned_start) = offset.checked_add(PAGE - 1).map(|v| v & !(PAGE - 1)) else {
            return;
        };
        let Some(end_raw) = offset.checked_add(len) else {
            return;
        };
        let aligned_end = end_raw & !(PAGE - 1);
        if aligned_end <= aligned_start {
            return;
        }
        let Ok(off) = libc::off_t::try_from(aligned_start) else {
            return;
        };
        let Ok(advice_len) = libc::off_t::try_from(aligned_end - aligned_start) else {
            return;
        };
        // SAFETY: `file` is a valid open descriptor and `off`/`advice_len` are valid `off_t` values.
        let _ = unsafe { libc::posix_fadvise(file.as_raw_fd(), off, advice_len, libc::POSIX_FADV_DONTNEED) };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, len);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub total_inodes: u64,
    pub free_inodes: u64,
    pub available_inodes: u64,
}

pub fn statvfs(path: &Path) -> io::Result<DiskStats> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    // SAFETY: `st` is zero-initialized and `c_path` is a valid NUL-terminated string.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    Ok(DiskStats {
        total_bytes: (st.f_blocks as u64).saturating_mul(frsize),
        free_bytes: (st.f_bfree as u64).saturating_mul(frsize),
        available_bytes: (st.f_bavail as u64).saturating_mul(frsize),
        total_inodes: st.f_files as u64,
        free_inodes: st.f_ffree as u64,
        available_inodes: st.f_favail as u64,
    })
}

pub fn sync_dir(dir: &Path) -> io::Result<()> {
    let f = OpenOptions::new().read(true).open(dir)?;
    f.sync_all()
}

#[inline]
pub fn file_allocated_bytes(meta: &fs::Metadata) -> u64 {
    meta.blocks().saturating_mul(512)
}

/// Atomically renames `src` to `dst` failing with `ErrorKind::AlreadyExists` if `dst` exists.
pub fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "src contains NUL byte"))?;
    let dst_c = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dst contains NUL byte"))?;
    // SAFETY: valid NUL-terminated path strings passed to Linux `SYS_renameat2`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            src_c.as_ptr(),
            libc::AT_FDCWD,
            dst_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EEXIST) => Err(io::Error::new(io::ErrorKind::AlreadyExists, err)),
        Some(libc::ENOSYS | libc::EINVAL) => {
            if dst.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "destination already exists",
                ));
            }
            fs::rename(src, dst)
        }
        _ => Err(err),
    }
}

/// Punches a hole strictly inside the 4 KiB-aligned interior of a deleted needle's payload,
/// leaving the `needle_header_len`-byte needle header and adjacent needles untouched so linear
/// scanning stays valid.
///
/// Returns the number of bytes punched (or `0` if smaller than an aligned interior page or
/// unsupported by the underlying filesystem).
pub fn punch_hole_interior(
    file: &File,
    needle_offset: u64,
    needle_header_len: u64,
    payload_len: u64,
) -> io::Result<u64> {
    const PAGE: u64 = 4096;
    let payload_start = needle_offset
        .checked_add(needle_header_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "needle start overflow"))?;
    let payload_end = payload_start
        .checked_add(payload_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "needle end overflow"))?;

    let aligned_start = match payload_start.checked_add(PAGE - 1) {
        Some(v) => v & !(PAGE - 1),
        None => return Ok(0),
    };
    let aligned_end = payload_end & !(PAGE - 1);
    if aligned_end <= aligned_start {
        return Ok(0);
    }

    let len = aligned_end - aligned_start;
    let off_i64 = libc::off_t::try_from(aligned_start)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch offset overflow"))?;
    let len_i64 = libc::off_t::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch length overflow"))?;

    // SAFETY: `file` is a valid open writable descriptor and offsets are checked `off_t` values.
    let rc = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            off_i64,
            len_i64,
        )
    };
    if rc == 0 {
        return Ok(len);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOSYS)
    ) {
        PUNCH_UNSUPPORTED_LOGGED.get_or_init(|| {
            tracing::warn!(error = %err, "filesystem does not support FALLOC_FL_PUNCH_HOLE; skipping hole punch");
        });
        return Ok(0);
    }
    Err(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn fd_cache_hits_evicts_and_respects_epoch_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = Vec::new();
        for i in 0..8 {
            let p = dir.path().join(format!("pack-{i}.mrpk"));
            let mut f = File::create(&p).unwrap();
            f.write_all(format!("payload-{i}").as_bytes()).unwrap();
            paths.push(p);
        }

        let cache = FdCache::new(4);
        for p in &paths {
            let f = cache.open_or_get(p).unwrap();
            let got = pread_exact(&f, 0, 9).unwrap();
            assert_eq!(got.len(), 9);
        }
        let st = cache.stats();
        assert_eq!(st.misses, 8);
        assert!(st.evictions >= 4);
        assert!(st.open_fds <= 4);

        // Hit existing entry
        let last = paths.last().unwrap();
        let _ = cache.open_or_get(last).unwrap();
        assert_eq!(cache.stats().hits, 1);
        let cached = cache.get_cached(last).unwrap();
        assert_eq!(pread_exact(&cached, 0, 9).unwrap().len(), 9);
        assert_eq!(cache.stats().hits, 2);
        // `get_cached` miss must not bump `misses`.
        let missing_path = dir.path().join("does-not-exist.mrpk");
        let misses_before = cache.stats().misses;
        assert!(cache.get_cached(&missing_path).is_none());
        assert_eq!(cache.stats().misses, misses_before);

        // Epoch invalidation rejects stale concurrent insert
        let p0 = &paths[0];
        let epoch_before = match cache.get_or_epoch(p0) {
            Ok(_) => {
                cache.invalidate(p0);
                match cache.get_or_epoch(p0) {
                    Err(e) => e,
                    Ok(_) => unreachable!(),
                }
            }
            Err(e) => e,
        };
        let f0 = File::open(p0).unwrap();
        cache.invalidate(p0);
        cache.insert(p0.clone(), Arc::new(f0), epoch_before);
        assert!(cache.get_or_epoch(p0).is_err());

        // invalidate_prefix drops everything under dir
        cache.invalidate_prefix(dir.path());
        assert_eq!(cache.stats().open_fds, 0);
    }

    #[test]
    fn statvfs_and_rename_noreplace_work() {
        let dir = tempfile::tempdir().unwrap();
        let ds = statvfs(dir.path()).unwrap();
        assert!(ds.total_bytes > 0);

        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::write(&src, b"a").unwrap();
        fs::write(&dst, b"b").unwrap();

        let err = rename_noreplace(&src, &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&dst).unwrap(), b"b");

        let dst2 = dir.path().join("dst2");
        rename_noreplace(&src, &dst2).unwrap();
        assert_eq!(fs::read(&dst2).unwrap(), b"a");
        assert!(!src.exists());
    }

    #[test]
    fn punch_hole_preserves_header_and_adjacent_data() {
        use crate::storage::pack_format::NEEDLE_HEADER_LEN_V1;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("hole.mrpk");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&p)
            .unwrap();

        let hdr_start = 16u64;
        let hdr_len = NEEDLE_HEADER_LEN_V1 as u64;
        let payload_len = 2 * 1024 * 1024u64; // 2 MiB
        f.write_all(&vec![0x11u8; hdr_start as usize]).unwrap();
        f.write_all(&[0x22u8; NEEDLE_HEADER_LEN_V1]).unwrap();
        f.write_all(&vec![0x33u8; payload_len as usize]).unwrap();
        f.write_all(&vec![0x44u8; 256]).unwrap();
        f.sync_data().unwrap();

        let punched = punch_hole_interior(&f, hdr_start, hdr_len, payload_len).unwrap();
        // Either succeeds punching ~2 MiB minus partial pages, or filesystem returns EOPNOTSUPP -> 0
        if punched > 0 {
            assert!(punched >= payload_len - 8192);
        }
        // Header and trailing data must be completely untouched!
        let hdr_bytes = pread_exact(&f, hdr_start, NEEDLE_HEADER_LEN_V1).unwrap();
        assert!(hdr_bytes.iter().all(|&b| b == 0x22));
        let trail_bytes = pread_exact(&f, hdr_start + hdr_len + payload_len, 256).unwrap();
        assert!(trail_bytes.iter().all(|&b| b == 0x44));
    }

    #[test]
    fn punch_hole_v2_header_crossing_page_boundary_starts_at_8192() {
        use crate::storage::pack_format::NEEDLE_HEADER_LEN_V2;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("hole-v2.mrpk");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&p)
            .unwrap();

        // Header starts at 4032 and spans 80 bytes (`4032..4112`), crossing the 4096 page boundary.
        // Punching MUST start at 8192 (NOT 4096) so header bytes 64..80 remain untouched.
        let hdr_start = 4032u64;
        let hdr_len = NEEDLE_HEADER_LEN_V2 as u64;
        let payload_len = 2 * 1024 * 1024u64;
        f.write_all(&vec![0x11u8; hdr_start as usize]).unwrap();
        f.write_all(&[0x22u8; NEEDLE_HEADER_LEN_V2]).unwrap();
        f.write_all(&vec![0x33u8; payload_len as usize]).unwrap();
        f.write_all(&vec![0x44u8; 256]).unwrap();
        f.sync_data().unwrap();

        let payload_end = hdr_start + hdr_len + payload_len;
        let expected_aligned_start = 8192u64;
        let expected_aligned_end = payload_end & !4095u64;

        let punched = punch_hole_interior(&f, hdr_start, hdr_len, payload_len).unwrap();
        if punched > 0 {
            assert_eq!(punched, expected_aligned_end - expected_aligned_start);
        }

        let hdr_bytes = pread_exact(&f, hdr_start, NEEDLE_HEADER_LEN_V2).unwrap();
        assert!(hdr_bytes.iter().all(|&b| b == 0x22));
        let first_payload_tail =
            pread_exact(&f, hdr_start + hdr_len, (8192 - (hdr_start + hdr_len)) as usize).unwrap();
        assert!(first_payload_tail.iter().all(|&b| b == 0x33));
        let trail_bytes = pread_exact(&f, payload_end, 256).unwrap();
        assert!(trail_bytes.iter().all(|&b| b == 0x44));
    }

    #[test]
    fn pwrite_copy_file_range_and_dontneed_work_at_unaligned_offsets() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("src.bin");
        let dst_path = dir.path().join("dst.bin");

        let mut payload = vec![0u8; 200 * 1024 + 313];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }
        fs::write(&src_path, &payload).unwrap();

        let src_f = OpenOptions::new().read(true).open(&src_path).unwrap();
        let mut dst_f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&dst_path)
            .unwrap();
        dst_f.write_all(&vec![0xAAu8; 777]).unwrap();

        let dst_offset = 777u64;
        let mut scratch = vec![0u8; 16 * 1024];
        copy_file_range_to_offset(&src_f, &dst_f, dst_offset, payload.len() as u64, &mut scratch)
            .unwrap();

        let prefix_marker = b"NEEDLEHDR";
        pwrite_all_at(&dst_f, 123, prefix_marker).unwrap();
        dst_f.sync_data().unwrap();

        advise_dontneed_range(&dst_f, dst_offset, payload.len() as u64);

        let copied = pread_exact(&dst_f, dst_offset, payload.len()).unwrap();
        assert_eq!(copied.as_ref(), payload.as_slice());
        let hdr_got = pread_exact(&dst_f, 123, prefix_marker.len()).unwrap();
        assert_eq!(hdr_got.as_ref(), prefix_marker);
    }
}
