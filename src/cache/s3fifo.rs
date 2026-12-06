//! Bounded scan-resistant sharded S3-FIFO read cache (`10%` Small FIFO, `90%` Main FIFO, Ghost ring).
//!
//! Used by both local pack storage and S3 repositories to cache hot metadata (`config`, `keys`,
//! `snapshots`, `index`) and range slices up to [`CACHE_MAX_RANGE_BYTES`] (`256 KiB`), while
//! letting multi-MiB restore streams bypass cache eviction thrash.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::RwLock;
use serde::Serialize;

use crate::storage::{ObjectKind, ObjectRepo};

/// Maximum slice/object length cached in [`S3FifoCache`] (`256 KiB`).
pub const CACHE_MAX_RANGE_BYTES: u64 = 256 * 1024;

const MIN_SHARD_BYTES: usize = 2 * 1024 * 1024;
const MAX_SHARDS: usize = 64;

/// Target object identity inside a repository for cache keying.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheTarget {
    /// Local `.mrpk` volume (`offset` is absolute offset in `pack-<vol_id>.mrpk`).
    LocalVol(u64),
    /// S3 object (`sha256 == [0; 32]` for `ObjectKind::Config`).
    S3Object {
        kind: ObjectKind,
        sha256: [u8; 32],
    },
}

/// Read cache lookup key scoped to a repository, target object/pack, byte offset, and length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub repo: Arc<ObjectRepo>,
    pub target: CacheTarget,
    pub offset: u64,
    pub len: u32,
}

impl CacheKey {
    #[inline]
    pub fn local_slice(repo: Arc<ObjectRepo>, vol_id: u64, abs_offset: u64, len: u32) -> Self {
        Self {
            repo,
            target: CacheTarget::LocalVol(vol_id),
            offset: abs_offset,
            len,
        }
    }

    #[inline]
    pub fn s3_slice(
        repo: Arc<ObjectRepo>,
        kind: ObjectKind,
        sha256: [u8; 32],
        offset: u64,
        len: u32,
    ) -> Self {
        Self {
            repo,
            target: CacheTarget::S3Object { kind, sha256 },
            offset,
            len,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueKind {
    Small,
    Main,
}

struct CacheEntry {
    data: Bytes,
    queue: QueueKind,
    freq: AtomicU8,
}

/// Queue tier where a cache hit occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheHitTier {
    Small,
    Main,
}

/// Point-in-time S3-FIFO cache occupancy and hit/eviction telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CacheDetailedStats {
    pub max_bytes: usize,
    pub small_bytes: usize,
    pub small_budget: usize,
    pub main_bytes: usize,
    pub main_budget: usize,
    pub entries: usize,
    pub small_entries: usize,
    pub main_entries: usize,
    pub ghost_entries: usize,
    pub ghost_cap: usize,
    pub hits_small: u64,
    pub hits_main: u64,
    pub misses: u64,
    pub evictions: u64,
    pub promotions: u64,
    pub ghost_hits: u64,
}

fn choose_shard_count(max_bytes: usize) -> usize {
    if max_bytes < MIN_SHARD_BYTES * 2 {
        1
    } else {
        let raw = (max_bytes / MIN_SHARD_BYTES).min(MAX_SHARDS);
        1usize << raw.ilog2()
    }
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn hash_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    for chunk in bytes.chunks(8) {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        h = mix64(h ^ u64::from_le_bytes(buf));
    }
    h
}

#[repr(align(64))]
struct CacheShard {
    max_bytes: usize,
    small_budget: usize,
    main_budget: usize,
    ghost_cap: usize,
    state: RwLock<S3FifoState>,
}

#[derive(Default)]
struct S3FifoState {
    entries: HashMap<CacheKey, CacheEntry>,
    small: VecDeque<CacheKey>,
    main: VecDeque<CacheKey>,
    ghost: VecDeque<CacheKey>,
    ghost_set: HashSet<CacheKey>,
    small_bytes: usize,
    main_bytes: usize,
    evictions: u64,
    promotions: u64,
    ghost_hits: u64,
}

impl CacheShard {
    fn enforce_budgets(&self, g: &mut S3FifoState, evicted_bytes: &mut Vec<Bytes>) {
        while g.small_bytes + g.main_bytes > self.max_bytes
            || (g.small_bytes > self.small_budget && !g.small.is_empty())
        {
            if g.small_bytes > self.small_budget || g.main.is_empty() {
                if !self.evict_small(g, evicted_bytes) {
                    break;
                }
            } else if !self.evict_main(g, evicted_bytes) {
                break;
            }
        }
    }

    fn evict_small(&self, g: &mut S3FifoState, evicted_bytes: &mut Vec<Bytes>) -> bool {
        while let Some(k) = g.small.pop_front() {
            let Some(mut e) = g.entries.remove(&k) else {
                continue;
            };
            let len = e.data.len();
            g.small_bytes = g.small_bytes.saturating_sub(len);
            if *e.freq.get_mut() > 0 {
                *e.freq.get_mut() = 0;
                e.queue = QueueKind::Main;
                g.entries.insert(k.clone(), e);
                g.main.push_back(k);
                g.main_bytes += len;
                g.promotions += 1;
                if g.main_bytes > self.main_budget {
                    self.evict_main(g, evicted_bytes);
                }
                return true;
            } else {
                if g.ghost.len() >= self.ghost_cap
                    && let Some(old_g) = g.ghost.pop_front()
                {
                    g.ghost_set.remove(&old_g);
                }
                if g.ghost_set.insert(k.clone()) {
                    g.ghost.push_back(k);
                }
                g.evictions += 1;
                evicted_bytes.push(e.data);
                return true;
            }
        }
        false
    }

    fn evict_main(&self, g: &mut S3FifoState, evicted_bytes: &mut Vec<Bytes>) -> bool {
        let mut attempts = g.main.len().max(1) * 4;
        while attempts > 0 {
            attempts -= 1;
            let Some(k) = g.main.pop_front() else {
                return false;
            };
            let Some(mut e) = g.entries.remove(&k) else {
                continue;
            };
            if *e.freq.get_mut() > 0 {
                *e.freq.get_mut() -= 1;
                g.entries.insert(k.clone(), e);
                g.main.push_back(k);
            } else {
                g.main_bytes = g.main_bytes.saturating_sub(e.data.len());
                g.evictions += 1;
                evicted_bytes.push(e.data);
                return true;
            }
        }
        false
    }
}

/// Bounded scan-resistant S3-FIFO read cache (`10%` Small FIFO, `90%` Main FIFO, Ghost ring),
/// partitioned into cache-line-aligned power-of-two shards.
pub struct S3FifoCache {
    max_bytes: usize,
    small_budget: usize,
    main_budget: usize,
    ghost_cap: usize,
    shard_mask: usize,
    shards: Box<[CacheShard]>,
    hits_small: AtomicU64,
    hits_main: AtomicU64,
    misses: AtomicU64,
}

impl S3FifoCache {
    pub fn new(max_bytes: usize) -> Self {
        Self::with_shards(max_bytes, choose_shard_count(max_bytes))
    }

    pub fn with_shards(max_bytes: usize, requested_shards: usize) -> Self {
        let num_shards = if max_bytes == 0 {
            1
        } else {
            let clamped = requested_shards.clamp(1, MAX_SHARDS);
            1usize << clamped.ilog2()
        };
        let total_small = max_bytes / 10;
        let total_main = max_bytes.saturating_sub(total_small);
        let total_ghost_cap = (max_bytes / 4096).clamp(1024, 131_072);

        let mut shards = Vec::with_capacity(num_shards);
        for i in 0..num_shards {
            let small_budget =
                total_small / num_shards + usize::from(i < total_small % num_shards);
            let main_budget = total_main / num_shards + usize::from(i < total_main % num_shards);
            let shard_max = small_budget + main_budget;
            let ghost_cap = (total_ghost_cap / num_shards
                + usize::from(i < total_ghost_cap % num_shards))
            .max(1);
            shards.push(CacheShard {
                max_bytes: shard_max,
                small_budget,
                main_budget,
                ghost_cap,
                state: RwLock::new(S3FifoState::default()),
            });
        }

        Self {
            max_bytes,
            small_budget: total_small,
            main_budget: total_main,
            ghost_cap: total_ghost_cap,
            shard_mask: num_shards - 1,
            shards: shards.into_boxed_slice(),
            hits_small: AtomicU64::new(0),
            hits_main: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.max_bytes > 0
    }

    #[inline]
    fn shard_index(&self, key: &CacheKey) -> usize {
        let mut h = hash_bytes(0x517c_c1b7_2722_0a95, key.repo.group.as_bytes());
        h = mix64(h ^ 0xff);
        h = hash_bytes(h, key.repo.repo.as_bytes());
        h = match key.target {
            CacheTarget::LocalVol(vol_id) => mix64(h ^ vol_id ^ 0x9e37_79b9_7f4a_7c15),
            CacheTarget::S3Object { kind, sha256 } => {
                let h = mix64(h ^ (kind as u64) ^ 0xc2b2_ae3d_27d4_eb4f);
                hash_bytes(h, &sha256)
            }
        };
        h = mix64(h ^ key.offset);
        h = mix64(h ^ (key.len as u64));
        (h as usize) & self.shard_mask
    }

    pub fn stats(&self) -> (usize, usize, u64) {
        let mut small_bytes = 0usize;
        let mut main_bytes = 0usize;
        let mut evictions = 0u64;
        for shard in &self.shards {
            let g = shard.state.read();
            small_bytes += g.small_bytes;
            main_bytes += g.main_bytes;
            evictions += g.evictions;
        }
        (small_bytes, main_bytes, evictions)
    }

    pub fn detailed_stats(&self) -> CacheDetailedStats {
        let mut small_bytes = 0usize;
        let mut main_bytes = 0usize;
        let mut entries = 0usize;
        let mut small_entries = 0usize;
        let mut main_entries = 0usize;
        let mut ghost_entries = 0usize;
        let mut evictions = 0u64;
        let mut promotions = 0u64;
        let mut ghost_hits = 0u64;

        for shard in &self.shards {
            let g = shard.state.read();
            small_bytes += g.small_bytes;
            main_bytes += g.main_bytes;
            entries += g.entries.len();
            small_entries += g.small.len();
            main_entries += g.main.len();
            ghost_entries += g.ghost.len();
            evictions += g.evictions;
            promotions += g.promotions;
            ghost_hits += g.ghost_hits;
        }

        CacheDetailedStats {
            max_bytes: self.max_bytes,
            small_bytes,
            small_budget: self.small_budget,
            main_bytes,
            main_budget: self.main_budget,
            entries,
            small_entries,
            main_entries,
            ghost_entries,
            ghost_cap: self.ghost_cap,
            hits_small: self.hits_small.load(Ordering::Relaxed),
            hits_main: self.hits_main.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions,
            promotions,
            ghost_hits,
        }
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let (old_entries, old_small, old_main, old_ghost, old_ghost_set) = {
                let mut g = shard.state.write();
                g.small_bytes = 0;
                g.main_bytes = 0;
                (
                    std::mem::take(&mut g.entries),
                    std::mem::take(&mut g.small),
                    std::mem::take(&mut g.main),
                    std::mem::take(&mut g.ghost),
                    std::mem::take(&mut g.ghost_set),
                )
            };
            drop(old_entries);
            drop(old_small);
            drop(old_main);
            drop(old_ghost);
            drop(old_ghost_set);
        }
    }

    pub fn invalidate_repo(&self, repo: &ObjectRepo) {
        self.invalidate_where(|k| k.repo.as_ref() == repo);
    }

    pub fn invalidate_vol(&self, repo: &ObjectRepo, vol_id: u64) {
        self.invalidate_where(|k| {
            k.repo.as_ref() == repo && matches!(k.target, CacheTarget::LocalVol(v) if v == vol_id)
        });
    }

    pub fn invalidate_s3_object(&self, repo: &ObjectRepo, kind: ObjectKind, sha256: [u8; 32]) {
        self.invalidate_where(|k| {
            k.repo.as_ref() == repo
                && matches!(
                    k.target,
                    CacheTarget::S3Object { kind: kk, sha256: ss } if kk == kind && ss == sha256
                )
        });
    }

    fn invalidate_where<F>(&self, mut pred: F)
    where
        F: FnMut(&CacheKey) -> bool,
    {
        if self.max_bytes == 0 {
            return;
        }
        for shard in &self.shards {
            let mut dropped = Vec::new();
            {
                let mut g = shard.state.write();
                let st = &mut *g;
                let mut small_sub = 0usize;
                let mut main_sub = 0usize;
                let mut removed = false;
                st.entries.retain(|k, e| {
                    if pred(k) {
                        removed = true;
                        match e.queue {
                            QueueKind::Small => small_sub += e.data.len(),
                            QueueKind::Main => main_sub += e.data.len(),
                        }
                        dropped.push(std::mem::take(&mut e.data));
                        false
                    } else {
                        true
                    }
                });
                if removed {
                    st.small_bytes = st.small_bytes.saturating_sub(small_sub);
                    st.main_bytes = st.main_bytes.saturating_sub(main_sub);
                    let entries = &st.entries;
                    st.small.retain(|k| entries.contains_key(k));
                    st.main.retain(|k| entries.contains_key(k));
                }
                let mut ghost_removed = false;
                st.ghost_set.retain(|k| {
                    if pred(k) {
                        ghost_removed = true;
                        false
                    } else {
                        true
                    }
                });
                if ghost_removed {
                    let ghost_set = &st.ghost_set;
                    st.ghost.retain(|k| ghost_set.contains(k));
                }
            }
            drop(dropped);
        }
    }

    pub fn get(&self, key: &CacheKey) -> Option<(Bytes, CacheHitTier)> {
        if self.max_bytes == 0 {
            return None;
        }
        let shard = &self.shards[self.shard_index(key)];
        let g = shard.state.read();
        let Some(entry) = g.entries.get(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let cur = entry.freq.load(Ordering::Relaxed);
        if cur < 3 {
            entry.freq.store(cur + 1, Ordering::Relaxed);
        }
        let tier = match entry.queue {
            QueueKind::Small => {
                self.hits_small.fetch_add(1, Ordering::Relaxed);
                CacheHitTier::Small
            }
            QueueKind::Main => {
                self.hits_main.fetch_add(1, Ordering::Relaxed);
                CacheHitTier::Main
            }
        };
        Some((entry.data.clone(), tier))
    }

    pub fn insert(&self, key: CacheKey, data: Bytes) {
        if self.max_bytes == 0 {
            return;
        }
        let shard = &self.shards[self.shard_index(&key)];
        if data.len() > (shard.max_bytes / 4).max(1) {
            return;
        }

        let mut evicted_bytes = Vec::with_capacity(4);
        {
            let mut g = shard.state.write();
            if let Some(existing) = g.entries.get_mut(&key) {
                let new_len = data.len();
                let old_data = std::mem::replace(&mut existing.data, data);
                let old_len = old_data.len();
                let q = existing.queue;
                let freq = existing.freq.get_mut();
                *freq = (*freq).saturating_add(1).min(3);
                evicted_bytes.push(old_data);
                match q {
                    QueueKind::Small => {
                        g.small_bytes = g.small_bytes.saturating_sub(old_len) + new_len;
                    }
                    QueueKind::Main => {
                        g.main_bytes = g.main_bytes.saturating_sub(old_len) + new_len;
                    }
                }
                shard.enforce_budgets(&mut g, &mut evicted_bytes);
            } else {
                let in_ghost = g.ghost_set.remove(&key);
                let sz = data.len();
                if in_ghost {
                    g.ghost_hits += 1;
                    g.entries.insert(
                        key.clone(),
                        CacheEntry {
                            data,
                            queue: QueueKind::Main,
                            freq: AtomicU8::new(0),
                        },
                    );
                    g.main.push_back(key);
                    g.main_bytes += sz;
                } else {
                    g.entries.insert(
                        key.clone(),
                        CacheEntry {
                            data,
                            queue: QueueKind::Small,
                            freq: AtomicU8::new(0),
                        },
                    );
                    g.small.push_back(key);
                    g.small_bytes += sz;
                }
                shard.enforce_budgets(&mut g, &mut evicted_bytes);
            }
        }
        drop(evicted_bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_repo(group: &str, repo: &str) -> Arc<ObjectRepo> {
        Arc::new(ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        })
    }

    #[test]
    fn s3fifo_scan_resistance() {
        let cache = S3FifoCache::new(1024);
        let r = test_repo("g", "r");

        for i in 0..10u64 {
            let k = CacheKey::local_slice(Arc::clone(&r), 1, i * 64, 64);
            cache.insert(k.clone(), Bytes::from(vec![i as u8; 64]));
            assert!(cache.get(&k).is_some());
        }

        for scan in 1000..2000u64 {
            let k = CacheKey::local_slice(Arc::clone(&r), 2, scan * 64, 64);
            cache.insert(k, Bytes::from(vec![0xaa; 64]));
        }

        let mut survived = 0;
        for i in 0..10u64 {
            let k = CacheKey::local_slice(Arc::clone(&r), 1, i * 64, 64);
            if cache.get(&k).is_some() {
                survived += 1;
            }
        }
        assert!(
            survived >= 9,
            "expected hot Main items to resist scan pollution, got {survived}/10"
        );

        let ds = cache.detailed_stats();
        assert_eq!(ds.max_bytes, 1024);
        assert!(ds.promotions > 0);
        assert!(ds.evictions > 0);
        assert!(ds.ghost_entries > 0);
        assert_eq!(ds.entries, ds.small_entries + ds.main_entries);
        assert!(ds.hits_small > 0);
        assert!(ds.hits_main > 0);

        cache.clear();
        let ds2 = cache.detailed_stats();
        assert_eq!(ds2.entries, 0);
        assert_eq!(ds2.small_bytes, 0);
        assert_eq!(ds2.main_bytes, 0);
        assert_eq!(ds2.ghost_entries, 0);
    }

    #[test]
    fn s3fifo_ghost_hit_readmits_into_main() {
        let cache = S3FifoCache::new(1000);
        let r = test_repo("g", "r");
        let k0 = CacheKey::local_slice(Arc::clone(&r), 1, 0, 60);
        cache.insert(k0.clone(), Bytes::from(vec![1u8; 60]));
        cache.insert(
            CacheKey::local_slice(Arc::clone(&r), 1, 100, 60),
            Bytes::from(vec![2u8; 60]),
        );
        assert!(cache.get(&k0).is_none());
        cache.insert(k0.clone(), Bytes::from(vec![1u8; 60]));
        let (_, tier) = cache.get(&k0).unwrap();
        assert_eq!(tier, CacheHitTier::Main);
        assert_eq!(cache.detailed_stats().ghost_hits, 1);
    }

    #[test]
    fn s3fifo_adaptive_shard_count_and_invalidate() {
        assert_eq!(choose_shard_count(0), 1);
        assert_eq!(choose_shard_count(2 * 1024 * 1024), 1);
        assert_eq!(choose_shard_count(4 * 1024 * 1024), 2);
        assert_eq!(choose_shard_count(8 * 1024 * 1024), 4);
        assert_eq!(choose_shard_count(512 * 1024 * 1024), 64);

        let cache = S3FifoCache::with_shards(256 * 1024, 16);
        let r1 = test_repo("g1", "repoA");
        let r2 = test_repo("g1", "repoB");
        for i in 0..40u64 {
            cache.insert(
                CacheKey::local_slice(Arc::clone(&r1), if i < 20 { 1 } else { 2 }, i * 128, 128),
                Bytes::from(vec![1u8; 128]),
            );
            cache.insert(
                CacheKey::s3_slice(Arc::clone(&r2), ObjectKind::Data, [i as u8; 32], 0, 128),
                Bytes::from(vec![2u8; 128]),
            );
        }

        cache.invalidate_vol(&r1, 1);
        assert!(
            cache
                .get(&CacheKey::local_slice(Arc::clone(&r1), 1, 0, 128))
                .is_none()
        );
        assert!(
            cache
                .get(&CacheKey::local_slice(Arc::clone(&r1), 2, 20 * 128, 128))
                .is_some()
        );

        cache.invalidate_s3_object(&r2, ObjectKind::Data, [5u8; 32]);
        assert!(
            cache
                .get(&CacheKey::s3_slice(
                    Arc::clone(&r2),
                    ObjectKind::Data,
                    [5u8; 32],
                    0,
                    128
                ))
                .is_none()
        );

        cache.invalidate_repo(&r1);
        assert!(
            cache
                .get(&CacheKey::local_slice(Arc::clone(&r1), 2, 20 * 128, 128))
                .is_none()
        );
        assert!(
            cache
                .get(&CacheKey::s3_slice(
                    Arc::clone(&r2),
                    ObjectKind::Data,
                    [6u8; 32],
                    0,
                    128
                ))
                .is_some()
        );

        let ds = cache.detailed_stats();
        assert_eq!(ds.entries, ds.small_entries + ds.main_entries);
    }

    #[test]
    fn s3fifo_sharded_concurrent_stress() {
        let cache = Arc::new(S3FifoCache::with_shards(256 * 1024, 16));
        let repo = test_repo("stress", "repo");
        let mut handles = Vec::with_capacity(8);
        for tid in 0..8u64 {
            let c = Arc::clone(&cache);
            let r = Arc::clone(&repo);
            handles.push(std::thread::spawn(move || {
                for step in 0..2_000u64 {
                    let key_id = (tid * 131 + step) % 600;
                    let key = if step.is_multiple_of(2) {
                        CacheKey::local_slice(Arc::clone(&r), 1 + (key_id % 4), key_id * 64, 256)
                    } else {
                        CacheKey::s3_slice(
                            Arc::clone(&r),
                            ObjectKind::Data,
                            [(key_id & 0xff) as u8; 32],
                            0,
                            256,
                        )
                    };
                    if step.is_multiple_of(2) {
                        let len = 128 + ((step as usize * 37) % 384);
                        c.insert(key.clone(), Bytes::from(vec![(tid ^ step) as u8; len]));
                    }
                    if let Some((buf, _tier)) = c.get(&key) {
                        assert!(!buf.is_empty());
                    }
                    if tid == 0 && step > 0 && step % 500 == 0 {
                        c.clear();
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let ds = cache.detailed_stats();
        assert_eq!(ds.entries, ds.small_entries + ds.main_entries);
        assert!(ds.small_bytes + ds.main_bytes <= ds.max_bytes);
    }
}
