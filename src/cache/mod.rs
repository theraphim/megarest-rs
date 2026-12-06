//! Read-through bounded caches (S3-FIFO for hot metadata and small range slices).

pub mod s3fifo;

pub use s3fifo::{
    CACHE_MAX_RANGE_BYTES, CacheDetailedStats, CacheHitTier, CacheKey, CacheTarget, S3FifoCache,
};
