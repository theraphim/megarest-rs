use std::path::Path;
use std::sync::Arc;

use efstore::common::{FileEntry, Index, VolumeInfo, VolumeLocation};
use efstore::error::{Error, Result};
use redb::{Database, ReadableTable, TableDefinition};

const FILE_ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("file_entries");
const VOLUME_INFO: TableDefinition<i64, &[u8]> = TableDefinition::new("volume_info");
const LOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("locks");

/// redb-backed Index implementation for efstore.
pub struct RedbIndex {
    db: Arc<Database>,
}

impl RedbIndex {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Database::create(path).map_err(|e| Error::Index(Box::new(e)))?;

        // Create tables if they don't exist.
        let txn = db.begin_write().map_err(|e| Error::Index(Box::new(e)))?;
        {
            let _ = txn.open_table(FILE_ENTRIES).map_err(|e| Error::Index(Box::new(e)))?;
            let _ = txn.open_table(VOLUME_INFO).map_err(|e| Error::Index(Box::new(e)))?;
            let _ = txn.open_table(LOCKS).map_err(|e| Error::Index(Box::new(e)))?;
        }
        txn.commit().map_err(|e| Error::Index(Box::new(e)))?;

        Ok(Self { db: Arc::new(db) })
    }

    #[allow(dead_code)]
    pub fn db(&self) -> &Database {
        &self.db
    }

    /// Create a second handle sharing the same database, for passing to Root.
    pub fn clone_for_root(&self) -> RedbIndex {
        RedbIndex {
            db: self.db.clone(),
        }
    }

    // --- Lock operations (bypass efstore, stored directly in redb) ---

    pub fn put_lock(&self, id: &[u8], data: &[u8]) -> Result<()> {
        let txn = self.db.begin_write().map_err(|e| Error::Index(Box::new(e)))?;
        {
            let mut table = txn.open_table(LOCKS).map_err(|e| Error::Index(Box::new(e)))?;
            table
                .insert(id, data)
                .map_err(|e| Error::Index(Box::new(e)))?;
        }
        txn.commit().map_err(|e| Error::Index(Box::new(e)))?;
        Ok(())
    }

    pub fn get_lock(&self, id: &[u8]) -> Result<Option<Vec<u8>>> {
        let txn = self.db.begin_read().map_err(|e| Error::Index(Box::new(e)))?;
        let table = txn.open_table(LOCKS).map_err(|e| Error::Index(Box::new(e)))?;
        match table.get(id) {
            Ok(Some(v)) => Ok(Some(v.value().to_vec())),
            Ok(None) => Ok(None),
            Err(e) => Err(Error::Index(Box::new(e))),
        }
    }

    pub fn delete_lock(&self, id: &[u8]) -> Result<()> {
        let txn = self.db.begin_write().map_err(|e| Error::Index(Box::new(e)))?;
        {
            let mut table = txn.open_table(LOCKS).map_err(|e| Error::Index(Box::new(e)))?;
            table
                .remove(id)
                .map_err(|e| Error::Index(Box::new(e)))?;
        }
        txn.commit().map_err(|e| Error::Index(Box::new(e)))?;
        Ok(())
    }

    pub fn list_locks(&self) -> Result<Vec<(Vec<u8>, usize)>> {
        let txn = self.db.begin_read().map_err(|e| Error::Index(Box::new(e)))?;
        let table = txn.open_table(LOCKS).map_err(|e| Error::Index(Box::new(e)))?;
        let mut result = Vec::new();
        let iter = table.iter().map_err(|e| Error::Index(Box::new(e)))?;
        for entry in iter {
            let entry = entry.map_err(|e| Error::Index(Box::new(e)))?;
            let key = entry.0.value().to_vec();
            let size = entry.1.value().len();
            result.push((key, size));
        }
        Ok(result)
    }

    /// Iterate all locks, calling f with (id, data). For checksum verification.
    pub fn for_each_lock(&self, mut f: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        let txn = self.db.begin_read().map_err(|e| Error::Index(Box::new(e)))?;
        let table = txn.open_table(LOCKS).map_err(|e| Error::Index(Box::new(e)))?;
        let iter = table.iter().map_err(|e| Error::Index(Box::new(e)))?;
        for entry in iter {
            let entry = entry.map_err(|e| Error::Index(Box::new(e)))?;
            f(entry.0.value(), entry.1.value())?;
        }
        Ok(())
    }
}

// --- Serialization helpers for FileEntry and VolumeInfo ---

fn encode_file_entry(entry: &FileEntry) -> Vec<u8> {
    let mut buf = Vec::new();
    // Format: [4 bytes extra_meta_len][extra_meta][1 byte has_external][if external: 8+8+8+8 bytes]
    let meta_len = entry.extra_metadata.len() as u32;
    buf.extend_from_slice(&meta_len.to_le_bytes());
    buf.extend_from_slice(&entry.extra_metadata);
    match &entry.external {
        Some(loc) => {
            buf.push(1);
            buf.extend_from_slice(&loc.volume_id.to_le_bytes());
            buf.extend_from_slice(&loc.data_offset.to_le_bytes());
            buf.extend_from_slice(&loc.data_length.to_le_bytes());
            buf.extend_from_slice(&loc.preamble_length.to_le_bytes());
        }
        None => {
            buf.push(0);
        }
    }
    buf
}

fn decode_file_entry(data: &[u8]) -> Option<FileEntry> {
    if data.len() < 5 {
        return None;
    }
    let meta_len = u32::from_le_bytes(data[0..4].try_into().ok()?) as usize;
    let meta_end = 4 + meta_len;
    if data.len() < meta_end + 1 {
        return None;
    }
    let extra_metadata = data[4..meta_end].to_vec();
    let has_external = data[meta_end];
    let external = if has_external == 1 {
        let rest = &data[meta_end + 1..];
        if rest.len() < 32 {
            return None;
        }
        Some(VolumeLocation {
            volume_id: i64::from_le_bytes(rest[0..8].try_into().ok()?),
            data_offset: u64::from_le_bytes(rest[8..16].try_into().ok()?),
            data_length: u64::from_le_bytes(rest[16..24].try_into().ok()?),
            preamble_length: u64::from_le_bytes(rest[24..32].try_into().ok()?),
        })
    } else {
        None
    };
    Some(FileEntry {
        extra_metadata,
        external,
    })
}

fn encode_volume_info(info: &VolumeInfo) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&info.garbage_bytes.to_le_bytes());
    buf[8..16].copy_from_slice(&info.used_bytes.to_le_bytes());
    buf
}

fn decode_volume_info(data: &[u8]) -> Option<VolumeInfo> {
    if data.len() < 16 {
        return None;
    }
    Some(VolumeInfo {
        garbage_bytes: u64::from_le_bytes(data[0..8].try_into().ok()?),
        used_bytes: u64::from_le_bytes(data[8..16].try_into().ok()?),
    })
}

impl Index for RedbIndex {
    async fn get_file_entry(&self, path: &[u8]) -> Result<Option<FileEntry>> {
        let txn = self.db.begin_read().map_err(|e| Error::Index(Box::new(e)))?;
        let table = txn.open_table(FILE_ENTRIES).map_err(|e| Error::Index(Box::new(e)))?;
        match table.get(path) {
            Ok(Some(v)) => Ok(decode_file_entry(v.value())),
            Ok(None) => Ok(None),
            Err(e) => Err(Error::Index(Box::new(e))),
        }
    }

    async fn put_file_entry(&self, path: &[u8], entry: &FileEntry) -> Result<()> {
        let encoded = encode_file_entry(entry);
        let txn = self.db.begin_write().map_err(|e| Error::Index(Box::new(e)))?;
        {
            let mut table = txn.open_table(FILE_ENTRIES).map_err(|e| Error::Index(Box::new(e)))?;
            table
                .insert(path, encoded.as_slice())
                .map_err(|e| Error::Index(Box::new(e)))?;
        }
        txn.commit().map_err(|e| Error::Index(Box::new(e)))?;
        Ok(())
    }

    async fn delete_file_entry(&self, path: &[u8]) -> Result<()> {
        let txn = self.db.begin_write().map_err(|e| Error::Index(Box::new(e)))?;
        {
            let mut table = txn.open_table(FILE_ENTRIES).map_err(|e| Error::Index(Box::new(e)))?;
            table
                .remove(path)
                .map_err(|e| Error::Index(Box::new(e)))?;
        }
        txn.commit().map_err(|e| Error::Index(Box::new(e)))?;
        Ok(())
    }

    async fn iterate_file_entries(
        &self,
        prefix: &[u8],
        f: &mut (dyn FnMut(&[u8], &FileEntry) -> bool + Send),
    ) -> Result<()> {
        let txn = self.db.begin_read().map_err(|e| Error::Index(Box::new(e)))?;
        let table = txn.open_table(FILE_ENTRIES).map_err(|e| Error::Index(Box::new(e)))?;

        // redb range scan: from prefix to prefix with last byte incremented.
        let iter = if prefix.is_empty() {
            table.iter().map_err(|e| Error::Index(Box::new(e)))?
        } else {
            let mut end = prefix.to_vec();
            // Increment the last byte. If it overflows, pop and try again.
            let mut found_end = false;
            while let Some(last) = end.last_mut() {
                if *last < 0xFF {
                    *last += 1;
                    found_end = true;
                    break;
                }
                end.pop();
            }
            if found_end {
                table
                    .range(prefix..end.as_slice())
                    .map_err(|e| Error::Index(Box::new(e)))?
            } else {
                // All 0xFF bytes — scan everything from prefix onwards.
                table
                    .range(prefix..)
                    .map_err(|e| Error::Index(Box::new(e)))?
            }
        };

        for entry in iter {
            let entry = entry.map_err(|e| Error::Index(Box::new(e)))?;
            let key = entry.0.value();
            if !key.starts_with(prefix) {
                break;
            }
            if let Some(fe) = decode_file_entry(entry.1.value()) {
                if !f(key, &fe) {
                    break;
                }
            }
        }
        Ok(())
    }

    async fn get_volume_info(&self, volume_id: i64) -> Result<Option<VolumeInfo>> {
        let txn = self.db.begin_read().map_err(|e| Error::Index(Box::new(e)))?;
        let table = txn.open_table(VOLUME_INFO).map_err(|e| Error::Index(Box::new(e)))?;
        match table.get(volume_id) {
            Ok(Some(v)) => Ok(decode_volume_info(v.value())),
            Ok(None) => Ok(None),
            Err(e) => Err(Error::Index(Box::new(e))),
        }
    }

    async fn put_volume_info(&self, volume_id: i64, info: VolumeInfo) -> Result<()> {
        let encoded = encode_volume_info(&info);
        let txn = self.db.begin_write().map_err(|e| Error::Index(Box::new(e)))?;
        {
            let mut table = txn.open_table(VOLUME_INFO).map_err(|e| Error::Index(Box::new(e)))?;
            table
                .insert(volume_id, encoded.as_slice())
                .map_err(|e| Error::Index(Box::new(e)))?;
        }
        txn.commit().map_err(|e| Error::Index(Box::new(e)))?;
        Ok(())
    }

    async fn delete_volume_info(&self, volume_id: i64) -> Result<()> {
        let txn = self.db.begin_write().map_err(|e| Error::Index(Box::new(e)))?;
        {
            let mut table = txn.open_table(VOLUME_INFO).map_err(|e| Error::Index(Box::new(e)))?;
            table
                .remove(volume_id)
                .map_err(|e| Error::Index(Box::new(e)))?;
        }
        txn.commit().map_err(|e| Error::Index(Box::new(e)))?;
        Ok(())
    }
}
