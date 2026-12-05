//! Binary codecs and streaming/linear scanners for `.mrpk` pack segments and `deletes.log`.
//!
//! All integers are little-endian and all offsets, payload lengths, and counts are `u64`
//! so multi-GiB pack segments (`1 GiB`, `16 GiB`, `64 GiB+`) operate without `u32` limits.

use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use thiserror::Error;

use super::ObjectKind;

pub const PACK_FILE_MAGIC: [u8; 8] = *b"MRPK0001";
pub const PACK_FILE_HEADER_LEN: usize = 16;

pub const NEEDLE_MAGIC: u32 = 0x4D52_4E44; // "MRND"
pub const NEEDLE_HEADER_LEN: usize = 64;

pub const TOC_MARKER: [u8; 8] = *b"MRTOC001";
pub const TOC_ENTRY_LEN: usize = 64;

pub const PACK_FOOTER_MAGIC: [u8; 8] = *b"MRPKEND1";
pub const PACK_FOOTER_LEN: usize = 32;

pub const DELETES_LOG_MAGIC: [u8; 8] = *b"MRDEL001";
pub const DELETES_LOG_HEADER_LEN: usize = 16;

pub const DELETE_RECORD_MAGIC: u32 = 0x4D52_444C; // "MRDL"
pub const DELETE_RECORD_LEN: usize = 32;

const STREAM_BUF_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("corrupt {what}: {detail}")]
    Corrupt { what: &'static str, detail: String },
}

fn corrupt(what: &'static str, detail: impl Into<String>) -> FormatError {
    FormatError::Corrupt {
        what,
        detail: detail.into(),
    }
}

pub fn pack_filename(vol_id: u64) -> String {
    format!("pack-{vol_id:016x}.mrpk")
}

pub fn parse_pack_filename(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("pack-")?.strip_suffix(".mrpk")?;
    if rest.len() != 16
        || !rest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u64::from_str_radix(rest, 16).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackFileHeader {
    pub vol_id: u64,
}

impl PackFileHeader {
    pub fn encode(&self) -> [u8; PACK_FILE_HEADER_LEN] {
        let mut buf = [0u8; PACK_FILE_HEADER_LEN];
        buf[0..8].copy_from_slice(&PACK_FILE_MAGIC);
        buf[8..16].copy_from_slice(&self.vol_id.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; PACK_FILE_HEADER_LEN]) -> Result<Self, FormatError> {
        if buf[0..8] != PACK_FILE_MAGIC {
            return Err(corrupt("pack file header", "magic mismatch"));
        }
        let vol_id = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        Ok(Self { vol_id })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeedleHeader {
    pub kind: ObjectKind,
    pub id_len: u8,
    pub flags: u16,
    pub seq: u64,
    pub payload_len: u64,
    pub sha256: [u8; 32],
}

impl NeedleHeader {
    pub fn new(kind: ObjectKind, seq: u64, payload_len: u64, sha256: [u8; 32]) -> Result<Self, FormatError> {
        if !kind.is_pack_stored() {
            return Err(corrupt(
                "needle header",
                format!("object kind {kind} cannot be stored in pack files"),
            ));
        }
        let id_len = if kind == ObjectKind::Config { 0 } else { 32 };
        Ok(Self {
            kind,
            id_len,
            flags: 0,
            seq,
            payload_len,
            sha256,
        })
    }

    pub fn encode(&self) -> Result<[u8; NEEDLE_HEADER_LEN], FormatError> {
        validate_pack_kind_and_id_len("needle header", self.kind, self.id_len)?;
        let mut buf = [0u8; NEEDLE_HEADER_LEN];
        buf[0..4].copy_from_slice(&NEEDLE_MAGIC.to_le_bytes());
        buf[4] = self.kind as u8;
        buf[5] = self.id_len;
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.seq.to_le_bytes());
        buf[16..24].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[24..56].copy_from_slice(&self.sha256);
        buf[56..60].copy_from_slice(&0u32.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..60]);
        buf[60..64].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    pub fn decode(buf: &[u8; NEEDLE_HEADER_LEN]) -> Result<Self, FormatError> {
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != NEEDLE_MAGIC {
            return Err(corrupt("needle header", format!("invalid magic {magic:#010x}")));
        }
        let expected_crc = u32::from_le_bytes(buf[60..64].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..60]);
        if actual_crc != expected_crc {
            return Err(corrupt(
                "needle header",
                format!("CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"),
            ));
        }
        let kind = ObjectKind::from_u8(buf[4])
            .ok_or_else(|| corrupt("needle header", format!("unknown object kind {}", buf[4])))?;
        let id_len = buf[5];
        validate_pack_kind_and_id_len("needle header", kind, id_len)?;
        let reserved = u32::from_le_bytes(buf[56..60].try_into().unwrap());
        if reserved != 0 {
            return Err(corrupt(
                "needle header",
                format!("non-zero reserved field {reserved:#010x}"),
            ));
        }
        let flags = u16::from_le_bytes(buf[6..8].try_into().unwrap());
        let seq = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let payload_len = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&buf[24..56]);
        Ok(Self {
            kind,
            id_len,
            flags,
            seq,
            payload_len,
            sha256,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TocEntry {
    pub needle_offset: u64,
    pub payload_len: u64,
    pub seq: u64,
    pub kind: ObjectKind,
    pub id_len: u8,
    pub sha256: [u8; 32],
}

impl TocEntry {
    pub fn encode(&self) -> Result<[u8; TOC_ENTRY_LEN], FormatError> {
        if self.needle_offset < PACK_FILE_HEADER_LEN as u64 {
            return Err(corrupt(
                "TOC entry",
                format!("needle_offset {} < {}", self.needle_offset, PACK_FILE_HEADER_LEN),
            ));
        }
        validate_pack_kind_and_id_len("TOC entry", self.kind, self.id_len)?;
        let mut buf = [0u8; TOC_ENTRY_LEN];
        buf[0..8].copy_from_slice(&self.needle_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.seq.to_le_bytes());
        buf[24] = self.kind as u8;
        buf[25] = self.id_len;
        buf[26..32].fill(0);
        buf[32..64].copy_from_slice(&self.sha256);
        Ok(buf)
    }

    pub fn decode(buf: &[u8; TOC_ENTRY_LEN]) -> Result<Self, FormatError> {
        let needle_offset = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        if needle_offset < PACK_FILE_HEADER_LEN as u64 {
            return Err(corrupt(
                "TOC entry",
                format!("needle_offset {needle_offset} < {PACK_FILE_HEADER_LEN}"),
            ));
        }
        let payload_len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let seq = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let kind = ObjectKind::from_u8(buf[24])
            .ok_or_else(|| corrupt("TOC entry", format!("unknown object kind {}", buf[24])))?;
        let id_len = buf[25];
        validate_pack_kind_and_id_len("TOC entry", kind, id_len)?;
        if buf[26..32] != [0u8; 6] {
            return Err(corrupt("TOC entry", "non-zero reserved bytes"));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&buf[32..64]);
        Ok(Self {
            needle_offset,
            payload_len,
            seq,
            kind,
            id_len,
            sha256,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackFooter {
    pub toc_offset: u64,
    pub entry_count: u64,
    pub toc_crc32: u32,
}

impl PackFooter {
    pub fn encode(&self) -> [u8; PACK_FOOTER_LEN] {
        let mut buf = [0u8; PACK_FOOTER_LEN];
        buf[0..8].copy_from_slice(&self.toc_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.entry_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.toc_crc32.to_le_bytes());
        buf[24..32].copy_from_slice(&PACK_FOOTER_MAGIC);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&buf[0..20]);
        hasher.update(&buf[24..32]);
        let crc = hasher.finalize();
        buf[20..24].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; PACK_FOOTER_LEN]) -> Result<Self, FormatError> {
        if buf[24..32] != PACK_FOOTER_MAGIC {
            return Err(corrupt("pack footer", "magic mismatch"));
        }
        let expected_crc = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&buf[0..20]);
        hasher.update(&buf[24..32]);
        let actual_crc = hasher.finalize();
        if actual_crc != expected_crc {
            return Err(corrupt(
                "pack footer",
                format!("CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"),
            ));
        }
        let toc_offset = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let entry_count = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let toc_crc32 = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        Ok(Self {
            toc_offset,
            entry_count,
            toc_crc32,
        })
    }
}

fn validate_pack_kind_and_id_len(
    what: &'static str,
    kind: ObjectKind,
    id_len: u8,
) -> Result<(), FormatError> {
    if !kind.is_pack_stored() {
        return Err(corrupt(what, format!("object kind {kind} is reserved")));
    }
    let expected = if kind == ObjectKind::Config { 0 } else { 32 };
    if id_len != expected {
        return Err(corrupt(
            what,
            format!("invalid id_len {id_len} for kind {kind} (expected {expected})"),
        ));
    }
    Ok(())
}

/// Streams `MRTOC001`, all `TocEntry` records, and the 32-byte `PackFooter` through a
/// `256 KiB` write buffer while computing the streaming `toc_crc32`.
pub fn write_pack_toc_and_footer<W, I>(
    writer: W,
    toc_offset: u64,
    entries: I,
) -> Result<PackFooter, FormatError>
where
    W: Write,
    I: IntoIterator<Item = TocEntry>,
{
    let mut bw = BufWriter::with_capacity(STREAM_BUF_BYTES, writer);
    let mut hasher = crc32fast::Hasher::new();

    bw.write_all(&TOC_MARKER)?;
    hasher.update(&TOC_MARKER);

    let mut entry_count: u64 = 0;
    for entry in entries {
        let encoded = entry.encode()?;
        bw.write_all(&encoded)?;
        hasher.update(&encoded);
        entry_count = entry_count
            .checked_add(1)
            .ok_or_else(|| corrupt("TOC", "entry count overflow"))?;
    }

    let footer = PackFooter {
        toc_offset,
        entry_count,
        toc_crc32: hasher.finalize(),
    };
    bw.write_all(&footer.encode())?;
    bw.flush()?;
    Ok(footer)
}

/// Validates a sealed `.mrpk` header, footer, and `toc_crc32` via a bounded streaming read,
/// then yields validated `TocEntry` records one by one without materializing the full TOC in RAM.
pub fn stream_sealed_pack_toc<R, F>(
    reader: &mut R,
    file_len: u64,
    expected_vol_id: Option<u64>,
    mut on_entry: F,
) -> Result<PackFooter, FormatError>
where
    R: Read + Seek,
    F: FnMut(TocEntry) -> Result<(), FormatError>,
{
    let min_sealed_len = (PACK_FILE_HEADER_LEN + TOC_MARKER.len() + PACK_FOOTER_LEN) as u64;
    if file_len < min_sealed_len {
        return Err(corrupt(
            "sealed pack",
            format!("file length {file_len} < minimum {min_sealed_len}"),
        ));
    }

    reader.seek(SeekFrom::Start(0))?;
    let mut fhdr_buf = [0u8; PACK_FILE_HEADER_LEN];
    reader.read_exact(&mut fhdr_buf)?;
    let fhdr = PackFileHeader::decode(&fhdr_buf)?;
    if let Some(expected) = expected_vol_id
        && fhdr.vol_id != expected
    {
        return Err(corrupt(
            "pack file header",
            format!("vol_id mismatch: expected {expected:#018x}, got {:#018x}", fhdr.vol_id),
        ));
    }

    let footer_offset = file_len - PACK_FOOTER_LEN as u64;
    reader.seek(SeekFrom::Start(footer_offset))?;
    let mut footer_buf = [0u8; PACK_FOOTER_LEN];
    reader.read_exact(&mut footer_buf)?;
    let footer = PackFooter::decode(&footer_buf)?;

    if footer.toc_offset < PACK_FILE_HEADER_LEN as u64 {
        return Err(corrupt(
            "pack footer",
            format!("toc_offset {} < {}", footer.toc_offset, PACK_FILE_HEADER_LEN),
        ));
    }
    let min_end_of_marker = footer
        .toc_offset
        .checked_add(TOC_MARKER.len() as u64)
        .ok_or_else(|| corrupt("pack footer", "toc_offset overflow"))?;
    if min_end_of_marker > footer_offset {
        return Err(corrupt(
            "pack footer",
            format!("toc_offset {} overlaps footer at {footer_offset}", footer.toc_offset),
        ));
    }

    let expected_toc_bytes = footer
        .entry_count
        .checked_mul(TOC_ENTRY_LEN as u64)
        .and_then(|n| n.checked_add(TOC_MARKER.len() as u64))
        .ok_or_else(|| corrupt("pack footer", "entry_count byte size overflow"))?;
    let actual_toc_bytes = footer_offset - footer.toc_offset;
    if actual_toc_bytes != expected_toc_bytes {
        return Err(corrupt(
            "pack footer",
            format!(
                "TOC byte length mismatch: expected {expected_toc_bytes}, got {actual_toc_bytes}"
            ),
        ));
    }

    // Pass 1: Verify TOC marker and streaming CRC32 over `[toc_offset .. footer_offset)`
    // before yielding any entries to the caller.
    reader.seek(SeekFrom::Start(footer.toc_offset))?;
    let mut marker = [0u8; 8];
    reader.read_exact(&mut marker)?;
    if marker != TOC_MARKER {
        return Err(corrupt("pack TOC", "MRTOC001 marker mismatch"));
    }

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&marker);

    let mut remaining_entries_bytes = actual_toc_bytes - TOC_MARKER.len() as u64;
    let mut scratch = vec![0u8; STREAM_BUF_BYTES];
    while remaining_entries_bytes > 0 {
        let to_read = remaining_entries_bytes.min(scratch.len() as u64) as usize;
        reader.read_exact(&mut scratch[..to_read])?;
        hasher.update(&scratch[..to_read]);
        remaining_entries_bytes -= to_read as u64;
    }

    let actual_toc_crc = hasher.finalize();
    if actual_toc_crc != footer.toc_crc32 {
        return Err(corrupt(
            "pack TOC",
            format!(
                "TOC CRC32 mismatch: expected {:#010x}, got {actual_toc_crc:#010x}",
                footer.toc_crc32
            ),
        ));
    }

    // Pass 2: Stream and validate each 64-byte TOC entry through a 256 KiB buffered reader.
    reader.seek(SeekFrom::Start(footer.toc_offset + TOC_MARKER.len() as u64))?;
    let mut br = BufReader::with_capacity(STREAM_BUF_BYTES, reader);
    let mut entry_buf = [0u8; TOC_ENTRY_LEN];
    for _ in 0..footer.entry_count {
        br.read_exact(&mut entry_buf)?;
        let entry = TocEntry::decode(&entry_buf)?;
        let needle_end = entry
            .needle_offset
            .checked_add(NEEDLE_HEADER_LEN as u64)
            .and_then(|x| x.checked_add(entry.payload_len))
            .ok_or_else(|| corrupt("TOC entry", "needle end offset overflow"))?;
        if needle_end > footer.toc_offset {
            return Err(corrupt(
                "TOC entry",
                format!(
                    "needle end {needle_end} exceeds toc_offset {}",
                    footer.toc_offset
                ),
            ));
        }
        on_entry(entry)?;
    }

    Ok(footer)
}

pub fn read_sealed_pack_toc<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    expected_vol_id: Option<u64>,
) -> Result<(PackFooter, Vec<TocEntry>), FormatError> {
    let mut entries = Vec::new();
    let footer = stream_sealed_pack_toc(reader, file_len, expected_vol_id, |entry| {
        entries.push(entry);
        Ok(())
    })?;
    Ok((footer, entries))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackScanResult {
    pub valid_end_offset: u64,
    pub needle_count: u64,
    pub truncated_tail: bool,
    pub saw_toc_marker: bool,
}

/// Linearly scans needle headers starting at `start_offset` (typically `16`) through `file_len`.
///
/// Stops cleanly on a partial header, corrupt CRC, truncated payload, or an interrupted `MRTOC001`
/// seal marker, returning the last valid needle boundary in `valid_end_offset`.
pub fn scan_pack_needles<R, F>(
    reader: &mut R,
    start_offset: u64,
    file_len: u64,
    mut on_needle: F,
) -> io::Result<PackScanResult>
where
    R: Read + Seek,
    F: FnMut(u64, NeedleHeader),
{
    if start_offset < PACK_FILE_HEADER_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("start_offset {start_offset} < {PACK_FILE_HEADER_LEN}"),
        ));
    }
    if start_offset > file_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("start_offset {start_offset} > file_len {file_len}"),
        ));
    }

    let mut offset = start_offset;
    let mut needle_count = 0u64;
    let mut truncated_tail = false;
    let mut saw_toc_marker = false;

    while offset < file_len {
        let remaining = file_len - offset;
        reader.seek(SeekFrom::Start(offset))?;

        if remaining >= TOC_MARKER.len() as u64 {
            let mut prefix = [0u8; 8];
            reader.read_exact(&mut prefix)?;
            if prefix == TOC_MARKER {
                saw_toc_marker = true;
                truncated_tail = true;
                break;
            }
            if remaining < NEEDLE_HEADER_LEN as u64 {
                truncated_tail = true;
                break;
            }
            let mut hdr_buf = [0u8; NEEDLE_HEADER_LEN];
            hdr_buf[0..8].copy_from_slice(&prefix);
            reader.read_exact(&mut hdr_buf[8..])?;
            let Ok(hdr) = NeedleHeader::decode(&hdr_buf) else {
                truncated_tail = true;
                break;
            };
            let Some(next_offset) = offset
                .checked_add(NEEDLE_HEADER_LEN as u64)
                .and_then(|x| x.checked_add(hdr.payload_len))
            else {
                truncated_tail = true;
                break;
            };
            if next_offset > file_len {
                truncated_tail = true;
                break;
            }
            on_needle(offset, hdr);
            needle_count += 1;
            offset = next_offset;
        } else {
            truncated_tail = true;
            break;
        }
    }

    Ok(PackScanResult {
        valid_end_offset: offset,
        needle_count,
        truncated_tail,
        saw_toc_marker,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletesLogHeader {
    pub log_gen: u64,
}

impl DeletesLogHeader {
    pub fn encode(&self) -> [u8; DELETES_LOG_HEADER_LEN] {
        let mut buf = [0u8; DELETES_LOG_HEADER_LEN];
        buf[0..8].copy_from_slice(&DELETES_LOG_MAGIC);
        buf[8..16].copy_from_slice(&self.log_gen.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; DELETES_LOG_HEADER_LEN]) -> Result<Self, FormatError> {
        if buf[0..8] != DELETES_LOG_MAGIC {
            return Err(corrupt("deletes.log header", "magic mismatch"));
        }
        let log_gen = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        Ok(Self { log_gen })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeleteRecord {
    pub vol_id: u64,
    pub needle_offset: u64,
    pub seq: u64,
}

impl DeleteRecord {
    pub fn encode(&self) -> [u8; DELETE_RECORD_LEN] {
        let mut buf = [0u8; DELETE_RECORD_LEN];
        buf[0..4].copy_from_slice(&DELETE_RECORD_MAGIC.to_le_bytes());
        buf[4..12].copy_from_slice(&self.vol_id.to_le_bytes());
        buf[12..20].copy_from_slice(&self.needle_offset.to_le_bytes());
        buf[20..28].copy_from_slice(&self.seq.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..28]);
        buf[28..32].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; DELETE_RECORD_LEN]) -> Result<Self, FormatError> {
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != DELETE_RECORD_MAGIC {
            return Err(corrupt("delete record", format!("invalid magic {magic:#010x}")));
        }
        let expected_crc = u32::from_le_bytes(buf[28..32].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..28]);
        if actual_crc != expected_crc {
            return Err(corrupt(
                "delete record",
                format!("CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"),
            ));
        }
        let vol_id = u64::from_le_bytes(buf[4..12].try_into().unwrap());
        let needle_offset = u64::from_le_bytes(buf[12..20].try_into().unwrap());
        let seq = u64::from_le_bytes(buf[20..28].try_into().unwrap());
        Ok(Self {
            vol_id,
            needle_offset,
            seq,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletesScanResult {
    pub valid_end_offset: u64,
    pub record_count: u64,
    pub truncated_tail: bool,
}

pub fn scan_deletes_log<R, F>(
    reader: &mut R,
    start_offset: u64,
    file_len: u64,
    mut on_record: F,
) -> io::Result<DeletesScanResult>
where
    R: Read + Seek,
    F: FnMut(DeleteRecord),
{
    if start_offset < DELETES_LOG_HEADER_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("start_offset {start_offset} < {DELETES_LOG_HEADER_LEN}"),
        ));
    }
    if start_offset > file_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("start_offset {start_offset} > file_len {file_len}"),
        ));
    }

    reader.seek(SeekFrom::Start(start_offset))?;
    let mut offset = start_offset;
    let mut record_count = 0u64;
    let mut truncated_tail = false;

    let mut buf = [0u8; DELETE_RECORD_LEN];
    while offset < file_len {
        let remaining = file_len - offset;
        if remaining < DELETE_RECORD_LEN as u64 {
            truncated_tail = true;
            break;
        }
        reader.read_exact(&mut buf)?;
        let Ok(rec) = DeleteRecord::decode(&buf) else {
            truncated_tail = true;
            break;
        };
        on_record(rec);
        record_count += 1;
        offset += DELETE_RECORD_LEN as u64;
    }

    Ok(DeletesScanResult {
        valid_end_offset: offset,
        record_count,
        truncated_tail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn pack_filename_round_trip() {
        let name = pack_filename(0x0123_4567_89ab_cdef);
        assert_eq!(name, "pack-0123456789abcdef.mrpk");
        assert_eq!(parse_pack_filename(&name), Some(0x0123_4567_89ab_cdef));
        assert_eq!(parse_pack_filename("pack-0123456789ABCDEF.mrpk"), None);
        assert_eq!(parse_pack_filename("pack-0123.mrpk"), None);
        assert_eq!(parse_pack_filename("other.mrpk"), None);
    }

    #[test]
    fn sealed_pack_and_bit_flip_detection() {
        let mut f = tempfile::tempfile().unwrap();
        let vol_id = 42u64;
        f.write_all(&PackFileHeader { vol_id }.encode()).unwrap();

        let mut toc = Vec::new();
        let mut offset = PACK_FILE_HEADER_LEN as u64;

        let payloads: Vec<(ObjectKind, Vec<u8>)> = vec![
            (ObjectKind::Config, b"{\"id\":\"cfg\"}".to_vec()),
            (ObjectKind::Snapshots, vec![0x11; 128]),
            (ObjectKind::Data, vec![0x22; 4096]),
        ];

        for (i, (kind, payload)) in payloads.iter().enumerate() {
            let sha: [u8; 32] = Sha256::digest(payload).into();
            let nh = NeedleHeader::new(*kind, (i + 1) as u64, payload.len() as u64, sha).unwrap();
            f.write_all(&nh.encode().unwrap()).unwrap();
            f.write_all(payload).unwrap();
            toc.push(TocEntry {
                needle_offset: offset,
                payload_len: payload.len() as u64,
                seq: nh.seq,
                kind: nh.kind,
                id_len: nh.id_len,
                sha256: sha,
            });
            offset += NEEDLE_HEADER_LEN as u64 + payload.len() as u64;
        }

        let footer = write_pack_toc_and_footer(&mut f, offset, toc.clone()).unwrap();
        let file_len = f.seek(SeekFrom::End(0)).unwrap();

        let (read_footer, read_toc) = read_sealed_pack_toc(&mut f, file_len, Some(vol_id)).unwrap();
        assert_eq!(read_footer, footer);
        assert_eq!(read_toc, toc);

        // Wrong expected vol_id fails.
        assert!(read_sealed_pack_toc(&mut f, file_len, Some(vol_id + 1)).is_err());

        // Bit-flip in every critical region fails cleanly:
        for flip_pos in [
            0u64,                  // file header magic
            10,                    // file header vol_id
            offset + 2,            // TOC marker
            offset + 12,           // TOC entry byte -> caught by toc_crc32 before yielding!
            file_len - 32 + 2,     // footer toc_offset -> caught by footer_crc32
            file_len - 32 + 28,    // footer magic
        ] {
            let mut orig = [0u8; 1];
            f.seek(SeekFrom::Start(flip_pos)).unwrap();
            f.read_exact(&mut orig).unwrap();
            f.seek(SeekFrom::Start(flip_pos)).unwrap();
            f.write_all(&[orig[0] ^ 0xFF]).unwrap();

            let mut yielded = 0usize;
            let res = stream_sealed_pack_toc(&mut f, file_len, Some(vol_id), |_| {
                yielded += 1;
                Ok(())
            });
            assert!(res.is_err(), "flip at {flip_pos} must error");
            assert_eq!(yielded, 0, "corrupt TOC must yield zero entries (flip {flip_pos})");

            f.seek(SeekFrom::Start(flip_pos)).unwrap();
            f.write_all(&orig).unwrap();
        }
    }

    #[test]
    fn sparse_file_over_16_gib_offsets_round_trip() {
        let mut f = tempfile::tempfile().unwrap();
        let vol_id = 999u64;
        f.write_all(&PackFileHeader { vol_id }.encode()).unwrap();

        // Jump past 16 GiB using a sparse hole to exercise 64-bit offsets with ~0 disk usage.
        let high_offset: u64 = 16 * 1024 * 1024 * 1024 + 4096;
        let payload = b"16GiB-boundary-payload";
        let sha: [u8; 32] = Sha256::digest(payload).into();
        let hdr = NeedleHeader::new(ObjectKind::Data, 77, payload.len() as u64, sha).unwrap();

        f.seek(SeekFrom::Start(high_offset)).unwrap();
        f.write_all(&hdr.encode().unwrap()).unwrap();
        f.write_all(payload).unwrap();

        let toc_offset = high_offset + NEEDLE_HEADER_LEN as u64 + payload.len() as u64;
        let entry = TocEntry {
            needle_offset: high_offset,
            payload_len: payload.len() as u64,
            seq: 77,
            kind: ObjectKind::Data,
            id_len: 32,
            sha256: sha,
        };
        let footer = write_pack_toc_and_footer(&mut f, toc_offset, [entry]).unwrap();
        let file_len = f.seek(SeekFrom::End(0)).unwrap();
        assert!(file_len > 16 * 1024 * 1024 * 1024);

        let mut scanned = Vec::new();
        let scan = scan_pack_needles(&mut f, high_offset, toc_offset, |off, h| {
            scanned.push((off, h));
        })
        .unwrap();
        assert_eq!(scan.valid_end_offset, toc_offset);
        assert_eq!(scan.needle_count, 1);
        assert!(!scan.truncated_tail);
        assert_eq!(scanned, vec![(high_offset, hdr)]);

        let (read_footer, read_toc) = read_sealed_pack_toc(&mut f, file_len, Some(vol_id)).unwrap();
        assert_eq!(read_footer, footer);
        assert_eq!(read_toc, vec![entry]);
    }

    #[test]
    fn torn_tail_and_interrupted_seal_recovery() {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&PackFileHeader { vol_id: 1 }.encode()).unwrap();

        let p1 = vec![0xAA; 100];
        let h1 = NeedleHeader::new(ObjectKind::Data, 1, 100, Sha256::digest(&p1).into()).unwrap();
        f.write_all(&h1.encode().unwrap()).unwrap();
        f.write_all(&p1).unwrap();
        let after_first = f.seek(SeekFrom::End(0)).unwrap();

        // Case 1: Interrupted seal (MRTOC001 marker + partial TOC, no footer)
        f.write_all(&TOC_MARKER).unwrap();
        f.write_all(&[0u8; 40]).unwrap();
        let len1 = f.seek(SeekFrom::End(0)).unwrap();

        let mut seen = Vec::new();
        let res = scan_pack_needles(&mut f, PACK_FILE_HEADER_LEN as u64, len1, |off, h| {
            seen.push((off, h));
        })
        .unwrap();
        assert_eq!(res.valid_end_offset, after_first);
        assert_eq!(res.needle_count, 1);
        assert!(res.truncated_tail);
        assert!(res.saw_toc_marker);
        assert_eq!(seen.len(), 1);

        // Case 2: Truncated needle payload at tail
        f.set_len(after_first).unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        let p2 = vec![0xBB; 512];
        let h2 = NeedleHeader::new(ObjectKind::Data, 2, 512, Sha256::digest(&p2).into()).unwrap();
        f.write_all(&h2.encode().unwrap()).unwrap();
        f.write_all(&p2[..200]).unwrap();
        let len2 = f.seek(SeekFrom::End(0)).unwrap();

        seen.clear();
        let res2 = scan_pack_needles(&mut f, PACK_FILE_HEADER_LEN as u64, len2, |off, h| {
            seen.push((off, h));
        })
        .unwrap();
        assert_eq!(res2.valid_end_offset, after_first);
        assert_eq!(res2.needle_count, 1);
        assert!(res2.truncated_tail);
        assert!(!res2.saw_toc_marker);
    }

    #[test]
    fn deletes_log_round_trip_and_torn_tail() {
        let mut f = tempfile::tempfile().unwrap();
        let hdr = DeletesLogHeader { log_gen: 5 };
        f.write_all(&hdr.encode()).unwrap();

        let r1 = DeleteRecord {
            vol_id: 1,
            needle_offset: 16,
            seq: 10,
        };
        let r2 = DeleteRecord {
            vol_id: 2,
            needle_offset: 16 * 1024 * 1024 * 1024,
            seq: 11,
        };
        f.write_all(&r1.encode()).unwrap();
        f.write_all(&r2.encode()).unwrap();
        let clean_end = f.seek(SeekFrom::End(0)).unwrap();

        // Append torn record (12 bytes)
        f.write_all(&r1.encode()[..12]).unwrap();
        let dirty_len = f.seek(SeekFrom::End(0)).unwrap();

        f.seek(SeekFrom::Start(0)).unwrap();
        let mut hbuf = [0u8; DELETES_LOG_HEADER_LEN];
        f.read_exact(&mut hbuf).unwrap();
        assert_eq!(DeletesLogHeader::decode(&hbuf).unwrap(), hdr);

        let mut recs = Vec::new();
        let scan = scan_deletes_log(&mut f, DELETES_LOG_HEADER_LEN as u64, dirty_len, |r| {
            recs.push(r);
        })
        .unwrap();
        assert_eq!(scan.valid_end_offset, clean_end);
        assert_eq!(scan.record_count, 2);
        assert!(scan.truncated_tail);
        assert_eq!(recs, vec![r1, r2]);
    }

    proptest! {
        #[test]
        fn prop_random_needles_and_arbitrary_truncation(
            items in prop::collection::vec((0u8..5u8, prop::collection::vec(any::<u8>(), 0..512)), 1..20),
            trunc_back in 0usize..2048
        ) {
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(&PackFileHeader { vol_id: 7 }.encode()).unwrap();

            let mut expected = Vec::new();
            let mut off = PACK_FILE_HEADER_LEN as u64;
            for (idx, (kind_idx, payload)) in items.iter().enumerate() {
                let kind = match kind_idx {
                    0 => ObjectKind::Config,
                    1 => ObjectKind::Keys,
                    2 => ObjectKind::Snapshots,
                    3 => ObjectKind::Index,
                    _ => ObjectKind::Data,
                };
                let sha: [u8; 32] = Sha256::digest(payload).into();
                let nh = NeedleHeader::new(kind, (idx + 1) as u64, payload.len() as u64, sha).unwrap();
                f.write_all(&nh.encode().unwrap()).unwrap();
                f.write_all(payload).unwrap();
                expected.push((off, nh));
                off += NEEDLE_HEADER_LEN as u64 + payload.len() as u64;
            }

            let total_len = off;
            let trunc_len = total_len.saturating_sub(trunc_back as u64).max(PACK_FILE_HEADER_LEN as u64);
            f.set_len(trunc_len).unwrap();

            let mut got = Vec::new();
            let scan = scan_pack_needles(&mut f, PACK_FILE_HEADER_LEN as u64, trunc_len, |o, h| {
                got.push((o, h));
            }).unwrap();

            let expected_complete: Vec<_> = expected
                .into_iter()
                .filter(|(o, h)| o + NEEDLE_HEADER_LEN as u64 + h.payload_len <= trunc_len)
                .collect();
            prop_assert_eq!(got, expected_complete);
            prop_assert_eq!(scan.truncated_tail, scan.valid_end_offset < trunc_len);
        }
    }
}
