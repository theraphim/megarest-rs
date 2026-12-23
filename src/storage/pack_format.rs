//! Binary codecs and streaming/linear scanners for `.mrpk` pack segments (`MRPK0001`/`MRPK0002`)
//! and `deletes.log` (`MRDEL001`/`MRDEL002`).
//!
//! All integers are little-endian and all offsets, payload lengths, and counts are `u64`
//! so multi-GiB pack segments (`1 GiB`, `16 GiB`, `64 GiB+`) operate without `u32` limits.

use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use thiserror::Error;

use super::ObjectKind;

pub const PACK_FILE_MAGIC_V1: [u8; 8] = *b"MRPK0001";
pub const PACK_FILE_MAGIC_V2: [u8; 8] = *b"MRPK0002";
pub const PACK_FILE_MAGIC: [u8; 8] = PACK_FILE_MAGIC_V1;
pub const PACK_FILE_HEADER_LEN: usize = 16;

pub const NEEDLE_MAGIC: u32 = 0x4D52_4E44; // "MRND"
pub const NEEDLE_HEADER_LEN_V1: usize = 64;
pub const NEEDLE_HEADER_LEN_V2: usize = 80;
pub const NEEDLE_HEADER_LEN: usize = NEEDLE_HEADER_LEN_V1;

pub const TOC_MARKER_V1: [u8; 8] = *b"MRTOC001";
pub const TOC_MARKER_V2: [u8; 8] = *b"MRTOC002";
pub const TOC_MARKER: [u8; 8] = TOC_MARKER_V1;
pub const TOC_ENTRY_LEN_V1: usize = 64;
pub const TOC_ENTRY_LEN_V2: usize = 80;
pub const TOC_ENTRY_LEN: usize = TOC_ENTRY_LEN_V1;

pub const PACK_FOOTER_MAGIC: [u8; 8] = *b"MRPKEND1";
pub const PACK_FOOTER_LEN: usize = 32;

pub const DELETES_LOG_MAGIC_V1: [u8; 8] = *b"MRDEL001";
pub const DELETES_LOG_MAGIC_V2: [u8; 8] = *b"MRDEL002";
pub const DELETES_LOG_MAGIC: [u8; 8] = DELETES_LOG_MAGIC_V1;
pub const DELETES_LOG_HEADER_LEN_V1: usize = 16;
pub const DELETES_LOG_HEADER_LEN_V2: usize = 24;
pub const DELETES_LOG_HEADER_LEN: usize = DELETES_LOG_HEADER_LEN_V1;

pub const DELETE_RECORD_MAGIC_V1: u32 = 0x4D52_444C; // "MRDL"
pub const DELETE_RECORD_LEN_V1: usize = 32;
pub const DELETE_RECORD_MAGIC_V2: u32 = 0x4D52_4432; // "MRD2"
pub const DELETE_RECORD_LEN_V2: usize = 100;
pub const DELETE_RECORD_MAGIC: u32 = DELETE_RECORD_MAGIC_V1;
pub const DELETE_RECORD_LEN: usize = DELETE_RECORD_LEN_V1;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PackVersion {
    V1 = 1,
    V2 = 2,
}

impl PackVersion {
    pub const fn magic(self) -> [u8; 8] {
        match self {
            Self::V1 => PACK_FILE_MAGIC_V1,
            Self::V2 => PACK_FILE_MAGIC_V2,
        }
    }

    pub const fn toc_marker(self) -> [u8; 8] {
        match self {
            Self::V1 => TOC_MARKER_V1,
            Self::V2 => TOC_MARKER_V2,
        }
    }

    pub const fn needle_header_len(self) -> u64 {
        match self {
            Self::V1 => NEEDLE_HEADER_LEN_V1 as u64,
            Self::V2 => NEEDLE_HEADER_LEN_V2 as u64,
        }
    }

    pub const fn toc_entry_len(self) -> u64 {
        match self {
            Self::V1 => TOC_ENTRY_LEN_V1 as u64,
            Self::V2 => TOC_ENTRY_LEN_V2 as u64,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }

    pub fn from_magic(magic: &[u8]) -> Option<Self> {
        if magic == PACK_FILE_MAGIC_V1 {
            Some(Self::V1)
        } else if magic == PACK_FILE_MAGIC_V2 {
            Some(Self::V2)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackFileHeader {
    pub version: PackVersion,
    pub vol_id: u64,
}

impl PackFileHeader {
    pub const fn new_v1(vol_id: u64) -> Self {
        Self {
            version: PackVersion::V1,
            vol_id,
        }
    }

    pub const fn new_v2(vol_id: u64) -> Self {
        Self {
            version: PackVersion::V2,
            vol_id,
        }
    }

    pub fn encode(&self) -> [u8; PACK_FILE_HEADER_LEN] {
        let mut buf = [0u8; PACK_FILE_HEADER_LEN];
        buf[0..8].copy_from_slice(&self.version.magic());
        buf[8..16].copy_from_slice(&self.vol_id.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; PACK_FILE_HEADER_LEN]) -> Result<Self, FormatError> {
        let version = PackVersion::from_magic(&buf[0..8])
            .ok_or_else(|| corrupt("pack file header", "magic mismatch"))?;
        let vol_id = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        Ok(Self { version, vol_id })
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
    pub source_node_id: [u8; 16],
}

impl NeedleHeader {
    pub fn new(
        kind: ObjectKind,
        seq: u64,
        payload_len: u64,
        sha256: [u8; 32],
    ) -> Result<Self, FormatError> {
        Self::new_with_source(kind, seq, payload_len, sha256, [0u8; 16])
    }

    pub fn new_with_source(
        kind: ObjectKind,
        seq: u64,
        payload_len: u64,
        sha256: [u8; 32],
        source_node_id: [u8; 16],
    ) -> Result<Self, FormatError> {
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
            source_node_id,
        })
    }

    pub fn encode_v1(&self) -> Result<[u8; NEEDLE_HEADER_LEN_V1], FormatError> {
        validate_pack_kind_and_id_len("needle header", self.kind, self.id_len)?;
        let mut buf = [0u8; NEEDLE_HEADER_LEN_V1];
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

    pub fn encode_v2(&self) -> Result<[u8; NEEDLE_HEADER_LEN_V2], FormatError> {
        validate_pack_kind_and_id_len("needle header", self.kind, self.id_len)?;
        let mut buf = [0u8; NEEDLE_HEADER_LEN_V2];
        buf[0..4].copy_from_slice(&NEEDLE_MAGIC.to_le_bytes());
        buf[4] = self.kind as u8;
        buf[5] = self.id_len;
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.seq.to_le_bytes());
        buf[16..24].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[24..56].copy_from_slice(&self.sha256);
        buf[56..72].copy_from_slice(&self.source_node_id);
        buf[72..76].copy_from_slice(&0u32.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..76]);
        buf[76..80].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    pub fn decode_v1(buf: &[u8; NEEDLE_HEADER_LEN_V1]) -> Result<Self, FormatError> {
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != NEEDLE_MAGIC {
            return Err(corrupt(
                "needle header",
                format!("invalid magic {magic:#010x}"),
            ));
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
            source_node_id: [0u8; 16],
        })
    }

    pub fn decode_v2(buf: &[u8; NEEDLE_HEADER_LEN_V2]) -> Result<Self, FormatError> {
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != NEEDLE_MAGIC {
            return Err(corrupt(
                "needle header",
                format!("invalid magic {magic:#010x}"),
            ));
        }
        let expected_crc = u32::from_le_bytes(buf[76..80].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..76]);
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
        let reserved = u32::from_le_bytes(buf[72..76].try_into().unwrap());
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
        let mut source_node_id = [0u8; 16];
        source_node_id.copy_from_slice(&buf[56..72]);
        Ok(Self {
            kind,
            id_len,
            flags,
            seq,
            payload_len,
            sha256,
            source_node_id,
        })
    }

    pub fn decode_versioned(version: PackVersion, buf: &[u8]) -> Result<Self, FormatError> {
        match version {
            PackVersion::V1 => {
                let arr: &[u8; NEEDLE_HEADER_LEN_V1] = buf.try_into().map_err(|_| {
                    corrupt(
                        "needle header",
                        format!("invalid v1 length {} (expected {NEEDLE_HEADER_LEN_V1})", buf.len()),
                    )
                })?;
                Self::decode_v1(arr)
            }
            PackVersion::V2 => {
                let arr: &[u8; NEEDLE_HEADER_LEN_V2] = buf.try_into().map_err(|_| {
                    corrupt(
                        "needle header",
                        format!("invalid v2 length {} (expected {NEEDLE_HEADER_LEN_V2})", buf.len()),
                    )
                })?;
                Self::decode_v2(arr)
            }
        }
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
    pub source_node_id: [u8; 16],
}

impl TocEntry {
    pub fn encode_v1(&self) -> Result<[u8; TOC_ENTRY_LEN_V1], FormatError> {
        if self.needle_offset < PACK_FILE_HEADER_LEN as u64 {
            return Err(corrupt(
                "TOC entry",
                format!(
                    "needle_offset {} < {}",
                    self.needle_offset, PACK_FILE_HEADER_LEN
                ),
            ));
        }
        validate_pack_kind_and_id_len("TOC entry", self.kind, self.id_len)?;
        let mut buf = [0u8; TOC_ENTRY_LEN_V1];
        buf[0..8].copy_from_slice(&self.needle_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.seq.to_le_bytes());
        buf[24] = self.kind as u8;
        buf[25] = self.id_len;
        buf[26..32].fill(0);
        buf[32..64].copy_from_slice(&self.sha256);
        Ok(buf)
    }

    pub fn encode_v2(&self) -> Result<[u8; TOC_ENTRY_LEN_V2], FormatError> {
        let prefix = self.encode_v1()?;
        let mut buf = [0u8; TOC_ENTRY_LEN_V2];
        buf[0..64].copy_from_slice(&prefix);
        buf[64..80].copy_from_slice(&self.source_node_id);
        Ok(buf)
    }

    pub fn decode_v1(buf: &[u8; TOC_ENTRY_LEN_V1]) -> Result<Self, FormatError> {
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
            source_node_id: [0u8; 16],
        })
    }

    pub fn decode_v2(buf: &[u8; TOC_ENTRY_LEN_V2]) -> Result<Self, FormatError> {
        let prefix: &[u8; TOC_ENTRY_LEN_V1] = buf[0..64].try_into().unwrap();
        let mut entry = Self::decode_v1(prefix)?;
        entry.source_node_id.copy_from_slice(&buf[64..80]);
        Ok(entry)
    }

    pub fn decode_versioned(version: PackVersion, buf: &[u8]) -> Result<Self, FormatError> {
        match version {
            PackVersion::V1 => {
                let arr: &[u8; TOC_ENTRY_LEN_V1] = buf.try_into().map_err(|_| {
                    corrupt(
                        "TOC entry",
                        format!("invalid v1 length {} (expected {TOC_ENTRY_LEN_V1})", buf.len()),
                    )
                })?;
                Self::decode_v1(arr)
            }
            PackVersion::V2 => {
                let arr: &[u8; TOC_ENTRY_LEN_V2] = buf.try_into().map_err(|_| {
                    corrupt(
                        "TOC entry",
                        format!("invalid v2 length {} (expected {TOC_ENTRY_LEN_V2})", buf.len()),
                    )
                })?;
                Self::decode_v2(arr)
            }
        }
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

/// Streams the versioned TOC marker (`MRTOC001`/`MRTOC002`), all `TocEntry` records
/// (64 B for v1, 80 B for v2), and the unchanged 32-byte `PackFooter` through a `256 KiB`
/// write buffer while computing the streaming `toc_crc32`.
pub fn write_pack_toc_and_footer_versioned<W, I>(
    writer: W,
    version: PackVersion,
    toc_offset: u64,
    entries: I,
) -> Result<PackFooter, FormatError>
where
    W: Write,
    I: IntoIterator<Item = TocEntry>,
{
    let mut bw = BufWriter::with_capacity(STREAM_BUF_BYTES, writer);
    let mut hasher = crc32fast::Hasher::new();

    let marker = version.toc_marker();
    bw.write_all(&marker)?;
    hasher.update(&marker);

    let mut entry_count: u64 = 0;
    for entry in entries {
        match version {
            PackVersion::V1 => {
                let encoded = entry.encode_v1()?;
                bw.write_all(&encoded)?;
                hasher.update(&encoded);
            }
            PackVersion::V2 => {
                let encoded = entry.encode_v2()?;
                bw.write_all(&encoded)?;
                hasher.update(&encoded);
            }
        }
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

/// Writes a v1 TOC (`MRTOC001` + 64-byte entries) and footer.
pub fn write_pack_toc_and_footer<W, I>(
    writer: W,
    toc_offset: u64,
    entries: I,
) -> Result<PackFooter, FormatError>
where
    W: Write,
    I: IntoIterator<Item = TocEntry>,
{
    write_pack_toc_and_footer_versioned(writer, PackVersion::V1, toc_offset, entries)
}

/// Validates a sealed `.mrpk` header (auto-detecting v1/v2), footer, and `toc_crc32` via a
/// bounded streaming read, then yields validated `TocEntry` records one by one without
/// materializing the full TOC in RAM.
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
    let min_sealed_len = (PACK_FILE_HEADER_LEN + TOC_MARKER_V1.len() + PACK_FOOTER_LEN) as u64;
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
            format!(
                "vol_id mismatch: expected {expected:#018x}, got {:#018x}",
                fhdr.vol_id
            ),
        ));
    }

    let version = fhdr.version;
    let toc_marker = version.toc_marker();
    let toc_entry_len = version.toc_entry_len();
    let needle_header_len = version.needle_header_len();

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
        .checked_add(toc_marker.len() as u64)
        .ok_or_else(|| corrupt("pack footer", "toc_offset overflow"))?;
    if min_end_of_marker > footer_offset {
        return Err(corrupt(
            "pack footer",
            format!(
                "toc_offset {} overlaps footer at {footer_offset}",
                footer.toc_offset
            ),
        ));
    }

    let expected_toc_bytes = footer
        .entry_count
        .checked_mul(toc_entry_len)
        .and_then(|n| n.checked_add(toc_marker.len() as u64))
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
    if marker != toc_marker {
        return Err(corrupt(
            "pack TOC",
            format!(
                "TOC marker mismatch for pack v{} (expected {:?})",
                version.as_u8(),
                std::str::from_utf8(&toc_marker).unwrap_or("?")
            ),
        ));
    }

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&marker);

    let mut remaining_entries_bytes = actual_toc_bytes - toc_marker.len() as u64;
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

    // Pass 2: Stream and validate each versioned TOC entry through a 256 KiB buffered reader.
    reader.seek(SeekFrom::Start(footer.toc_offset + toc_marker.len() as u64))?;
    let mut br = BufReader::with_capacity(STREAM_BUF_BYTES, reader);
    let mut entry_buf = [0u8; TOC_ENTRY_LEN_V2];
    let entry_len_usize = toc_entry_len as usize;
    for _ in 0..footer.entry_count {
        br.read_exact(&mut entry_buf[..entry_len_usize])?;
        let entry = TocEntry::decode_versioned(version, &entry_buf[..entry_len_usize])?;
        let needle_end = entry
            .needle_offset
            .checked_add(needle_header_len)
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

/// Linearly scans needle headers of `version` starting at `start_offset` (typically `16`)
/// through `file_len`.
///
/// Stops cleanly on a partial header, corrupt CRC, truncated payload, or an interrupted TOC
/// seal marker matching `version`, returning the last valid needle boundary in `valid_end_offset`.
pub fn scan_pack_needles<R, F>(
    reader: &mut R,
    version: PackVersion,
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

    let toc_marker = version.toc_marker();
    let hdr_len_u64 = version.needle_header_len();
    let hdr_len = hdr_len_u64 as usize;

    let mut offset = start_offset;
    let mut needle_count = 0u64;
    let mut truncated_tail = false;
    let mut saw_toc_marker = false;
    let mut hdr_buf = [0u8; NEEDLE_HEADER_LEN_V2];

    while offset < file_len {
        let remaining = file_len - offset;
        reader.seek(SeekFrom::Start(offset))?;

        if remaining >= toc_marker.len() as u64 {
            let mut prefix = [0u8; 8];
            reader.read_exact(&mut prefix)?;
            if prefix == toc_marker {
                saw_toc_marker = true;
                truncated_tail = true;
                break;
            }
            if remaining < hdr_len_u64 {
                truncated_tail = true;
                break;
            }
            hdr_buf[0..8].copy_from_slice(&prefix);
            reader.read_exact(&mut hdr_buf[8..hdr_len])?;
            let Ok(hdr) = NeedleHeader::decode_versioned(version, &hdr_buf[..hdr_len]) else {
                truncated_tail = true;
                break;
            };
            let Some(next_offset) = offset
                .checked_add(hdr_len_u64)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DeletesLogVersion {
    V1 = 1,
    V2 = 2,
}

impl DeletesLogVersion {
    pub const fn magic(self) -> [u8; 8] {
        match self {
            Self::V1 => DELETES_LOG_MAGIC_V1,
            Self::V2 => DELETES_LOG_MAGIC_V2,
        }
    }

    pub const fn header_len(self) -> u64 {
        match self {
            Self::V1 => DELETES_LOG_HEADER_LEN_V1 as u64,
            Self::V2 => DELETES_LOG_HEADER_LEN_V2 as u64,
        }
    }

    pub const fn record_len(self) -> u64 {
        match self {
            Self::V1 => DELETE_RECORD_LEN_V1 as u64,
            Self::V2 => DELETE_RECORD_LEN_V2 as u64,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletesLogHeader {
    pub version: DeletesLogVersion,
    pub log_gen: u64,
    pub min_retained_delete_seq: u64,
}

impl DeletesLogHeader {
    pub const fn new_v1(log_gen: u64) -> Self {
        Self {
            version: DeletesLogVersion::V1,
            log_gen,
            min_retained_delete_seq: 0,
        }
    }

    pub const fn new_v2(log_gen: u64, min_retained_delete_seq: u64) -> Self {
        Self {
            version: DeletesLogVersion::V2,
            log_gen,
            min_retained_delete_seq,
        }
    }

    pub fn encode_v1(&self) -> [u8; DELETES_LOG_HEADER_LEN_V1] {
        let mut buf = [0u8; DELETES_LOG_HEADER_LEN_V1];
        buf[0..8].copy_from_slice(&DELETES_LOG_MAGIC_V1);
        buf[8..16].copy_from_slice(&self.log_gen.to_le_bytes());
        buf
    }

    pub fn encode_v2(&self) -> [u8; DELETES_LOG_HEADER_LEN_V2] {
        let mut buf = [0u8; DELETES_LOG_HEADER_LEN_V2];
        buf[0..8].copy_from_slice(&DELETES_LOG_MAGIC_V2);
        buf[8..16].copy_from_slice(&self.log_gen.to_le_bytes());
        buf[16..24].copy_from_slice(&self.min_retained_delete_seq.to_le_bytes());
        buf
    }
}

/// Reads and auto-detects a `MRDEL001` (16 B) or `MRDEL002` (24 B) header from `r`.
/// Reads exactly 16 bytes first and only reads the extra 8 bytes when magic is `MRDEL002`,
/// handling empty 16-byte v1 `deletes.log` files cleanly.
pub fn read_deletes_log_header<R: Read>(r: &mut R) -> Result<DeletesLogHeader, FormatError> {
    let mut head = [0u8; DELETES_LOG_HEADER_LEN_V1];
    r.read_exact(&mut head).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt("deletes.log header", "truncated header (< 16 bytes)")
        } else {
            FormatError::Io(e)
        }
    })?;
    let log_gen = u64::from_le_bytes(head[8..16].try_into().unwrap());
    if head[0..8] == DELETES_LOG_MAGIC_V1 {
        Ok(DeletesLogHeader {
            version: DeletesLogVersion::V1,
            log_gen,
            min_retained_delete_seq: 0,
        })
    } else if head[0..8] == DELETES_LOG_MAGIC_V2 {
        let mut tail = [0u8; 8];
        r.read_exact(&mut tail).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                corrupt("deletes.log header", "truncated v2 header (< 24 bytes)")
            } else {
                FormatError::Io(e)
            }
        })?;
        let min_retained_delete_seq = u64::from_le_bytes(tail);
        Ok(DeletesLogHeader {
            version: DeletesLogVersion::V2,
            log_gen,
            min_retained_delete_seq,
        })
    } else {
        Err(corrupt("deletes.log header", "magic mismatch"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeleteRecord {
    pub vol_id: u64,
    pub needle_offset: u64,
    pub target_seq: u64,
    pub delete_seq: u64,
    /// `None` for physical-only v2 and legacy v1 records (`kind = 0, id_len = 0`).
    /// `Some(k)` for logical v2 tombstones (`delete_seq > 0`).
    pub kind: Option<ObjectKind>,
    pub id_len: u8,
    pub created_unix: u64,
    pub sha256: [u8; 32],
    pub source_node_id: [u8; 16],
}

impl DeleteRecord {
    pub const fn physical_only(vol_id: u64, needle_offset: u64, target_seq: u64) -> Self {
        Self {
            vol_id,
            needle_offset,
            target_seq,
            delete_seq: 0,
            kind: None,
            id_len: 0,
            created_unix: 0,
            sha256: [0u8; 32],
            source_node_id: [0u8; 16],
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn logical(
        vol_id: u64,
        needle_offset: u64,
        target_seq: u64,
        delete_seq: u64,
        kind: ObjectKind,
        sha256: Option<[u8; 32]>,
        source_node_id: [u8; 16],
        created_unix: u64,
    ) -> Result<Self, FormatError> {
        if delete_seq == 0 {
            return Err(corrupt(
                "delete record",
                "logical delete record must have delete_seq > 0",
            ));
        }
        if !kind.is_pack_stored() {
            return Err(corrupt(
                "delete record",
                format!("object kind {kind} cannot appear in deletes.log"),
            ));
        }
        let (id_len, digest) = if kind == ObjectKind::Config {
            (0u8, [0u8; 32])
        } else {
            let d = sha256.ok_or_else(|| {
                corrupt(
                    "delete record",
                    format!("logical delete record for kind {kind} missing sha256"),
                )
            })?;
            (32u8, d)
        };
        Ok(Self {
            vol_id,
            needle_offset,
            target_seq,
            delete_seq,
            kind: Some(kind),
            id_len,
            created_unix,
            sha256: digest,
            source_node_id,
        })
    }

    #[inline]
    pub const fn is_logical(&self) -> bool {
        self.delete_seq > 0
    }

    pub fn encode_v1(&self) -> [u8; DELETE_RECORD_LEN_V1] {
        let mut buf = [0u8; DELETE_RECORD_LEN_V1];
        buf[0..4].copy_from_slice(&DELETE_RECORD_MAGIC_V1.to_le_bytes());
        buf[4..12].copy_from_slice(&self.vol_id.to_le_bytes());
        buf[12..20].copy_from_slice(&self.needle_offset.to_le_bytes());
        buf[20..28].copy_from_slice(&self.target_seq.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..28]);
        buf[28..32].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn encode_v2(&self) -> Result<[u8; DELETE_RECORD_LEN_V2], FormatError> {
        let mut buf = [0u8; DELETE_RECORD_LEN_V2];
        let raw_kind = if self.delete_seq == 0 {
            if self.kind.is_some()
                || self.id_len != 0
                || self.sha256 != [0u8; 32]
                || self.source_node_id != [0u8; 16]
            {
                return Err(corrupt(
                    "delete record",
                    "physical-only delete record must have zero kind/id_len/sha256/source_node_id",
                ));
            }
            0u8
        } else {
            let kind = self.kind.ok_or_else(|| {
                corrupt("delete record", "logical delete record missing object kind")
            })?;
            validate_pack_kind_and_id_len("delete record", kind, self.id_len)?;
            if kind == ObjectKind::Config && self.sha256 != [0u8; 32] {
                return Err(corrupt(
                    "delete record",
                    "logical config delete record must have zero sha256",
                ));
            }
            kind as u8
        };

        buf[0..4].copy_from_slice(&DELETE_RECORD_MAGIC_V2.to_le_bytes());
        buf[4..12].copy_from_slice(&self.vol_id.to_le_bytes());
        buf[12..20].copy_from_slice(&self.needle_offset.to_le_bytes());
        buf[20..28].copy_from_slice(&self.target_seq.to_le_bytes());
        buf[28..36].copy_from_slice(&self.delete_seq.to_le_bytes());
        buf[36] = raw_kind;
        buf[37] = self.id_len;
        buf[38..40].copy_from_slice(&0u16.to_le_bytes());
        buf[40..48].copy_from_slice(&self.created_unix.to_le_bytes());
        buf[48..80].copy_from_slice(&self.sha256);
        buf[80..96].copy_from_slice(&self.source_node_id);
        let crc = crc32fast::hash(&buf[0..96]);
        buf[96..100].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    pub fn decode_v1(buf: &[u8; DELETE_RECORD_LEN_V1]) -> Result<Self, FormatError> {
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != DELETE_RECORD_MAGIC_V1 {
            return Err(corrupt(
                "delete record",
                format!("invalid magic {magic:#010x}"),
            ));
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
        Ok(Self::physical_only(vol_id, needle_offset, seq))
    }

    pub fn decode_v2(buf: &[u8; DELETE_RECORD_LEN_V2]) -> Result<Self, FormatError> {
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != DELETE_RECORD_MAGIC_V2 {
            return Err(corrupt(
                "delete record",
                format!("invalid v2 magic {magic:#010x}"),
            ));
        }
        let expected_crc = u32::from_le_bytes(buf[96..100].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..96]);
        if actual_crc != expected_crc {
            return Err(corrupt(
                "delete record",
                format!("CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"),
            ));
        }
        let flags = u16::from_le_bytes(buf[38..40].try_into().unwrap());
        if flags != 0 {
            return Err(corrupt(
                "delete record",
                format!("non-zero flags {flags:#06x}"),
            ));
        }
        let vol_id = u64::from_le_bytes(buf[4..12].try_into().unwrap());
        let needle_offset = u64::from_le_bytes(buf[12..20].try_into().unwrap());
        let target_seq = u64::from_le_bytes(buf[20..28].try_into().unwrap());
        let delete_seq = u64::from_le_bytes(buf[28..36].try_into().unwrap());
        let raw_kind = buf[36];
        let id_len = buf[37];
        let created_unix = u64::from_le_bytes(buf[40..48].try_into().unwrap());
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&buf[48..80]);
        let mut source_node_id = [0u8; 16];
        source_node_id.copy_from_slice(&buf[80..96]);

        let kind = if delete_seq == 0 {
            if raw_kind != 0 || id_len != 0 || sha256 != [0u8; 32] || source_node_id != [0u8; 16] {
                return Err(corrupt(
                    "delete record",
                    "physical-only v2 record has non-zero logical metadata",
                ));
            }
            None
        } else {
            let k = ObjectKind::from_u8(raw_kind).ok_or_else(|| {
                corrupt("delete record", format!("unknown object kind {raw_kind}"))
            })?;
            validate_pack_kind_and_id_len("delete record", k, id_len)?;
            if k == ObjectKind::Config && sha256 != [0u8; 32] {
                return Err(corrupt(
                    "delete record",
                    "logical config v2 record has non-zero sha256",
                ));
            }
            Some(k)
        };

        Ok(Self {
            vol_id,
            needle_offset,
            target_seq,
            delete_seq,
            kind,
            id_len,
            created_unix,
            sha256,
            source_node_id,
        })
    }

    pub fn decode_versioned(version: DeletesLogVersion, buf: &[u8]) -> Result<Self, FormatError> {
        match version {
            DeletesLogVersion::V1 => {
                let arr: &[u8; DELETE_RECORD_LEN_V1] = buf.try_into().map_err(|_| {
                    corrupt(
                        "delete record",
                        format!("invalid v1 length {} (expected {DELETE_RECORD_LEN_V1})", buf.len()),
                    )
                })?;
                Self::decode_v1(arr)
            }
            DeletesLogVersion::V2 => {
                let arr: &[u8; DELETE_RECORD_LEN_V2] = buf.try_into().map_err(|_| {
                    corrupt(
                        "delete record",
                        format!("invalid v2 length {} (expected {DELETE_RECORD_LEN_V2})", buf.len()),
                    )
                })?;
                Self::decode_v2(arr)
            }
        }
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
    version: DeletesLogVersion,
    start_offset: u64,
    file_len: u64,
    mut on_record: F,
) -> io::Result<DeletesScanResult>
where
    R: Read + Seek,
    F: FnMut(DeleteRecord),
{
    let min_hdr_len = version.header_len();
    if start_offset < min_hdr_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("start_offset {start_offset} < {min_hdr_len}"),
        ));
    }
    if start_offset > file_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("start_offset {start_offset} > file_len {file_len}"),
        ));
    }

    let rec_len_u64 = version.record_len();
    let rec_len = rec_len_u64 as usize;

    reader.seek(SeekFrom::Start(start_offset))?;
    let mut offset = start_offset;
    let mut record_count = 0u64;
    let mut truncated_tail = false;

    let mut buf = [0u8; DELETE_RECORD_LEN_V2];
    while offset < file_len {
        let remaining = file_len - offset;
        if remaining < rec_len_u64 {
            truncated_tail = true;
            break;
        }
        reader.read_exact(&mut buf[..rec_len])?;
        let Ok(rec) = DeleteRecord::decode_versioned(version, &buf[..rec_len]) else {
            truncated_tail = true;
            break;
        };
        on_record(rec);
        record_count += 1;
        offset += rec_len_u64;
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
    fn pack_version_and_header_helpers() {
        assert_eq!(PackVersion::V1.magic(), *b"MRPK0001");
        assert_eq!(PackVersion::V2.magic(), *b"MRPK0002");
        assert_eq!(PackVersion::V1.toc_marker(), *b"MRTOC001");
        assert_eq!(PackVersion::V2.toc_marker(), *b"MRTOC002");
        assert_eq!(PackVersion::V1.needle_header_len(), 64);
        assert_eq!(PackVersion::V2.needle_header_len(), 80);
        assert_eq!(PackVersion::V1.toc_entry_len(), 64);
        assert_eq!(PackVersion::V2.toc_entry_len(), 80);
        assert_eq!(PackVersion::from_u8(1), Some(PackVersion::V1));
        assert_eq!(PackVersion::from_u8(2), Some(PackVersion::V2));
        assert_eq!(PackVersion::from_u8(0), None);
        assert_eq!(PackVersion::from_u8(3), None);

        let h1 = PackFileHeader::new_v1(0x1122).encode();
        let h2 = PackFileHeader::new_v2(0x3344).encode();
        assert_eq!(PackFileHeader::decode(&h1).unwrap(), PackFileHeader::new_v1(0x1122));
        assert_eq!(PackFileHeader::decode(&h2).unwrap(), PackFileHeader::new_v2(0x3344));
    }

    #[test]
    fn sealed_pack_v1_and_v2_and_bit_flip_detection() {
        let peer_id = [0xA7u8; 16];
        for version in [PackVersion::V1, PackVersion::V2] {
            let mut f = tempfile::tempfile().unwrap();
            let vol_id = 42u64;
            f.write_all(&PackFileHeader { version, vol_id }.encode())
                .unwrap();

            let mut toc = Vec::new();
            let mut offset = PACK_FILE_HEADER_LEN as u64;

            let payloads: Vec<(ObjectKind, Vec<u8>, [u8; 16])> = vec![
                (ObjectKind::Config, b"{\"id\":\"cfg\"}".to_vec(), [0u8; 16]),
                (ObjectKind::Snapshots, vec![0x11; 128], peer_id),
                (ObjectKind::Data, vec![0x22; 4096], peer_id),
            ];

            for (i, (kind, payload, src)) in payloads.iter().enumerate() {
                let sha: [u8; 32] = Sha256::digest(payload).into();
                let nh = NeedleHeader::new_with_source(
                    *kind,
                    (i + 1) as u64,
                    payload.len() as u64,
                    sha,
                    *src,
                )
                .unwrap();
                match version {
                    PackVersion::V1 => f.write_all(&nh.encode_v1().unwrap()).unwrap(),
                    PackVersion::V2 => f.write_all(&nh.encode_v2().unwrap()).unwrap(),
                }
                f.write_all(payload).unwrap();
                toc.push(TocEntry {
                    needle_offset: offset,
                    payload_len: payload.len() as u64,
                    seq: nh.seq,
                    kind: nh.kind,
                    id_len: nh.id_len,
                    sha256: sha,
                    source_node_id: if version == PackVersion::V2 {
                        *src
                    } else {
                        [0u8; 16]
                    },
                });
                offset += version.needle_header_len() + payload.len() as u64;
            }

            let footer =
                write_pack_toc_and_footer_versioned(&mut f, version, offset, toc.clone()).unwrap();
            let file_len = f.seek(SeekFrom::End(0)).unwrap();

            let (read_footer, read_toc) =
                read_sealed_pack_toc(&mut f, file_len, Some(vol_id)).unwrap();
            assert_eq!(read_footer, footer);
            assert_eq!(read_toc, toc);

            // Wrong expected vol_id fails.
            assert!(read_sealed_pack_toc(&mut f, file_len, Some(vol_id + 1)).is_err());

            // Bit-flip in every critical region fails cleanly:
            for flip_pos in [
                0u64,               // file header magic
                10,                 // file header vol_id
                offset + 2,         // TOC marker
                offset + 12,        // TOC entry byte -> caught by toc_crc32 before yielding!
                file_len - 32 + 2,  // footer toc_offset -> caught by footer_crc32
                file_len - 32 + 28, // footer magic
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
                assert!(res.is_err(), "v{} flip at {flip_pos} must error", version.as_u8());
                assert_eq!(
                    yielded, 0,
                    "corrupt TOC must yield zero entries (v{} flip {flip_pos})",
                    version.as_u8()
                );

                f.seek(SeekFrom::Start(flip_pos)).unwrap();
                f.write_all(&orig).unwrap();
            }
        }
    }

    #[test]
    fn sparse_file_over_16_gib_offsets_round_trip() {
        let mut f = tempfile::tempfile().unwrap();
        let vol_id = 999u64;
        let peer_id = [0x33u8; 16];
        f.write_all(&PackFileHeader::new_v2(vol_id).encode()).unwrap();

        let high_offset: u64 = 16 * 1024 * 1024 * 1024 + 4096;
        let payload = b"16GiB-boundary-payload";
        let sha: [u8; 32] = Sha256::digest(payload).into();
        let hdr =
            NeedleHeader::new_with_source(ObjectKind::Data, 77, payload.len() as u64, sha, peer_id)
                .unwrap();

        f.seek(SeekFrom::Start(high_offset)).unwrap();
        f.write_all(&hdr.encode_v2().unwrap()).unwrap();
        f.write_all(payload).unwrap();

        let toc_offset = high_offset + NEEDLE_HEADER_LEN_V2 as u64 + payload.len() as u64;
        let entry = TocEntry {
            needle_offset: high_offset,
            payload_len: payload.len() as u64,
            seq: 77,
            kind: ObjectKind::Data,
            id_len: 32,
            sha256: sha,
            source_node_id: peer_id,
        };
        let footer =
            write_pack_toc_and_footer_versioned(&mut f, PackVersion::V2, toc_offset, [entry])
                .unwrap();
        let file_len = f.seek(SeekFrom::End(0)).unwrap();
        assert!(file_len > 16 * 1024 * 1024 * 1024);

        let mut scanned = Vec::new();
        let scan = scan_pack_needles(&mut f, PackVersion::V2, high_offset, toc_offset, |off, h| {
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
    fn torn_tail_and_interrupted_seal_recovery_v1_and_v2() {
        for version in [PackVersion::V1, PackVersion::V2] {
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(&PackFileHeader { version, vol_id: 1 }.encode())
                .unwrap();

            let p1 = vec![0xAA; 100];
            let src = if version == PackVersion::V2 {
                [0x55u8; 16]
            } else {
                [0u8; 16]
            };
            let h1 = NeedleHeader::new_with_source(
                ObjectKind::Data,
                1,
                100,
                Sha256::digest(&p1).into(),
                src,
            )
            .unwrap();
            match version {
                PackVersion::V1 => f.write_all(&h1.encode_v1().unwrap()).unwrap(),
                PackVersion::V2 => f.write_all(&h1.encode_v2().unwrap()).unwrap(),
            }
            f.write_all(&p1).unwrap();
            let after_first = f.seek(SeekFrom::End(0)).unwrap();

            // Case 1: Interrupted seal (matching TOC marker + partial TOC, no footer)
            f.write_all(&version.toc_marker()).unwrap();
            f.write_all(&[0u8; 40]).unwrap();
            let len1 = f.seek(SeekFrom::End(0)).unwrap();

            let mut seen = Vec::new();
            let res = scan_pack_needles(
                &mut f,
                version,
                PACK_FILE_HEADER_LEN as u64,
                len1,
                |off, h| {
                    seen.push((off, h));
                },
            )
            .unwrap();
            assert_eq!(res.valid_end_offset, after_first);
            assert_eq!(res.needle_count, 1);
            assert!(res.truncated_tail);
            assert!(res.saw_toc_marker);
            assert_eq!(seen, vec![(PACK_FILE_HEADER_LEN as u64, h1)]);

            // Case 2: Truncated needle payload at tail
            f.set_len(after_first).unwrap();
            f.seek(SeekFrom::End(0)).unwrap();
            let p2 = vec![0xBB; 512];
            let h2 = NeedleHeader::new(ObjectKind::Data, 2, 512, Sha256::digest(&p2).into())
                .unwrap();
            match version {
                PackVersion::V1 => f.write_all(&h2.encode_v1().unwrap()).unwrap(),
                PackVersion::V2 => f.write_all(&h2.encode_v2().unwrap()).unwrap(),
            }
            f.write_all(&p2[..200]).unwrap();
            let len2 = f.seek(SeekFrom::End(0)).unwrap();

            seen.clear();
            let res2 = scan_pack_needles(
                &mut f,
                version,
                PACK_FILE_HEADER_LEN as u64,
                len2,
                |off, h| {
                    seen.push((off, h));
                },
            )
            .unwrap();
            assert_eq!(res2.valid_end_offset, after_first);
            assert_eq!(res2.needle_count, 1);
            assert!(res2.truncated_tail);
            assert!(!res2.saw_toc_marker);
        }
    }

    #[test]
    fn deletes_log_v1_empty_and_records_round_trip() {
        // Empty 16-byte v1 deletes.log must decode without reading extra bytes.
        let hdr = DeletesLogHeader::new_v1(3);
        let bytes = hdr.encode_v1();
        assert_eq!(bytes.len(), DELETES_LOG_HEADER_LEN_V1);
        let mut cursor = io::Cursor::new(&bytes[..]);
        let decoded = read_deletes_log_header(&mut cursor).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(decoded.min_retained_delete_seq, 0);

        // V1 records + torn tail
        let mut f = tempfile::tempfile().unwrap();
        let hdr1 = DeletesLogHeader::new_v1(5);
        f.write_all(&hdr1.encode_v1()).unwrap();
        let r1 = DeleteRecord::physical_only(1, 16, 10);
        let r2 = DeleteRecord::physical_only(2, 16 * 1024 * 1024 * 1024, 11);
        f.write_all(&r1.encode_v1()).unwrap();
        f.write_all(&r2.encode_v1()).unwrap();
        let clean_end = f.seek(SeekFrom::End(0)).unwrap();
        f.write_all(&r1.encode_v1()[..12]).unwrap();
        let dirty_len = f.seek(SeekFrom::End(0)).unwrap();

        f.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(read_deletes_log_header(&mut f).unwrap(), hdr1);
        let mut recs = Vec::new();
        let scan = scan_deletes_log(
            &mut f,
            DeletesLogVersion::V1,
            DELETES_LOG_HEADER_LEN_V1 as u64,
            dirty_len,
            |r| recs.push(r),
        )
        .unwrap();
        assert_eq!(scan.valid_end_offset, clean_end);
        assert_eq!(scan.record_count, 2);
        assert!(scan.truncated_tail);
        assert_eq!(recs, vec![r1, r2]);
    }

    #[test]
    fn deletes_log_v2_physical_logical_and_logical_only_round_trip() {
        let mut f = tempfile::tempfile().unwrap();
        let hdr = DeletesLogHeader::new_v2(9, 42);
        f.write_all(&hdr.encode_v2()).unwrap();

        let peer = [0x9Bu8; 16];
        let sha = [0xCDu8; 32];
        let r_phys = DeleteRecord::physical_only(1, 16, 10);
        let r_log_data =
            DeleteRecord::logical(2, 80, 20, 50, ObjectKind::Data, Some(sha), peer, 1_700_000_001)
                .unwrap();
        let r_log_cfg =
            DeleteRecord::logical(3, 16, 30, 51, ObjectKind::Config, None, [0u8; 16], 1_700_000_002)
                .unwrap();
        let r_log_only =
            DeleteRecord::logical(0, 0, 0, 52, ObjectKind::Index, Some(sha), peer, 1_700_000_003)
                .unwrap();

        assert!(!r_phys.is_logical());
        assert!(r_log_data.is_logical());
        assert!(r_log_cfg.is_logical());
        assert!(r_log_only.is_logical());
        assert_eq!(r_log_cfg.id_len, 0);
        assert_eq!(r_log_cfg.sha256, [0u8; 32]);
        assert_eq!(r_log_only.vol_id, 0);

        for r in [r_phys, r_log_data, r_log_cfg, r_log_only] {
            f.write_all(&r.encode_v2().unwrap()).unwrap();
        }
        let clean_end = f.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(
            clean_end,
            DELETES_LOG_HEADER_LEN_V2 as u64 + 4 * DELETE_RECORD_LEN_V2 as u64
        );
        // Append torn v2 record
        f.write_all(&r_phys.encode_v2().unwrap()[..55]).unwrap();
        let dirty_len = f.seek(SeekFrom::End(0)).unwrap();

        f.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(read_deletes_log_header(&mut f).unwrap(), hdr);
        let mut recs = Vec::new();
        let scan = scan_deletes_log(
            &mut f,
            DeletesLogVersion::V2,
            DELETES_LOG_HEADER_LEN_V2 as u64,
            dirty_len,
            |r| recs.push(r),
        )
        .unwrap();
        assert_eq!(scan.valid_end_offset, clean_end);
        assert_eq!(scan.record_count, 4);
        assert!(scan.truncated_tail);
        assert_eq!(recs, vec![r_phys, r_log_data, r_log_cfg, r_log_only]);

        // Truncated v2 header (20 bytes) fails cleanly.
        let hdr_v2_bytes = hdr.encode_v2();
        let mut short_v2 = io::Cursor::new(&hdr_v2_bytes[..20]);
        assert!(read_deletes_log_header(&mut short_v2).is_err());

        // Physical-only v2 record with corrupt CRC fails.
        let mut bad = r_log_data.encode_v2().unwrap();
        bad[50] ^= 0x01;
        assert!(DeleteRecord::decode_v2(&bad).is_err());

        // Physical-only v2 with non-zero source_node_id is rejected.
        let mut bad_phys = r_phys;
        bad_phys.source_node_id = peer;
        assert!(bad_phys.encode_v2().is_err());
    }

    proptest! {
        #[test]
        fn prop_random_needles_v1_v2_and_arbitrary_truncation(
            is_v2 in any::<bool>(),
            items in prop::collection::vec((0u8..5u8, any::<[u8; 16]>(), prop::collection::vec(any::<u8>(), 0..512)), 1..20),
            trunc_back in 0usize..2048
        ) {
            let version = if is_v2 { PackVersion::V2 } else { PackVersion::V1 };
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(&PackFileHeader { version, vol_id: 7 }.encode()).unwrap();

            let mut expected = Vec::new();
            let mut off = PACK_FILE_HEADER_LEN as u64;
            for (idx, (kind_idx, src_id, payload)) in items.iter().enumerate() {
                let kind = match kind_idx {
                    0 => ObjectKind::Config,
                    1 => ObjectKind::Keys,
                    2 => ObjectKind::Snapshots,
                    3 => ObjectKind::Index,
                    _ => ObjectKind::Data,
                };
                let sha: [u8; 32] = Sha256::digest(payload).into();
                let nh = NeedleHeader::new_with_source(
                    kind,
                    (idx + 1) as u64,
                    payload.len() as u64,
                    sha,
                    *src_id,
                ).unwrap();
                match version {
                    PackVersion::V1 => f.write_all(&nh.encode_v1().unwrap()).unwrap(),
                    PackVersion::V2 => f.write_all(&nh.encode_v2().unwrap()).unwrap(),
                }
                f.write_all(payload).unwrap();
                let mut exp_nh = nh;
                if version == PackVersion::V1 {
                    exp_nh.source_node_id = [0u8; 16];
                }
                expected.push((off, exp_nh));
                off += version.needle_header_len() + payload.len() as u64;
            }

            let total_len = off;
            let trunc_len = total_len.saturating_sub(trunc_back as u64).max(PACK_FILE_HEADER_LEN as u64);
            f.set_len(trunc_len).unwrap();

            let mut got = Vec::new();
            let scan = scan_pack_needles(&mut f, version, PACK_FILE_HEADER_LEN as u64, trunc_len, |o, h| {
                got.push((o, h));
            }).unwrap();

            let hdr_len = version.needle_header_len();
            let expected_complete: Vec<_> = expected
                .into_iter()
                .filter(|(o, h)| o + hdr_len + h.payload_len <= trunc_len)
                .collect();
            prop_assert_eq!(got, expected_complete);
            prop_assert_eq!(scan.truncated_tail, scan.valid_end_offset < trunc_len);
        }

        #[test]
        fn prop_delete_record_v2_round_trip(
            logical in any::<bool>(),
            vol_id in any::<u64>(),
            needle_offset in any::<u64>(),
            target_seq in any::<u64>(),
            delete_seq in 1u64..u64::MAX,
            kind_idx in 0u8..5u8,
            sha in any::<[u8; 32]>(),
            src in any::<[u8; 16]>(),
            created_unix in any::<u64>(),
        ) {
            let rec = if logical {
                let kind = match kind_idx {
                    0 => ObjectKind::Config,
                    1 => ObjectKind::Keys,
                    2 => ObjectKind::Snapshots,
                    3 => ObjectKind::Index,
                    _ => ObjectKind::Data,
                };
                DeleteRecord::logical(
                    vol_id,
                    needle_offset,
                    target_seq,
                    delete_seq,
                    kind,
                    (kind != ObjectKind::Config).then_some(sha),
                    src,
                    created_unix,
                ).unwrap()
            } else {
                DeleteRecord::physical_only(vol_id, needle_offset, target_seq)
            };
            let enc = rec.encode_v2().unwrap();
            let dec = DeleteRecord::decode_v2(&enc).unwrap();
            prop_assert_eq!(dec, rec);
        }

        #[test]
        fn prop_toc_entry_v1_v2_round_trip(
            is_v2 in any::<bool>(),
            needle_offset in 16u64..(1u64 << 50),
            payload_len in any::<u64>(),
            seq in any::<u64>(),
            kind_idx in 0u8..5u8,
            sha in any::<[u8; 32]>(),
            src in any::<[u8; 16]>(),
        ) {
            let kind = match kind_idx {
                0 => ObjectKind::Config,
                1 => ObjectKind::Keys,
                2 => ObjectKind::Snapshots,
                3 => ObjectKind::Index,
                _ => ObjectKind::Data,
            };
            let id_len = if kind == ObjectKind::Config { 0 } else { 32 };
            let entry = TocEntry {
                needle_offset,
                payload_len,
                seq,
                kind,
                id_len,
                sha256: sha,
                source_node_id: src,
            };
            if is_v2 {
                let enc = entry.encode_v2().unwrap();
                let dec = TocEntry::decode_versioned(PackVersion::V2, &enc).unwrap();
                prop_assert_eq!(dec, entry);
            } else {
                let enc = entry.encode_v1().unwrap();
                let dec = TocEntry::decode_versioned(PackVersion::V1, &enc).unwrap();
                let mut exp = entry;
                exp.source_node_id = [0u8; 16];
                prop_assert_eq!(dec, exp);
            }
        }
    }
}
