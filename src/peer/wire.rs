//! `megarest-peer-v1` bidirectional stream wire framing and streaming helpers.

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_HEADER_BYTES: usize = 16 * 1024 * 1024;
pub const STREAM_CHUNK_BYTES: usize = 256 * 1024;
pub const MAX_CONFIG_PUSH_TOML_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerOp {
    Hello = 0x01,
    Ping = 0x02,
    ListRepos = 0x03,
    ListSeqSince = 0x04,
    ListKindHashes = 0x05,
    FetchBlob = 0x06,
    SeqNotify = 0x07,
    PeerDelete = 0x10,
    PeerCreateRepo = 0x11,
    PeerPutConfig = 0x12,
    PeerSoftDeleteRepo = 0x13,
    PeerLockPut = 0x20,
    PeerLockDelete = 0x21,
    PeerLockList = 0x22,
    PeerLockGet = 0x23,
    ConfigPush = 0x30,
}

impl TryFrom<u8> for PeerOp {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::Ping),
            0x03 => Ok(Self::ListRepos),
            0x04 => Ok(Self::ListSeqSince),
            0x05 => Ok(Self::ListKindHashes),
            0x06 => Ok(Self::FetchBlob),
            0x07 => Ok(Self::SeqNotify),
            0x10 => Ok(Self::PeerDelete),
            0x11 => Ok(Self::PeerCreateRepo),
            0x12 => Ok(Self::PeerPutConfig),
            0x13 => Ok(Self::PeerSoftDeleteRepo),
            0x20 => Ok(Self::PeerLockPut),
            0x21 => Ok(Self::PeerLockDelete),
            0x22 => Ok(Self::PeerLockList),
            0x23 => Ok(Self::PeerLockGet),
            0x30 => Ok(Self::ConfigPush),
            other => Err(WireError::UnknownOp(other)),
        }
    }
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown peer op tag 0x{0:02x}")]
    UnknownOp(u8),
    #[error("frame header length {0} exceeds max {MAX_HEADER_BYTES}")]
    HeaderTooLarge(usize),
    #[error("unexpected frame op: expected {expected:?}, got {actual:?}")]
    UnexpectedOp { expected: PeerOp, actual: PeerOp },
    #[error("stream payload length mismatch: expected {expected} bytes, got {actual}")]
    PayloadLengthMismatch { expected: u64, actual: u64 },
    #[error("stream payload SHA-256 mismatch")]
    ChecksumMismatch,
    #[error("JSON encode/decode error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("QUIC write error: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("QUIC read error: {0}")]
    Read(#[from] quinn::ReadExactError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloRequest {
    pub protocol_version: u8,
    pub node_id: [u8; 16],
    pub cluster_epoch: u64,
    pub standalone_mode: bool,
    pub config_version: u64,
    pub config_updated_unix: u64,
    pub config_origin_node: [u8; 16],
    pub config_sha256: [u8; 32],
    pub ui_users_version: u64,
    pub ui_users_updated_unix: u64,
    pub ui_users_origin_node: [u8; 16],
    pub ui_users_sha256: [u8; 32],
    pub replicated_groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloAck {
    pub ok: bool,
    pub epoch_mismatch: bool,
    pub error: Option<String>,
    pub protocol_version: u8,
    pub node_id: [u8; 16],
    pub cluster_epoch: u64,
    pub standalone_mode: bool,
    pub config_version: u64,
    pub config_updated_unix: u64,
    pub config_origin_node: [u8; 16],
    pub config_sha256: [u8; 32],
    pub ui_users_version: u64,
    pub ui_users_updated_unix: u64,
    pub ui_users_origin_node: [u8; 16],
    pub ui_users_sha256: [u8; 32],
    pub replicated_groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingRequest {
    pub sent_unix_ms: u64,
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingResponse {
    pub nonce: u64,
    pub server_unix_ms: u64,
    pub free_bytes: u64,
    pub active_sync_repos: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BasicErrorResponse {
    pub ok: bool,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListReposRequest {
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoHeadInfo {
    pub group: String,
    pub repo: String,
    pub max_local_seq: u64,
    pub has_config: bool,
    pub logical_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListReposResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub repos: Vec<RepoHeadInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListSeqSinceRequest {
    pub group: String,
    pub repo: String,
    pub after_seq: u64,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireSeqEntry {
    pub seq: u64,
    pub kind: u8,
    pub sha256_hex: Option<String>,
    pub payload_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListSeqSinceResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
    pub peer_max_local_seq: u64,
    pub has_more: bool,
    pub entries: Vec<WireSeqEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListKindHashesRequest {
    pub group: String,
    pub repo: String,
    pub kind: u8,
    pub after_hex: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireBlobHash {
    pub sha256_hex: String,
    pub payload_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListKindHashesResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
    pub peer_max_local_seq: u64,
    pub has_more: bool,
    pub entries: Vec<WireBlobHash>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchBlobRequest {
    pub group: String,
    pub repo: String,
    pub kind: u8,
    pub sha256_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchBlobResponseHeader {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
    pub payload_len: u64,
    pub sha256_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeqNotifyMessage {
    pub group: String,
    pub repo: String,
    pub max_local_seq: u64,
    pub ack_peer_pulled_seq: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeqNotifyAck {
    pub ok: bool,
    #[serde(default)]
    pub peer_pulled_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerDeleteRequest {
    pub group: String,
    pub repo: String,
    pub kind: u8,
    pub sha256_hex: Option<String>,
    pub expected_peer_max_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerDeleteResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
    pub deleted: bool,
    pub peer_max_local_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerCreateRepoRequest {
    pub group: String,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerCreateRepoResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
    pub already_existed_empty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerPutConfigRequest {
    pub group: String,
    pub repo: String,
    pub payload_len: u64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerPutConfigResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerSoftDeleteRepoRequest {
    pub group: String,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerSoftDeleteRepoResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
    pub not_found: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockPutRequest {
    pub group: String,
    pub repo: String,
    pub sha256_hex: String,
    pub payload_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockPutResponse {
    pub ok: bool,
    pub already_exists: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockDeleteRequest {
    pub group: String,
    pub repo: String,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockDeleteResponse {
    pub ok: bool,
    pub deleted: bool,
    pub not_found: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockListRequest {
    pub group: String,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockListResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub entries: Vec<WireBlobHash>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockGetRequest {
    pub group: String,
    pub repo: String,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLockGetResponseHeader {
    pub ok: bool,
    pub not_found: bool,
    pub error: Option<String>,
    pub payload_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigPushRequest {
    pub target: String,
    pub version: u64,
    pub updated_unix: u64,
    pub origin_node: [u8; 16],
    pub sender_node_id: [u8; 16],
    pub prev_sha256: [u8; 32],
    #[serde(default)]
    pub base_sha256: [u8; 32],
    pub payload_sha256: [u8; 32],
    pub payload_toml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigPushResponse {
    pub ok: bool,
    pub applied: bool,
    pub conflict: bool,
    pub code: Option<String>,
    pub error: Option<String>,
    pub current_version: u64,
    pub current_sha256: [u8; 32],
}

pub async fn write_frame_header<T: Serialize>(
    send: &mut quinn::SendStream,
    op: PeerOp,
    header: &T,
) -> Result<(), WireError> {
    let json = serde_json::to_vec(header)?;
    if json.len() > MAX_HEADER_BYTES {
        return Err(WireError::HeaderTooLarge(json.len()));
    }
    let len_u32 = u32::try_from(json.len()).map_err(|_| WireError::HeaderTooLarge(json.len()))?;
    let mut buf = BytesMut::with_capacity(6 + json.len());
    buf.put_u8(PROTOCOL_VERSION);
    buf.put_u8(op as u8);
    buf.put_slice(&len_u32.to_le_bytes());
    buf.put_slice(&json);
    send.write_chunk(buf.freeze()).await?;
    Ok(())
}

pub async fn read_frame_header(recv: &mut quinn::RecvStream) -> Result<(PeerOp, Vec<u8>), WireError> {
    let mut prefix = [0u8; 6];
    recv.read_exact(&mut prefix).await?;
    if prefix[0] != PROTOCOL_VERSION {
        return Err(WireError::UnsupportedVersion(prefix[0]));
    }
    let op = PeerOp::try_from(prefix[1])?;
    let len = u32::from_le_bytes(prefix[2..6].try_into().unwrap()) as usize;
    if len > MAX_HEADER_BYTES {
        return Err(WireError::HeaderTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok((op, buf))
}

pub async fn read_typed_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut quinn::RecvStream,
    expected_op: PeerOp,
) -> Result<T, WireError> {
    let (op, json) = read_frame_header(recv).await?;
    if op != expected_op {
        return Err(WireError::UnexpectedOp {
            expected: expected_op,
            actual: op,
        });
    }
    Ok(serde_json::from_slice(&json)?)
}

/// Copies `expected_len` bytes in 256 KiB chunks while validating exact length and optional SHA-256.
pub async fn stream_copy_with_sha256<R, W>(
    reader: &mut R,
    writer: &mut W,
    expected_len: u64,
    expected_sha256: Option<&[u8; 32]>,
) -> Result<[u8; 32], WireError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut hasher = Sha256::new();
    let mut copied = 0u64;

    while copied < expected_len {
        let want = usize::try_from(expected_len - copied)
            .unwrap_or(STREAM_CHUNK_BYTES)
            .min(STREAM_CHUNK_BYTES);
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(WireError::PayloadLengthMismatch {
                expected: expected_len,
                actual: copied,
            });
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n]).await?;
        copied += n as u64;
    }

    // Ensure sender did not append trailing bytes beyond expected_len.
    let mut extra = [0u8; 1];
    if reader.read(&mut extra).await? != 0 {
        return Err(WireError::PayloadLengthMismatch {
            expected: expected_len,
            actual: copied + 1,
        });
    }

    let digest: [u8; 32] = hasher.finalize().into();
    if let Some(exp) = expected_sha256
        && &digest != exp
    {
        return Err(WireError::ChecksumMismatch);
    }
    Ok(digest)
}
