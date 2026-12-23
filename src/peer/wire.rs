//! `megarest-peer-v2` bidirectional stream wire framing and streaming helpers.

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::hash::Sha256Hasher;

pub const PROTOCOL_VERSION: u8 = 2;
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
    PrepareMutation = 0x10,
    CommitMutation = 0x11,
    AbortMutation = 0x12,
    QueryTx = 0x13,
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
            0x10 => Ok(Self::PrepareMutation),
            0x11 => Ok(Self::CommitMutation),
            0x12 => Ok(Self::AbortMutation),
            0x13 => Ok(Self::QueryTx),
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
pub struct WireGroupHello {
    pub group: String,
    pub role: String,
    pub group_epoch: u64,
    pub fenced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloRequest {
    pub protocol_version: u8,
    pub node_id: [u8; 16],
    pub node_name: String,
    pub config_version: u64,
    pub config_updated_unix: u64,
    pub config_origin_node: [u8; 16],
    pub config_sha256: [u8; 32],
    pub ui_users_version: u64,
    pub ui_users_updated_unix: u64,
    pub ui_users_origin_node: [u8; 16],
    pub ui_users_sha256: [u8; 32],
    pub groups: Vec<WireGroupHello>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloAck {
    pub ok: bool,
    pub error: Option<String>,
    pub protocol_version: u8,
    pub node_id: [u8; 16],
    pub node_name: String,
    pub config_version: u64,
    pub config_updated_unix: u64,
    pub config_origin_node: [u8; 16],
    pub config_sha256: [u8; 32],
    pub ui_users_version: u64,
    pub ui_users_updated_unix: u64,
    pub ui_users_origin_node: [u8; 16],
    pub ui_users_sha256: [u8; 32],
    pub groups: Vec<WireGroupHello>,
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
pub struct WireSoftDeletedRepo {
    pub group: String,
    pub repo: String,
    pub deleted_unix: u64,
    pub group_epoch: u64,
    pub origin_node: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListReposResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub repos: Vec<RepoHeadInfo>,
    #[serde(default)]
    pub soft_deleted_repos: Vec<WireSoftDeletedRepo>,
    #[serde(default)]
    pub soft_deletes_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListSeqSinceRequest {
    pub group: String,
    pub repo: String,
    pub after_seq: u64,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WireSeqOp {
    Put,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireSeqEntry {
    pub seq: u64,
    pub op: WireSeqOp,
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
    #[serde(default)]
    pub tombstones_truncated: bool,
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
    #[serde(default)]
    pub soft_deleted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeqNotifyAck {
    pub ok: bool,
    #[serde(default)]
    pub peer_pulled_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireTxMutation {
    DeleteBlob {
        kind: u8,
        sha256_hex: Option<String>,
    },
    CreateRepo,
    PutConfig {
        sha256_hex: String,
        payload_len: u64,
    },
    SoftDeleteRepo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareMutationRequest {
    pub tx_id: [u8; 16],
    pub group: String,
    pub repo: String,
    pub group_epoch: u64,
    pub expected_peer_max_seq: u64,
    pub lease_ms: u64,
    pub mutation: WireTxMutation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrepareMutationStatus {
    Prepared,
    Busy,
    SeqAdvanced,
    EpochMismatch,
    Conflict,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareMutationResponse {
    pub ok: bool,
    pub status: PrepareMutationStatus,
    pub holder_node_id: Option<[u8; 16]>,
    pub peer_max_seq: Option<u64>,
    pub peer_epoch: Option<u64>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitMutationRequest {
    pub tx_id: [u8; 16],
    pub group: String,
    pub repo: String,
    pub commit_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitMutationResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbortMutationRequest {
    pub tx_id: [u8; 16],
    pub group: String,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbortMutationResponse {
    pub ok: bool,
    pub code: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueryTxRequest {
    pub tx_id: [u8; 16],
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WireTxDecision {
    Committed,
    Aborted,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueryTxResponse {
    pub ok: bool,
    pub decision: WireTxDecision,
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
    #[serde(default)]
    pub recent_sha256s: Vec<[u8; 32]>,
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
    let mut hasher = Sha256Hasher::new();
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

    let digest = hasher.finalize();
    if let Some(exp) = expected_sha256
        && &digest != exp
    {
        return Err(WireError::ChecksumMismatch);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn protocol_version_and_opcodes_round_trip() {
        assert_eq!(PROTOCOL_VERSION, 2);

        let ops = [
            (0x01u8, PeerOp::Hello),
            (0x02, PeerOp::Ping),
            (0x03, PeerOp::ListRepos),
            (0x04, PeerOp::ListSeqSince),
            (0x05, PeerOp::ListKindHashes),
            (0x06, PeerOp::FetchBlob),
            (0x07, PeerOp::SeqNotify),
            (0x10, PeerOp::PrepareMutation),
            (0x11, PeerOp::CommitMutation),
            (0x12, PeerOp::AbortMutation),
            (0x13, PeerOp::QueryTx),
            (0x20, PeerOp::PeerLockPut),
            (0x21, PeerOp::PeerLockDelete),
            (0x22, PeerOp::PeerLockList),
            (0x23, PeerOp::PeerLockGet),
            (0x30, PeerOp::ConfigPush),
        ];
        for (tag, op) in ops {
            assert_eq!(op as u8, tag);
            assert_eq!(PeerOp::try_from(tag).unwrap(), op);
        }

        for invalid in [0x00u8, 0x08, 0x0f, 0x14, 0x1f, 0x24, 0x2f, 0x31, 0xff] {
            assert!(matches!(
                PeerOp::try_from(invalid),
                Err(WireError::UnknownOp(v)) if v == invalid
            ));
        }
    }

    #[test]
    fn v2_hello_and_replication_structs_serde_round_trip() {
        let hello = HelloRequest {
            protocol_version: PROTOCOL_VERSION,
            node_id: [1u8; 16],
            node_name: "colo".to_string(),
            config_version: 7,
            config_updated_unix: 1_700_000_000,
            config_origin_node: [2u8; 16],
            config_sha256: [3u8; 32],
            ui_users_version: 2,
            ui_users_updated_unix: 1_700_000_100,
            ui_users_origin_node: [4u8; 16],
            ui_users_sha256: [5u8; 32],
            groups: vec![WireGroupHello {
                group: "photos".to_string(),
                role: "active".to_string(),
                group_epoch: 3,
                fenced: false,
            }],
        };
        let hello_json = serde_json::to_vec(&hello).unwrap();
        assert_eq!(serde_json::from_slice::<HelloRequest>(&hello_json).unwrap(), hello);

        let ack = HelloAck {
            ok: true,
            error: None,
            protocol_version: PROTOCOL_VERSION,
            node_id: [6u8; 16],
            node_name: "home".to_string(),
            config_version: 7,
            config_updated_unix: 1_700_000_000,
            config_origin_node: [2u8; 16],
            config_sha256: [3u8; 32],
            ui_users_version: 2,
            ui_users_updated_unix: 1_700_000_100,
            ui_users_origin_node: [4u8; 16],
            ui_users_sha256: [5u8; 32],
            groups: vec![WireGroupHello {
                group: "photos".to_string(),
                role: "passive".to_string(),
                group_epoch: 3,
                fenced: true,
            }],
        };
        let ack_json = serde_json::to_vec(&ack).unwrap();
        assert_eq!(serde_json::from_slice::<HelloAck>(&ack_json).unwrap(), ack);

        let list_repos = ListReposResponse {
            ok: true,
            error: None,
            repos: vec![RepoHeadInfo {
                group: "photos".to_string(),
                repo: "main".to_string(),
                max_local_seq: 42,
                has_config: true,
                logical_bytes: 1024,
            }],
            soft_deleted_repos: vec![WireSoftDeletedRepo {
                group: "photos".to_string(),
                repo: "old".to_string(),
                deleted_unix: 1_700_000_200,
                group_epoch: 4,
                origin_node: [9u8; 16],
            }],
            soft_deletes_truncated: true,
        };
        let lr_json = serde_json::to_vec(&list_repos).unwrap();
        assert_eq!(
            serde_json::from_slice::<ListReposResponse>(&lr_json).unwrap(),
            list_repos
        );

        let lr_min: ListReposResponse =
            serde_json::from_str(r#"{"ok":true,"error":null,"repos":[]}"#).unwrap();
        assert!(lr_min.soft_deleted_repos.is_empty());
        assert!(!lr_min.soft_deletes_truncated);

        let seq_resp = ListSeqSinceResponse {
            ok: true,
            code: None,
            error: None,
            peer_max_local_seq: 101,
            has_more: false,
            tombstones_truncated: true,
            entries: vec![
                WireSeqEntry {
                    seq: 100,
                    op: WireSeqOp::Put,
                    kind: 1,
                    sha256_hex: Some("aa".repeat(32)),
                    payload_len: 512,
                },
                WireSeqEntry {
                    seq: 101,
                    op: WireSeqOp::Delete,
                    kind: 1,
                    sha256_hex: Some("bb".repeat(32)),
                    payload_len: 0,
                },
            ],
        };
        let seq_json = serde_json::to_string(&seq_resp).unwrap();
        assert!(seq_json.contains(r#""op":"put""#));
        assert!(seq_json.contains(r#""op":"delete""#));
        assert_eq!(
            serde_json::from_str::<ListSeqSinceResponse>(&seq_json).unwrap(),
            seq_resp
        );

        let seq_min: ListSeqSinceResponse = serde_json::from_str(
            r#"{"ok":true,"code":null,"error":null,"peer_max_local_seq":0,"has_more":false,"entries":[]}"#,
        )
        .unwrap();
        assert!(!seq_min.tombstones_truncated);

        let notify = SeqNotifyMessage {
            group: "photos".to_string(),
            repo: "main".to_string(),
            max_local_seq: 101,
            ack_peer_pulled_seq: Some(99),
            soft_deleted: Some(true),
        };
        let notify_json = serde_json::to_vec(&notify).unwrap();
        assert_eq!(
            serde_json::from_slice::<SeqNotifyMessage>(&notify_json).unwrap(),
            notify
        );
        let notify_min: SeqNotifyMessage = serde_json::from_str(
            r#"{"group":"photos","repo":"main","max_local_seq":1,"ack_peer_pulled_seq":null}"#,
        )
        .unwrap();
        assert_eq!(notify_min.soft_deleted, None);
    }

    #[test]
    fn v2_two_pc_and_config_push_structs_serde_round_trip() {
        let mutations = [
            (
                WireTxMutation::DeleteBlob {
                    kind: 1,
                    sha256_hex: Some("cc".repeat(32)),
                },
                r#""op":"delete_blob""#,
            ),
            (WireTxMutation::CreateRepo, r#""op":"create_repo""#),
            (
                WireTxMutation::PutConfig {
                    sha256_hex: "dd".repeat(32),
                    payload_len: 155,
                },
                r#""op":"put_config""#,
            ),
            (WireTxMutation::SoftDeleteRepo, r#""op":"soft_delete_repo""#),
        ];
        for (mutation, tag_snippet) in mutations {
            let req = PrepareMutationRequest {
                tx_id: [0x11; 16],
                group: "photos".to_string(),
                repo: "main".to_string(),
                group_epoch: 5,
                expected_peer_max_seq: 200,
                lease_ms: 10_000,
                mutation,
            };
            let json = serde_json::to_string(&req).unwrap();
            assert!(json.contains(tag_snippet), "missing {tag_snippet} in {json}");
            assert_eq!(
                serde_json::from_str::<PrepareMutationRequest>(&json).unwrap(),
                req
            );
        }

        for (status, expected_str) in [
            (PrepareMutationStatus::Prepared, r#""prepared""#),
            (PrepareMutationStatus::Busy, r#""busy""#),
            (PrepareMutationStatus::SeqAdvanced, r#""seq_advanced""#),
            (PrepareMutationStatus::EpochMismatch, r#""epoch_mismatch""#),
            (PrepareMutationStatus::Conflict, r#""conflict""#),
            (PrepareMutationStatus::Error, r#""error""#),
        ] {
            let s = serde_json::to_string(&status).unwrap();
            assert_eq!(s, expected_str);
            assert_eq!(
                serde_json::from_str::<PrepareMutationStatus>(&s).unwrap(),
                status
            );
        }

        let prep_resp = PrepareMutationResponse {
            ok: false,
            status: PrepareMutationStatus::Busy,
            holder_node_id: Some([0x22; 16]),
            peer_max_seq: Some(201),
            peer_epoch: Some(5),
            message: Some("locked".to_string()),
        };
        let pr_json = serde_json::to_vec(&prep_resp).unwrap();
        assert_eq!(
            serde_json::from_slice::<PrepareMutationResponse>(&pr_json).unwrap(),
            prep_resp
        );

        let commit_req = CommitMutationRequest {
            tx_id: [0x11; 16],
            group: "photos".to_string(),
            repo: "main".to_string(),
            commit_unix: 1_700_000_500,
        };
        assert_eq!(
            serde_json::from_slice::<CommitMutationRequest>(
                &serde_json::to_vec(&commit_req).unwrap()
            )
            .unwrap(),
            commit_req
        );
        let commit_resp = CommitMutationResponse {
            ok: true,
            code: None,
            error: None,
        };
        assert_eq!(
            serde_json::from_slice::<CommitMutationResponse>(
                &serde_json::to_vec(&commit_resp).unwrap()
            )
            .unwrap(),
            commit_resp
        );

        let abort_req = AbortMutationRequest {
            tx_id: [0x11; 16],
            group: "photos".to_string(),
            repo: "main".to_string(),
        };
        assert_eq!(
            serde_json::from_slice::<AbortMutationRequest>(
                &serde_json::to_vec(&abort_req).unwrap()
            )
            .unwrap(),
            abort_req
        );
        let abort_resp = AbortMutationResponse {
            ok: true,
            code: Some("aborted".to_string()),
            error: None,
        };
        assert_eq!(
            serde_json::from_slice::<AbortMutationResponse>(
                &serde_json::to_vec(&abort_resp).unwrap()
            )
            .unwrap(),
            abort_resp
        );

        let query_req = QueryTxRequest { tx_id: [0x33; 16] };
        assert_eq!(
            serde_json::from_slice::<QueryTxRequest>(&serde_json::to_vec(&query_req).unwrap())
                .unwrap(),
            query_req
        );
        for (decision, expected_str) in [
            (WireTxDecision::Committed, r#""committed""#),
            (WireTxDecision::Aborted, r#""aborted""#),
            (WireTxDecision::Unknown, r#""unknown""#),
        ] {
            let resp = QueryTxResponse { ok: true, decision };
            let s = serde_json::to_string(&resp).unwrap();
            assert!(s.contains(expected_str));
            assert_eq!(serde_json::from_str::<QueryTxResponse>(&s).unwrap(), resp);
        }

        let push = ConfigPushRequest {
            target: "config.toml".to_string(),
            version: 10,
            updated_unix: 1_700_000_999,
            origin_node: [1u8; 16],
            sender_node_id: [2u8; 16],
            prev_sha256: [3u8; 32],
            base_sha256: [4u8; 32],
            recent_sha256s: vec![[5u8; 32], [6u8; 32]],
            payload_sha256: [7u8; 32],
            payload_toml: "[default]\n".to_string(),
        };
        assert_eq!(
            serde_json::from_slice::<ConfigPushRequest>(&serde_json::to_vec(&push).unwrap())
                .unwrap(),
            push
        );

        let mut push_map = serde_json::to_value(&push).unwrap();
        push_map.as_object_mut().unwrap().remove("recent_sha256s");
        let push_defaulted: ConfigPushRequest = serde_json::from_value(push_map).unwrap();
        assert!(push_defaulted.recent_sha256s.is_empty());
    }

    #[tokio::test]
    async fn stream_copy_with_sha256_validates_digest_and_length() {
        let payload = b"megarest-peer-v2-payload";
        let mut expected_hasher = Sha256Hasher::new();
        expected_hasher.update(payload);
        let expected_digest = expected_hasher.finalize();

        let mut out = Vec::new();
        let got = stream_copy_with_sha256(
            &mut Cursor::new(payload.as_slice()),
            &mut out,
            payload.len() as u64,
            Some(&expected_digest),
        )
        .await
        .unwrap();
        assert_eq!(got, expected_digest);
        assert_eq!(out, payload);

        let wrong_digest = [0u8; 32];
        let mut out2 = Vec::new();
        assert!(matches!(
            stream_copy_with_sha256(
                &mut Cursor::new(payload.as_slice()),
                &mut out2,
                payload.len() as u64,
                Some(&wrong_digest),
            )
            .await,
            Err(WireError::ChecksumMismatch)
        ));

        let mut out3 = Vec::new();
        assert!(matches!(
            stream_copy_with_sha256(
                &mut Cursor::new(payload.as_slice()),
                &mut out3,
                payload.len() as u64 + 1,
                None,
            )
            .await,
            Err(WireError::PayloadLengthMismatch { .. })
        ));

        let mut out4 = Vec::new();
        assert!(matches!(
            stream_copy_with_sha256(
                &mut Cursor::new(payload.as_slice()),
                &mut out4,
                payload.len() as u64 - 1,
                None,
            )
            .await,
            Err(WireError::PayloadLengthMismatch { .. })
        ));
    }
}
