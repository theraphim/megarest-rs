//! Post-quantum (`ML-DSA` + `ML-KEM`) QUIC peer transport (`megarest-peer-v1`).

pub mod bbr;
pub mod cert;
pub mod config;
pub mod replicator;
pub mod tls;
pub mod transport;
pub mod wire;

pub use bbr::{PeerBbr, PeerBbrConfig};
pub use cert::{
    GeneratedPeerCert, PeerKeyAlg, generate_self_signed_peer_cert, write_peer_cert_files,
};
pub use config::{
    PeerEntryConfig, PeerGroupMapping, PeerGroupRole, PeerSyncConfigMode, PeersConfig,
    PeersConfigError, RedactedPeerEntry, RedactedPeerGroupMapping, RedactedPeersConfig,
    validate_node_or_peer_name,
};
pub use replicator::{
    PeerPipelineStats, PeerReplicationEngine, ReconcileReport, ReplicationMetricsSnapshot,
    RepoReplicationMetrics, SyncOpError, VerifyHealReport,
};
pub use tls::{PEER_ALPN, PEER_SNI, build_peer_quic_configs, peer_pqc_crypto_provider};
pub use transport::{
    DefaultPeerRpcHandler, FreeBytesFn, PeerConnectionState, PeerError, PeerLinkStatus,
    PeerQuicRates, PeerQuicStats, PeerRpcHandler, PeerSocketStats, PeerTransport,
    ReplicatedGroupsFn, RpcBoxFuture,
};
pub use wire::{PeerOp, WireError};
