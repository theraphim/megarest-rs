//! Post-quantum (`ML-DSA` + `ML-KEM`) QUIC peer transport (`megarest-peer-v2`).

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
    PeerAggregateMetrics, PeerPipelineCounters, PeerPipelineStageSnapshot, PeerPipelineStats,
    PeerReplicationEngine, ReconcileReport, ReplicationMetricsSnapshot, RepoReplicationMetrics,
    SyncOpError, VerifyHealReport,
};
pub use tls::{
    DynamicPeerCertVerifier, PEER_ALPN, PEER_SNI, SinglePinServerCertVerifier,
    build_peer_client_config, build_peer_server_config, extract_verified_peer_cert,
    load_local_peer_identity, peer_pqc_crypto_provider,
};
pub use transport::{
    DefaultPeerRpcHandler, FreeBytesFn, GroupHellosFn, PeerConnEvent, PeerConnectionState,
    PeerError, PeerLinkStatus, PeerQuicRates, PeerQuicStats, PeerRpcHandler, PeerSocketStats,
    PeerTargetMeta, PeerTransport, PeersReloadDiff, RpcBoxFuture,
};
pub use wire::{PeerOp, WireError, WireGroupHello};
