//! Post-quantum mutual TLS configuration and SHA-256 certificate pinning
//! for `megarest-peer-v2` QUIC transport.

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, PeerIncompatible,
    SignatureScheme,
};
use sha2::{Digest, Sha256};

use crate::config::PeerCongestionControl;
use crate::x509::{TlsCertInfo, parse_x509_leaf};

use super::bbr::PeerBbrConfig;

pub const PEER_ALPN: &[u8] = b"megarest-peer-v2";
pub const PEER_SNI: &str = "megarest-peer";
pub const PEER_KEEPALIVE: Duration = Duration::from_secs(5);
pub const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
pub const PEER_MAX_CONCURRENT_BIDI_STREAMS: u32 = 256;
/// Per-stream receive window (8 MiB). Kept well below
/// `PEER_CONN_RECV_WINDOW_BYTES / default_concurrency` (256 MiB / 16 = 16 MiB)
/// so concurrent bulk `FetchBlob` streams are bounded to 128 MiB and leave
/// 128 MiB of connection-level `send_window` / `max_data` headroom for
/// high-priority `Ping` and control RPCs while cutting `STREAM_DATA_BLOCKED`
/// and `MAX_STREAM_DATA` churn on 16+ MiB packs.
pub const PEER_STREAM_RECV_WINDOW_BYTES: u32 = 8 * 1024 * 1024;
pub const PEER_CONN_RECV_WINDOW_BYTES: u32 = 256 * 1024 * 1024;
pub const PEER_SEND_WINDOW_BYTES: u64 = 256 * 1024 * 1024;
pub const PEER_ACK_ELICITING_THRESHOLD: u32 = 9;
pub const PEER_MAX_ACK_DELAY: Duration = Duration::from_millis(10);
/// Reordering tolerance in packet-number space before FACK loss detection
/// declares a packet lost (Quinn default is 3, which causes spurious 30%
/// CUBIC cwnd cuts on sub-millisecond ECMP/WAN reordering because Quinn
/// lacks dynamic reordering adaptation and DSACK cwnd undo).
pub const PEER_PACKET_THRESHOLD: u32 = 32;
/// Disable immediate out-of-order ACKs (`0` per ACK-frequency draft):
/// `PEER_ACK_ELICITING_THRESHOLD = 9` already ACKs every 10 packets (<1 ms at speed)
/// and `PEER_MAX_ACK_DELAY = 10ms` bounds idle ACKs, while avoiding ~30-packet
/// back-to-back immediate ACK storms after burst drops when `reordering_threshold = 31`.
pub const PEER_ACK_REORDERING_THRESHOLD: u32 = 0;
pub const PEER_INITIAL_CWND_BYTES: u64 = 256 * 1024;
pub const PEER_CUBIC_INITIAL_WINDOW_BYTES: u64 = PEER_INITIAL_CWND_BYTES;
/// QUIC stream priority for low-latency control, lock, metadata, and ping RPCs
/// so they preempt bulk `FetchBlob` transfers without head-of-line blocking.
pub const PEER_STREAM_PRIORITY_CONTROL: i32 = 10;
/// QUIC stream priority for bulk `FetchBlob` payload responses (Quinn default).
pub const PEER_STREAM_PRIORITY_BULK: i32 = 0;

/// Returns the dedicated peer `CryptoProvider` using ML-KEM key exchange only
/// (no 256-bit X25519 / P-256 fallback) over TLS 1.3 cipher suites.
pub fn peer_pqc_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::MLKEM1024,
        aws_lc_rs::kx_group::MLKEM768,
    ];
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
    ];
    Arc::new(provider)
}

#[derive(Debug)]
struct PeerCertPolicyError(String);

impl std::fmt::Display for PeerCertPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PeerCertPolicyError {}

fn parse_mldsa_leaf_and_digest(end_entity: &CertificateDer<'_>) -> Result<(TlsCertInfo, [u8; 32]), Error> {
    let info = parse_x509_leaf(end_entity.as_ref(), 1)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if !info.key_alg.starts_with("ML-DSA-") {
        return Err(Error::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(PeerCertPolicyError(format!(
                "peer certificate must use ML-DSA, found {}",
                info.key_alg
            )))),
        )));
    }
    let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
    Ok((info, actual))
}

fn check_cert_validity(info: &TlsCertInfo, now: UnixTime) -> Result<(), Error> {
    let now_i64 = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    if now_i64 < info.not_before_epoch {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    if now_i64 > info.not_after_epoch {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    Ok(())
}

fn verify_mldsa_tls13_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    supported_algs: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, Error> {
    if !matches!(
        dss.scheme,
        SignatureScheme::ML_DSA_87 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_44
    ) {
        return Err(Error::InvalidCertificate(CertificateError::BadSignature));
    }
    verify_tls13_signature(message, cert, dss, supported_algs)
}

fn mldsa_verify_schemes() -> Vec<SignatureScheme> {
    vec![
        SignatureScheme::ML_DSA_87,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_44,
    ]
}

/// Inbound mTLS client certificate verifier backed by a hot-reloadable
/// `sha256 -> peer_name` pin map.
#[derive(Debug)]
pub struct DynamicPeerCertVerifier {
    pins: Arc<ArcSwap<HashMap<[u8; 32], String>>>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl DynamicPeerCertVerifier {
    pub fn new(
        pins: Arc<ArcSwap<HashMap<[u8; 32], String>>>,
        supported_algs: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            pins,
            supported_algs,
        }
    }
}

impl ClientCertVerifier for DynamicPeerCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let (info, actual) = parse_mldsa_leaf_and_digest(end_entity)?;
        let pins = self.pins.load();
        // Check every configured pin without short-circuiting.
        let mut matched = 0u8;
        for expected in pins.keys() {
            matched |= u8::from(ct_eq_32(&actual, expected));
        }
        if std::hint::black_box(matched) == 0 {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        check_cert_validity(&info, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_mldsa_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        mldsa_verify_schemes()
    }
}

/// Outbound mTLS server certificate verifier pinned strictly to one target
/// peer's ML-DSA leaf certificate SHA-256 digest.
#[derive(Debug)]
pub struct SinglePinServerCertVerifier {
    expected_sha256: [u8; 32],
    supported_algs: WebPkiSupportedAlgorithms,
}

impl SinglePinServerCertVerifier {
    pub fn new(expected_sha256: [u8; 32], supported_algs: WebPkiSupportedAlgorithms) -> Self {
        Self {
            expected_sha256,
            supported_algs,
        }
    }
}

impl ServerCertVerifier for SinglePinServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (info, actual) = parse_mldsa_leaf_and_digest(end_entity)?;
        if !ct_eq_32(&actual, &self.expected_sha256) {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        check_cert_validity(&info, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_mldsa_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        mldsa_verify_schemes()
    }
}

/// Loads and validates the local ML-DSA peer certificate chain and PKCS#8 private key.
///
/// Callers pass `key.clone_key()` to each `build_peer_server_config` /
/// `build_peer_client_config` invocation.
pub fn load_local_peer_identity(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, TlsCertInfo), String> {
    let cert_file = File::open(cert_path)
        .map_err(|e| format!("open peer TLS cert {}: {e}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse peer TLS cert {}: {e}", cert_path.display()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| format!("no certificates found in {}", cert_path.display()))?;

    let local_info = parse_x509_leaf(leaf.as_ref(), certs.len())
        .map_err(|e| format!("invalid peer TLS cert {}: {e}", cert_path.display()))?;
    if !local_info.key_alg.starts_with("ML-DSA-") {
        return Err(format!(
            "local peer TLS cert {} must use ML-DSA (found {}); generate one with `megarest peer keygen`",
            cert_path.display(),
            local_info.key_alg
        ));
    }

    let key_file = File::open(key_path)
        .map_err(|e| format!("open peer TLS key {}: {e}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key_der: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse peer TLS key {}: {e}", key_path.display()))?
        .ok_or_else(|| format!("no private key found in {}", key_path.display()))?;

    // Validate the key eagerly under aws-lc-rs.
    aws_lc_rs::sign::any_supported_type(&key_der)
        .map_err(|e| format!("unsupported peer TLS key {}: {e}", key_path.display()))?;

    Ok((certs, key_der, local_info))
}

/// Builds a mutual-TLS `quinn::ServerConfig` authenticating inbound peers
/// against the live `pins` map (`sha256 -> peer_name`).
pub fn build_peer_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    pins: Arc<ArcSwap<HashMap<[u8; 32], String>>>,
    congestion_control: PeerCongestionControl,
) -> Result<quinn::ServerConfig, String> {
    let provider = peer_pqc_crypto_provider();
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(DynamicPeerCertVerifier::new(pins, algs));

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("peer server TLS 1.3 config: {e}"))?
        .with_client_cert_verifier(verifier as Arc<dyn ClientCertVerifier>)
        .with_single_cert(certs, key)
        .map_err(|e| format!("peer server TLS cert: {e}"))?;
    server_tls.alpn_protocols = vec![PEER_ALPN.to_vec()];
    server_tls.max_early_data_size = 0;

    let quic_server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
        .map_err(|e| format!("peer QuicServerConfig: {e}"))?;
    let mut quic_server = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
    quic_server.transport_config(build_peer_transport_config(congestion_control));
    Ok(quic_server)
}

/// Builds a mutual-TLS `quinn::ClientConfig` pinned strictly to one target
/// peer's ML-DSA certificate SHA-256 digest.
pub fn build_peer_client_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    expected_peer_sha256: [u8; 32],
    congestion_control: PeerCongestionControl,
) -> Result<quinn::ClientConfig, String> {
    let provider = peer_pqc_crypto_provider();
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(SinglePinServerCertVerifier::new(expected_peer_sha256, algs));

    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("peer client TLS 1.3 config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier as Arc<dyn ServerCertVerifier>)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("peer client TLS cert: {e}"))?;
    client_tls.alpn_protocols = vec![PEER_ALPN.to_vec()];
    client_tls.enable_early_data = false;

    let quic_client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
        .map_err(|e| format!("peer QuicClientConfig: {e}"))?;
    let mut quic_client = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
    quic_client.transport_config(build_peer_transport_config(congestion_control));
    Ok(quic_client)
}

/// Extracts the verified peer leaf certificate SHA-256 digest and metadata from
/// an established mTLS QUIC connection.
pub fn extract_verified_peer_cert(conn: &quinn::Connection) -> Result<([u8; 32], TlsCertInfo), String> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| "peer connection missing verified TLS identity".to_string())?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| "unexpected peer TLS identity type".to_string())?;
    let leaf = certs
        .first()
        .ok_or_else(|| "peer TLS certificate chain is empty".to_string())?;
    let sha256: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
    let info = parse_x509_leaf(leaf.as_ref(), certs.len())
        .map_err(|e| format!("invalid verified peer TLS cert: {e}"))?;
    Ok((sha256, info))
}

fn build_peer_transport_config(
    congestion_control: PeerCongestionControl,
) -> Arc<quinn::TransportConfig> {
    let mut transport_cfg = quinn::TransportConfig::default();
    transport_cfg.keep_alive_interval(Some(PEER_KEEPALIVE));
    if let Ok(idle) = quinn::IdleTimeout::try_from(PEER_IDLE_TIMEOUT) {
        transport_cfg.max_idle_timeout(Some(idle));
    }
    transport_cfg.max_concurrent_bidi_streams(PEER_MAX_CONCURRENT_BIDI_STREAMS.into());
    transport_cfg.stream_receive_window(quinn::VarInt::from_u32(PEER_STREAM_RECV_WINDOW_BYTES));
    transport_cfg.receive_window(quinn::VarInt::from_u32(PEER_CONN_RECV_WINDOW_BYTES));
    transport_cfg.send_window(PEER_SEND_WINDOW_BYTES);
    // Keep send fairness enabled so higher-priority control/ping RPC streams
    // preempt in-flight bulk FetchBlob transfers instead of stalling behind
    // multi-MiB packs.
    transport_cfg.send_fairness(true);
    match congestion_control {
        PeerCongestionControl::Bbr => {
            let mut bbr_cfg = PeerBbrConfig::default();
            bbr_cfg.initial_window(PEER_INITIAL_CWND_BYTES);
            transport_cfg.congestion_controller_factory(Arc::new(bbr_cfg));
        }
        PeerCongestionControl::Cubic => {
            let mut cubic_cfg = quinn::congestion::CubicConfig::default();
            cubic_cfg.initial_window(PEER_CUBIC_INITIAL_WINDOW_BYTES);
            transport_cfg.congestion_controller_factory(Arc::new(cubic_cfg));
        }
    }
    transport_cfg.packet_threshold(PEER_PACKET_THRESHOLD);
    let mut ack_cfg = quinn::AckFrequencyConfig::default();
    ack_cfg
        .ack_eliciting_threshold(quinn::VarInt::from_u32(PEER_ACK_ELICITING_THRESHOLD))
        .max_ack_delay(Some(PEER_MAX_ACK_DELAY))
        .reordering_threshold(quinn::VarInt::from_u32(PEER_ACK_REORDERING_THRESHOLD));
    transport_cfg.ack_frequency_config(Some(ack_cfg));
    Arc::new(transport_cfg)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::CipherSuite;

    use crate::peer::cert::{PeerKeyAlg, generate_self_signed_peer_cert, write_peer_cert_files};

    #[test]
    fn peer_alpn_is_v2() {
        assert_eq!(PEER_ALPN, b"megarest-peer-v2");
    }

    #[test]
    fn peer_pqc_provider_prefers_aes_128_gcm_and_retains_pqc_kx_and_suites() {
        let provider = peer_pqc_crypto_provider();
        let suites: Vec<CipherSuite> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            suites,
            vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ]
        );
        let kx_names: Vec<rustls::NamedGroup> =
            provider.kx_groups.iter().map(|k| k.name()).collect();
        assert!(kx_names.contains(&rustls::NamedGroup::MLKEM1024));
        assert!(kx_names.contains(&rustls::NamedGroup::MLKEM768));
        assert_eq!(kx_names.len(), 2);
    }

    #[test]
    fn peer_quic_window_and_reordering_invariants() {
        let default_conc = crate::config::PeerConfig::default().concurrency as u64;
        let bulk_budget = default_conc * u64::from(PEER_STREAM_RECV_WINDOW_BYTES);
        assert!(
            bulk_budget < u64::from(PEER_CONN_RECV_WINDOW_BYTES),
            "default bulk FetchBlob streams ({bulk_budget}B) must leave connection receive window headroom"
        );
        assert!(
            bulk_budget < PEER_SEND_WINDOW_BYTES,
            "default bulk FetchBlob streams ({bulk_budget}B) must leave connection send window headroom"
        );
        const {
            assert!(PEER_PACKET_THRESHOLD >= 3);
            assert!(PEER_ACK_REORDERING_THRESHOLD == 0);
        };
    }

    #[test]
    fn dynamic_peer_cert_verifier_supports_live_pin_rotation_and_removal() {
        let cert_a_gen = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "alpha", 30).unwrap();
        let cert_b_gen = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "beta", 30).unwrap();
        let pin_a: [u8; 32] = Sha256::digest(&cert_a_gen.cert_der).into();
        let pin_b: [u8; 32] = Sha256::digest(&cert_b_gen.cert_der).into();
        let cert_a = CertificateDer::from(cert_a_gen.cert_der.clone());
        let cert_b = CertificateDer::from(cert_b_gen.cert_der.clone());

        let valid_secs = u64::try_from(cert_a_gen.info.not_before_epoch).unwrap() + 60;
        let valid_now = UnixTime::since_unix_epoch(Duration::from_secs(valid_secs));
        let before_now = UnixTime::since_unix_epoch(Duration::from_secs(
            u64::try_from(cert_a_gen.info.not_before_epoch).unwrap() - 1,
        ));
        let after_now = UnixTime::since_unix_epoch(Duration::from_secs(
            u64::try_from(cert_a_gen.info.not_after_epoch).unwrap() + 1,
        ));

        let pins = Arc::new(ArcSwap::from_pointee(HashMap::from([(
            pin_a,
            "alpha".to_string(),
        )])));
        let provider = peer_pqc_crypto_provider();
        let verifier = DynamicPeerCertVerifier::new(
            Arc::clone(&pins),
            provider.signature_verification_algorithms,
        );

        // Initially only alpha is pinned.
        assert!(verifier.verify_client_cert(&cert_a, &[], valid_now).is_ok());
        assert!(matches!(
            verifier.verify_client_cert(&cert_b, &[], valid_now),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));
        assert!(matches!(
            verifier.verify_client_cert(&cert_a, &[], before_now),
            Err(Error::InvalidCertificate(CertificateError::NotValidYet))
        ));
        assert!(matches!(
            verifier.verify_client_cert(&cert_a, &[], after_now),
            Err(Error::InvalidCertificate(CertificateError::Expired))
        ));

        // Add beta without removing alpha (rotation overlap).
        pins.store(Arc::new(HashMap::from([
            (pin_a, "alpha".to_string()),
            (pin_b, "beta".to_string()),
        ])));
        assert!(verifier.verify_client_cert(&cert_a, &[], valid_now).is_ok());
        assert!(verifier.verify_client_cert(&cert_b, &[], valid_now).is_ok());

        // Remove alpha (complete rotation / revoke).
        pins.store(Arc::new(HashMap::from([(pin_b, "beta".to_string())])));
        assert!(matches!(
            verifier.verify_client_cert(&cert_a, &[], valid_now),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));
        assert!(verifier.verify_client_cert(&cert_b, &[], valid_now).is_ok());

        // Clear all pins.
        pins.store(Arc::new(HashMap::new()));
        assert!(matches!(
            verifier.verify_client_cert(&cert_b, &[], valid_now),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));

        // Single-pin server verifier strictly checks one peer digest.
        let single =
            SinglePinServerCertVerifier::new(pin_a, provider.signature_verification_algorithms);
        let sni = ServerName::try_from(PEER_SNI).unwrap();
        assert!(
            single
                .verify_server_cert(&cert_a, &[], &sni, &[], valid_now)
                .is_ok()
        );
        assert!(matches!(
            single.verify_server_cert(&cert_b, &[], &sni, &[], valid_now),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));

        // Identity loading and split server/client QUIC config builders succeed with clone_key().
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = write_peer_cert_files(dir.path(), &cert_a_gen, true).unwrap();
        let (certs, key, info) = load_local_peer_identity(&cert_path, &key_path).unwrap();
        assert_eq!(info.key_alg, "ML-DSA-65");
        let _server_cfg = build_peer_server_config(
            certs.clone(),
            key.clone_key(),
            pins,
            PeerCongestionControl::Bbr,
        )
        .unwrap();
        let _client_cfg =
            build_peer_client_config(certs, key, pin_b, PeerCongestionControl::Cubic).unwrap();
    }
}
