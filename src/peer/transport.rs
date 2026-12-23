//! Multi-slot symmetric NAT-friendly QUIC peer transport (`megarest-peer-v2`) with
//! hot-reloadable ML-DSA pin maps, dual-dial tie-breaking, per-group epoch verification,
//! keepalive health probes, and backoff reconnection.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use parking_lot::RwLock;
use rand::Rng;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, Notify, broadcast};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::config::PeerConfig;
use crate::storage::peer_state::{NodeMeta, PeerStateStore};
use crate::storage::unix_now_secs;
use crate::x509::TlsCertInfo;

use super::config::{PeerEntryConfig, PeersConfig};
use super::tls::{
    PEER_SNI, PEER_STREAM_PRIORITY_BULK, PEER_STREAM_PRIORITY_CONTROL, build_peer_client_config,
    build_peer_server_config, extract_verified_peer_cert, load_local_peer_identity,
};
use super::wire::{
    BasicErrorResponse, HelloAck, HelloRequest, PROTOCOL_VERSION, PeerOp, PingRequest,
    PingResponse, WireError, WireGroupHello, read_frame_header, read_typed_frame,
    write_frame_header,
};

const PEER_UDP_SOCKET_BUF_BYTES: usize = 8 * 1024 * 1024;
const PEER_UDP_SOCKET_BUF_WARN_MIN: usize = 4 * 1024 * 1024;
const PEER_EVENT_CHANNEL_CAPACITY: usize = 256;
const PEER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Deduplicates resolved socket addresses while preserving `getaddrinfo`'s
/// preferred first family, then interleaving the two address families so
/// IPv4/IPv6 fallback is always tried on attempt #2.
fn interleave_addr_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut first_is_v4 = None;
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for addr in addrs {
        if !seen.insert(addr) {
            continue;
        }
        let pref_v4 = *first_is_v4.get_or_insert(addr.is_ipv4());
        if addr.is_ipv4() == pref_v4 {
            primary.push(addr);
        } else {
            secondary.push(addr);
        }
    }
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut p = primary.into_iter();
    let mut s = secondary.into_iter();
    loop {
        match (p.next(), s.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => {
                out.push(a);
                out.extend(p);
                break;
            }
            (None, Some(b)) => {
                out.push(b);
                out.extend(s);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

/// Checks via a local kernel FIB lookup (`UdpSocket::connect`, zero packets sent)
/// whether `target` has a route on this host, filtering out `ENETUNREACH` addresses
/// before QUIC transmits anything.
fn probe_udp_routable(target: SocketAddr) -> bool {
    let bind_addr = if target.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    sock.connect(target).is_ok()
}

pub(crate) fn tune_peer_udp_socket(udp: &UdpSocket) {
    let sock = socket2::SockRef::from(udp);
    if sock.recv_buffer_size().unwrap_or(0) < PEER_UDP_SOCKET_BUF_BYTES {
        let _ = sock.set_recv_buffer_size(PEER_UDP_SOCKET_BUF_BYTES);
    }
    if sock.send_buffer_size().unwrap_or(0) < PEER_UDP_SOCKET_BUF_BYTES {
        let _ = sock.set_send_buffer_size(PEER_UDP_SOCKET_BUF_BYTES);
    }
    let actual_rx = sock.recv_buffer_size().ok();
    let actual_tx = sock.send_buffer_size().ok();
    if actual_rx.is_some_and(|v| v < PEER_UDP_SOCKET_BUF_WARN_MIN)
        || actual_tx.is_some_and(|v| v < PEER_UDP_SOCKET_BUF_WARN_MIN)
    {
        tracing::warn!(
            recv_buf = ?actual_rx,
            send_buf = ?actual_tx,
            target_buf = PEER_UDP_SOCKET_BUF_BYTES,
            "peer UDP socket buffers clamped below target; consider raising net.core.rmem_max/net.core.wmem_max (e.g. 16777216) or systemd ReceiveBuffer=/SendBuffer="
        );
    } else {
        tracing::debug!(
            recv_buf = ?actual_rx,
            send_buf = ?actual_tx,
            "tuned peer UDP socket buffers"
        );
    }
}

pub type FreeBytesFn = Arc<dyn Fn() -> u64 + Send + Sync>;
pub type GroupHellosFn = Arc<dyn Fn(&str) -> Vec<WireGroupHello> + Send + Sync>;
pub type RpcBoxFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerConnectionState {
    Disconnected,
    Connected,
    NeedsRebootstrap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerConnEvent {
    pub peer_name: String,
    pub peer_node_id: [u8; 16],
    pub r#gen: u64,
    pub state: PeerConnectionState,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeersReloadDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub repinned: Vec<String>,
    pub endpoint_changed: Vec<String>,
    pub policy_updated: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct PeerTargetMeta {
    pub version: u64,
    pub updated_unix: u64,
    pub origin_node: [u8; 16],
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct PeerQuicStats {
    pub rtt_ms: f64,
    #[serde(default)]
    pub min_rtt_ms: f64,
    pub cwnd_bytes: u64,
    pub current_mtu: u16,
    pub sent_packets: u64,
    pub lost_packets: u64,
    #[serde(default)]
    pub lost_bytes: u64,
    pub congestion_events: u64,
    #[serde(default)]
    pub black_holes_detected: u64,
    pub udp_tx_datagrams: u64,
    pub udp_tx_ios: u64,
    #[serde(default)]
    pub udp_tx_bytes: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_ios: u64,
    #[serde(default)]
    pub udp_rx_bytes: u64,
    #[serde(default)]
    pub tx_stream_frames: u64,
    #[serde(default)]
    pub rx_stream_frames: u64,
    #[serde(default)]
    pub tx_acks: u64,
    #[serde(default)]
    pub rx_acks: u64,
    #[serde(default)]
    pub tx_data_blocked: u64,
    #[serde(default)]
    pub rx_data_blocked: u64,
    #[serde(default)]
    pub tx_stream_data_blocked: u64,
    #[serde(default)]
    pub rx_stream_data_blocked: u64,
    #[serde(default)]
    pub tx_max_data: u64,
    #[serde(default)]
    pub rx_max_data: u64,
    #[serde(default)]
    pub tx_max_stream_data: u64,
    #[serde(default)]
    pub rx_max_stream_data: u64,
    #[serde(default)]
    pub tx_reset_stream: u64,
    #[serde(default)]
    pub rx_reset_stream: u64,
}

impl PeerQuicStats {
    pub fn from_quinn(s: &quinn::ConnectionStats) -> Self {
        Self {
            rtt_ms: s.path.rtt.as_secs_f64() * 1000.0,
            min_rtt_ms: s.path.min_rtt.as_secs_f64() * 1000.0,
            cwnd_bytes: s.path.cwnd,
            current_mtu: s.path.current_mtu,
            sent_packets: s.path.sent_packets,
            lost_packets: s.path.lost_packets,
            lost_bytes: s.path.lost_bytes,
            congestion_events: s.path.congestion_events,
            black_holes_detected: s.path.black_holes_detected,
            udp_tx_datagrams: s.udp_tx.datagrams,
            udp_tx_ios: s.udp_tx.ios,
            udp_tx_bytes: s.udp_tx.bytes,
            udp_rx_datagrams: s.udp_rx.datagrams,
            udp_rx_ios: s.udp_rx.ios,
            udp_rx_bytes: s.udp_rx.bytes,
            tx_stream_frames: s.frame_tx.stream,
            rx_stream_frames: s.frame_rx.stream,
            tx_acks: s.frame_tx.acks,
            rx_acks: s.frame_rx.acks,
            tx_data_blocked: s.frame_tx.data_blocked,
            rx_data_blocked: s.frame_rx.data_blocked,
            tx_stream_data_blocked: s.frame_tx.stream_data_blocked,
            rx_stream_data_blocked: s.frame_rx.stream_data_blocked,
            tx_max_data: s.frame_tx.max_data,
            rx_max_data: s.frame_rx.max_data,
            tx_max_stream_data: s.frame_tx.max_stream_data,
            rx_max_stream_data: s.frame_rx.max_stream_data,
            tx_reset_stream: s.frame_tx.reset_stream,
            rx_reset_stream: s.frame_rx.reset_stream,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct PeerQuicRates {
    pub window_secs: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_bytes_per_sec: f64,
    pub tx_dgrams_per_sec: f64,
    pub rx_dgrams_per_sec: f64,
    pub loss_pct: f64,
    pub congestion_events_per_min: f64,
    pub tx_dgrams_per_io: f64,
    pub rx_dgrams_per_tx_ack: f64,
}

impl PeerQuicRates {
    pub fn from_delta(prev: &PeerQuicStats, cur: &PeerQuicStats, window_secs: f64) -> Option<Self> {
        if !window_secs.is_finite() || window_secs <= 0.0 {
            return None;
        }
        let tx_bytes = cur.udp_tx_bytes.saturating_sub(prev.udp_tx_bytes);
        let rx_bytes = cur.udp_rx_bytes.saturating_sub(prev.udp_rx_bytes);
        let tx_dgrams = cur.udp_tx_datagrams.saturating_sub(prev.udp_tx_datagrams);
        let rx_dgrams = cur.udp_rx_datagrams.saturating_sub(prev.udp_rx_datagrams);
        let tx_ios = cur.udp_tx_ios.saturating_sub(prev.udp_tx_ios);
        let sent_pkts = cur.sent_packets.saturating_sub(prev.sent_packets);
        let lost_pkts = cur.lost_packets.saturating_sub(prev.lost_packets);
        let cong = cur.congestion_events.saturating_sub(prev.congestion_events);
        let tx_acks = cur.tx_acks.saturating_sub(prev.tx_acks);

        Some(Self {
            window_secs,
            tx_bytes_per_sec: tx_bytes as f64 / window_secs,
            rx_bytes_per_sec: rx_bytes as f64 / window_secs,
            tx_dgrams_per_sec: tx_dgrams as f64 / window_secs,
            rx_dgrams_per_sec: rx_dgrams as f64 / window_secs,
            loss_pct: if sent_pkts > 0 {
                (lost_pkts as f64 / sent_pkts as f64) * 100.0
            } else {
                0.0
            },
            congestion_events_per_min: (cong as f64 / window_secs) * 60.0,
            tx_dgrams_per_io: if tx_ios > 0 {
                tx_dgrams as f64 / tx_ios as f64
            } else {
                0.0
            },
            rx_dgrams_per_tx_ack: if tx_acks > 0 {
                rx_dgrams as f64 / tx_acks as f64
            } else {
                0.0
            },
        })
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerSocketStats {
    pub rcvbuf_bytes: u64,
    pub sndbuf_bytes: u64,
    pub rmem_alloc_bytes: u64,
    pub wmem_alloc_bytes: u64,
    pub drops: u64,
}

#[cfg(target_os = "linux")]
pub(crate) fn read_udp_socket_stats(udp: &UdpSocket) -> PeerSocketStats {
    use std::os::fd::AsRawFd;
    const SO_MEMINFO_OPT: libc::c_int = 55;
    const SK_MEMINFO_RMEM_ALLOC: usize = 0;
    const SK_MEMINFO_RCVBUF: usize = 1;
    const SK_MEMINFO_WMEM_ALLOC: usize = 2;
    const SK_MEMINFO_SNDBUF: usize = 3;
    const SK_MEMINFO_DROPS: usize = 8;
    const SK_MEMINFO_LEN: usize = 9;

    let mut info = [0u32; SK_MEMINFO_LEN];
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            udp.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_MEMINFO_OPT,
            info.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc == 0 && (len as usize) >= std::mem::size_of::<[u32; SK_MEMINFO_LEN]>() {
        return PeerSocketStats {
            rcvbuf_bytes: u64::from(info[SK_MEMINFO_RCVBUF]),
            sndbuf_bytes: u64::from(info[SK_MEMINFO_SNDBUF]),
            rmem_alloc_bytes: u64::from(info[SK_MEMINFO_RMEM_ALLOC]),
            wmem_alloc_bytes: u64::from(info[SK_MEMINFO_WMEM_ALLOC]),
            drops: u64::from(info[SK_MEMINFO_DROPS]),
        };
    }

    let sock = socket2::SockRef::from(udp);
    PeerSocketStats {
        rcvbuf_bytes: sock.recv_buffer_size().unwrap_or(0) as u64,
        sndbuf_bytes: sock.send_buffer_size().unwrap_or(0) as u64,
        rmem_alloc_bytes: 0,
        wmem_alloc_bytes: 0,
        drops: 0,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read_udp_socket_stats(udp: &UdpSocket) -> PeerSocketStats {
    let sock = socket2::SockRef::from(udp);
    PeerSocketStats {
        rcvbuf_bytes: sock.recv_buffer_size().unwrap_or(0) as u64,
        sndbuf_bytes: sock.send_buffer_size().unwrap_or(0) as u64,
        rmem_alloc_bytes: 0,
        wmem_alloc_bytes: 0,
        drops: 0,
    }
}

fn aggregate_socket_stats(sockets: &[UdpSocket]) -> Option<PeerSocketStats> {
    let first = sockets.first()?;
    let mut agg = read_udp_socket_stats(first);
    for udp in &sockets[1..] {
        let s = read_udp_socket_stats(udp);
        agg.rcvbuf_bytes = agg.rcvbuf_bytes.min(s.rcvbuf_bytes);
        agg.sndbuf_bytes = agg.sndbuf_bytes.min(s.sndbuf_bytes);
        agg.rmem_alloc_bytes = agg.rmem_alloc_bytes.saturating_add(s.rmem_alloc_bytes);
        agg.wmem_alloc_bytes = agg.wmem_alloc_bytes.saturating_add(s.wmem_alloc_bytes);
        agg.drops = agg.drops.saturating_add(s.drops);
    }
    Some(agg)
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerLinkStatus {
    pub peer_name: String,
    pub peer_node_name: String,
    pub state: PeerConnectionState,
    pub local_node_id_hex: String,
    pub local_addrs: Vec<String>,
    pub configured_endpoint: Option<String>,
    pub remote_addr: Option<String>,
    pub peer_node_id_hex: Option<String>,
    pub local_cert: TlsCertInfo,
    pub peer_cert: Option<TlsCertInfo>,
    pub peer_group_hellos: Vec<WireGroupHello>,
    pub sync_config: String,
    pub connected_since_unix: Option<u64>,
    pub last_ping_unix: Option<u64>,
    pub rtt_ms: Option<f64>,
    pub remote_free_bytes: Option<u64>,
    #[serde(default)]
    pub quic_stats: Option<PeerQuicStats>,
    #[serde(default)]
    pub quic_rates: Option<PeerQuicRates>,
    #[serde(default)]
    pub socket_stats: Option<PeerSocketStats>,
    pub last_error: Option<String>,
    pub config_version: u64,
    pub config_conflict: bool,
    pub ui_users_version: u64,
    pub ui_users_conflict: bool,
    pub peer_config_meta: Option<PeerTargetMeta>,
    pub peer_ui_users_meta: Option<PeerTargetMeta>,
}

#[derive(Debug, Error)]
pub enum PeerError {
    #[error("unknown peer {0:?}")]
    UnknownPeer(String),
    #[error("peer is not connected")]
    NotConnected,
    #[error("peer group epoch mismatch (rebootstrap required)")]
    NeedsRebootstrap,
    #[error("peer handshake rejected: {0}")]
    Handshake(String),
    #[error("peer QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("peer wire protocol error: {0}")]
    Wire(#[from] WireError),
}

pub trait PeerRpcHandler: Send + Sync + 'static {
    fn handle_stream<'a>(
        &'a self,
        peer_name: &'a str,
        peer_node_id: [u8; 16],
        op: PeerOp,
        header_json: Vec<u8>,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> RpcBoxFuture<'a>;
}

#[derive(Debug, Default)]
pub struct DefaultPeerRpcHandler;

impl PeerRpcHandler for DefaultPeerRpcHandler {
    fn handle_stream<'a>(
        &'a self,
        _peer_name: &'a str,
        _peer_node_id: [u8; 16],
        op: PeerOp,
        _header_json: Vec<u8>,
        mut send: quinn::SendStream,
        _recv: quinn::RecvStream,
    ) -> RpcBoxFuture<'a> {
        Box::pin(async move {
            let err = BasicErrorResponse {
                ok: false,
                code: "unsupported".to_string(),
                message: format!("peer operation {op:?} is not yet enabled on this node"),
            };
            let _ = write_frame_header(&mut send, op, &err).await;
            let _ = send.finish();
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnDirection {
    Outbound,
    Inbound,
}

struct ActiveConn {
    id: u64,
    conn: quinn::Connection,
    dir: ConnDirection,
    peer_node_id: [u8; 16],
    accept_task: JoinHandle<()>,
}

struct QuicRateTracker {
    conn_id: u64,
    prev_at: Instant,
    prev: PeerQuicStats,
    last_rates: Option<PeerQuicRates>,
}

struct PeerSlot {
    peer_name: String,
    entry: RwLock<PeerEntryConfig>,
    slot_cancel: CancellationToken,
    active_conn: Mutex<Option<ActiveConn>>,
    conn_connected: AtomicBool,
    peer_node_id: RwLock<Option<[u8; 16]>>,
    status: RwLock<PeerLinkStatus>,
    conn_gen: AtomicU64,
    active_sync_repos: Arc<AtomicUsize>,
    quic_rate_tracker: parking_lot::Mutex<Option<QuicRateTracker>>,
    dial_task: Mutex<Option<JoinHandle<()>>>,
    ping_task: Mutex<Option<JoinHandle<()>>>,
    conn_notify: Arc<Notify>,
}

impl PeerSlot {
    fn sample_quic_stats(&self, conn_id: u64, cur: PeerQuicStats) -> Option<PeerQuicRates> {
        const MIN_SAMPLE_WINDOW: Duration = Duration::from_secs(2);
        let now = Instant::now();
        let mut tracker = self.quic_rate_tracker.lock();
        match tracker.as_mut() {
            Some(t) if t.conn_id == conn_id => {
                let elapsed = now.saturating_duration_since(t.prev_at);
                if elapsed >= MIN_SAMPLE_WINDOW {
                    let rates = PeerQuicRates::from_delta(&t.prev, &cur, elapsed.as_secs_f64());
                    t.prev_at = now;
                    t.prev = cur;
                    t.last_rates = rates;
                }
                t.last_rates
            }
            _ => {
                *tracker = Some(QuicRateTracker {
                    conn_id,
                    prev_at: now,
                    prev: cur,
                    last_rates: None,
                });
                None
            }
        }
    }

    fn mark_disconnected(&self, last_error: Option<String>) {
        let mut st = self.status.write();
        st.state = PeerConnectionState::Disconnected;
        st.remote_addr = None;
        st.connected_since_unix = None;
        st.rtt_ms = None;
        st.peer_group_hellos.clear();
        st.peer_config_meta = None;
        st.peer_ui_users_meta = None;
        st.quic_stats = None;
        st.quic_rates = None;
        if let Some(err) = last_error {
            st.last_error = Some(err);
        }
    }
}

pub struct PeerTransport {
    peers_config: Arc<ArcSwap<Option<PeersConfig>>>,
    pin_map: Arc<ArcSwap<HashMap<[u8; 32], String>>>,
    slots: RwLock<HashMap<String, Arc<PeerSlot>>>,
    local_certs: Vec<CertificateDer<'static>>,
    local_key: PrivateKeyDer<'static>,
    local_cert_info: TlsCertInfo,
    peer_cfg: PeerConfig,
    peer_state: Arc<PeerStateStore>,
    rpc_handler: Arc<dyn PeerRpcHandler>,
    group_hellos_fn: GroupHellosFn,
    free_bytes_fn: FreeBytesFn,
    outbound_endpoint: quinn::Endpoint,
    alt_dial_v4: parking_lot::Mutex<Option<quinn::Endpoint>>,
    alt_dial_v6: parking_lot::Mutex<Option<quinn::Endpoint>>,
    server_endpoints: RwLock<Vec<quinn::Endpoint>>,
    socket_probes: RwLock<Vec<UdpSocket>>,
    local_addrs: Vec<SocketAddr>,
    accept_tasks: Mutex<Vec<JoinHandle<()>>>,
    next_conn_id: AtomicU64,
    next_nonce: AtomicU64,
    next_event_gen: AtomicU64,
    events_tx: broadcast::Sender<PeerConnEvent>,
    cancel: CancellationToken,
}

impl PeerTransport {
    /// Starts the multi-slot PQC mTLS QUIC peer transport (`megarest-peer-v2`).
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        peer_cfg: PeerConfig,
        peers_config: Arc<ArcSwap<Option<PeersConfig>>>,
        peer_state: Arc<PeerStateStore>,
        peer_udp_sockets: Vec<UdpSocket>,
        free_bytes_fn: FreeBytesFn,
        group_hellos_fn: GroupHellosFn,
        rpc_handler: Arc<dyn PeerRpcHandler>,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>, String> {
        let cert_path = peer_cfg
            .tls_cert_file
            .as_deref()
            .ok_or("MEGAREST_PEER_TLS_CERT_FILE is required when peer transport starts")?;
        let key_path = peer_cfg
            .tls_key_file
            .as_deref()
            .ok_or("MEGAREST_PEER_TLS_KEY_FILE is required when peer transport starts")?;

        let (local_certs, local_key, local_cert_info) =
            load_local_peer_identity(cert_path, key_path)?;

        let initial_peers_cfg = peers_config.load();
        let initial_pin_map = (**initial_peers_cfg)
            .as_ref()
            .map(PeersConfig::pin_map)
            .unwrap_or_default();
        let pin_map = Arc::new(ArcSwap::from_pointee(initial_pin_map));

        let server_cfg = build_peer_server_config(
            local_certs.clone(),
            local_key.clone_key(),
            Arc::clone(&pin_map),
            peer_cfg.congestion_control,
        )?;

        let mut server_endpoints = Vec::new();
        let mut local_addrs = Vec::new();
        let mut sockets_for_probe = Vec::new();

        for udp in peer_udp_sockets {
            udp.set_nonblocking(true)
                .map_err(|e| format!("peer UDP nonblocking: {e}"))?;
            tune_peer_udp_socket(&udp);
            if let Ok(cloned) = udp.try_clone() {
                sockets_for_probe.push(cloned);
            }
            let ep = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_cfg.clone()),
                udp,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| format!("quinn peer server endpoint: {e}"))?;
            if let Ok(addr) = ep.local_addr() {
                local_addrs.push(addr);
            }
            server_endpoints.push(ep);
        }

        let outbound_endpoint = if let Some(first) = server_endpoints.first() {
            first.clone()
        } else {
            let prefer_v6 = (**initial_peers_cfg).as_ref().is_some_and(|cfg| {
                !cfg.peers.is_empty()
                    && cfg.peers.iter().all(|p| {
                        p.endpoint
                            .as_deref()
                            .is_some_and(|e| e.trim_start().starts_with('['))
                    })
            });
            let bind_addr = if prefer_v6 {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let udp = UdpSocket::bind(bind_addr)
                .map_err(|e| format!("bind dial-only peer UDP socket {bind_addr}: {e}"))?;
            udp.set_nonblocking(true)
                .map_err(|e| format!("nonblocking dial-only peer UDP: {e}"))?;
            tune_peer_udp_socket(&udp);
            if let Ok(cloned) = udp.try_clone() {
                sockets_for_probe.push(cloned);
            }
            let ep = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                udp,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| format!("quinn dial-only endpoint: {e}"))?;
            if let Ok(addr) = ep.local_addr() {
                local_addrs.push(addr);
            }
            ep
        };

        let node_meta = peer_state.node_meta();
        let initial_socket_stats = aggregate_socket_stats(&sockets_for_probe);
        let mut initial_slots = HashMap::new();
        let mut slots_to_spawn = Vec::new();
        if let Some(cfg) = (**initial_peers_cfg).as_ref() {
            for entry in &cfg.peers {
                let slot = Arc::new(build_peer_slot(
                    entry,
                    &node_meta,
                    &local_addrs,
                    &local_cert_info,
                    initial_socket_stats,
                    cancel.child_token(),
                ));
                initial_slots.insert(entry.name.clone(), Arc::clone(&slot));
                slots_to_spawn.push(slot);
            }
        }
        drop(initial_peers_cfg);

        let (events_tx, _) = broadcast::channel(PEER_EVENT_CHANNEL_CAPACITY);
        let transport = Arc::new(Self {
            peers_config,
            pin_map,
            slots: RwLock::new(initial_slots),
            local_certs,
            local_key,
            local_cert_info,
            peer_cfg,
            peer_state,
            rpc_handler,
            group_hellos_fn,
            free_bytes_fn,
            outbound_endpoint,
            alt_dial_v4: parking_lot::Mutex::new(None),
            alt_dial_v6: parking_lot::Mutex::new(None),
            server_endpoints: RwLock::new(server_endpoints.clone()),
            socket_probes: RwLock::new(sockets_for_probe),
            local_addrs,
            accept_tasks: Mutex::new(Vec::new()),
            next_conn_id: AtomicU64::new(1),
            next_nonce: AtomicU64::new(1),
            next_event_gen: AtomicU64::new(0),
            events_tx,
            cancel,
        });

        let mut accept_handles = Vec::with_capacity(server_endpoints.len());
        for ep in server_endpoints {
            accept_handles.push(tokio::spawn(Arc::clone(&transport).accept_loop(ep)));
        }
        *transport.accept_tasks.lock().await = accept_handles;

        for slot in slots_to_spawn {
            transport.spawn_slot_tasks(slot).await;
        }

        Ok(transport)
    }

    /// Atomically applies a reloaded `PeersConfig` without dropping unrelated peers
    /// or connections whose changes are policy-only.
    pub async fn reload_peers(self: &Arc<Self>, new_cfg: &PeersConfig) -> Result<PeersReloadDiff, String> {
        if self.cancel.is_cancelled() {
            return Err("peer transport is shutting down".to_string());
        }

        // Swap pins and peers_config first so inbound handshakes immediately reflect
        // revocations and new additions.
        self.pin_map.store(Arc::new(new_cfg.pin_map()));
        self.peers_config.store(Arc::new(Some(new_cfg.clone())));

        let node_meta = self.peer_state.node_meta();
        let socket_stats = aggregate_socket_stats(&self.socket_probes.read());
        let new_by_name: HashMap<&str, &PeerEntryConfig> = new_cfg
            .peers
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();

        let mut diff = PeersReloadDiff::default();
        let mut teardown_slots: Vec<(Arc<PeerSlot>, &'static [u8])> = Vec::new();
        let mut spawn_slots: Vec<Arc<PeerSlot>> = Vec::new();

        {
            let mut slots = self.slots.write();
            let existing_names: Vec<String> = slots.keys().cloned().collect();

            for name in existing_names {
                match new_by_name.get(name.as_str()) {
                    None => {
                        if let Some(old_slot) = slots.remove(&name) {
                            teardown_slots.push((old_slot, b"peer removed"));
                            diff.removed.push(name);
                        }
                    }
                    Some(&new_entry) => {
                        let old_slot = Arc::clone(slots.get(&name).expect("key exists"));
                        let old_entry = old_slot.entry.read().clone();

                        let repinned = !ct_eq_32(&old_entry.cert_sha256, &new_entry.cert_sha256);
                        let endpoint_changed = old_entry.endpoint != new_entry.endpoint;
                        let cc_changed =
                            old_entry.congestion_control != new_entry.congestion_control;
                        let policy_changed = old_entry.sync_config != new_entry.sync_config
                            || old_entry.max_bandwidth != new_entry.max_bandwidth
                            || old_entry.concurrency != new_entry.concurrency
                            || old_entry.allowed_groups != new_entry.allowed_groups
                            || old_entry.groups != new_entry.groups;

                        if repinned {
                            diff.repinned.push(name.clone());
                        }
                        if endpoint_changed {
                            diff.endpoint_changed.push(name.clone());
                        }
                        if policy_changed || cc_changed {
                            diff.policy_updated.push(name.clone());
                        }

                        if repinned || endpoint_changed || cc_changed {
                            let new_slot = Arc::new(build_peer_slot(
                                new_entry,
                                &node_meta,
                                &self.local_addrs,
                                &self.local_cert_info,
                                socket_stats,
                                self.cancel.child_token(),
                            ));
                            slots.insert(name, Arc::clone(&new_slot));
                            teardown_slots.push((old_slot, b"peer reloaded"));
                            spawn_slots.push(new_slot);
                        } else if policy_changed {
                            *old_slot.entry.write() = new_entry.clone();
                            old_slot.status.write().sync_config =
                                new_entry.sync_config.as_str().to_string();
                        }
                    }
                }
            }

            for new_entry in &new_cfg.peers {
                if !slots.contains_key(&new_entry.name) {
                    let new_slot = Arc::new(build_peer_slot(
                        new_entry,
                        &node_meta,
                        &self.local_addrs,
                        &self.local_cert_info,
                        socket_stats,
                        self.cancel.child_token(),
                    ));
                    slots.insert(new_entry.name.clone(), Arc::clone(&new_slot));
                    spawn_slots.push(new_slot);
                    diff.added.push(new_entry.name.clone());
                }
            }
        }

        diff.added.sort();
        diff.removed.sort();
        diff.repinned.sort();
        diff.endpoint_changed.sort();
        diff.policy_updated.sort();

        for (old_slot, reason) in teardown_slots {
            self.teardown_slot(old_slot, reason).await;
        }
        for new_slot in spawn_slots {
            self.spawn_slot_tasks(new_slot).await;
        }

        Ok(diff)
    }

    /// Opens an outbound bidirectional stream to `peer_name` with control priority.
    pub async fn open_bi(
        &self,
        peer_name: &str,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), PeerError> {
        let slot = self
            .slots
            .read()
            .get(peer_name)
            .cloned()
            .ok_or_else(|| PeerError::UnknownPeer(peer_name.to_string()))?;
        let conn = {
            let guard = slot.active_conn.lock().await;
            let Some(active) = guard.as_ref() else {
                return Err(PeerError::NotConnected);
            };
            if active.conn.close_reason().is_some() {
                return Err(PeerError::NotConnected);
            }
            active.conn.clone()
        };
        let (send, recv) = conn.open_bi().await?;
        let _ = send.set_priority(PEER_STREAM_PRIORITY_CONTROL);
        Ok((send, recv))
    }

    pub fn is_connected(&self, peer_name: &str) -> bool {
        self.slots
            .read()
            .get(peer_name)
            .is_some_and(|s| s.conn_connected.load(Ordering::Acquire))
    }

    pub fn connected_peers(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .slots
            .read()
            .iter()
            .filter(|(_, s)| s.conn_connected.load(Ordering::Acquire))
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }

    pub fn peer_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.slots.read().keys().cloned().collect();
        names.sort();
        names
    }

    pub fn peer_node_id(&self, peer_name: &str) -> Option<[u8; 16]> {
        let slot = self.slots.read().get(peer_name).cloned()?;
        *slot.peer_node_id.read()
    }

    /// Returns a point-in-time status snapshot for `peer_name` without blocking on active
    /// connection locks (safe for `/metrics` upkeep).
    pub fn slot_status(&self, peer_name: &str) -> Option<PeerLinkStatus> {
        let slot = self.slots.read().get(peer_name).cloned()?;
        let node_meta = self.peer_state.node_meta();
        let socket_stats = aggregate_socket_stats(&self.socket_probes.read());
        Some(self.build_slot_status(&slot, &node_meta, socket_stats))
    }

    /// Returns status snapshots for all configured peers sorted by `peer_name`
    /// without blocking on active connection locks.
    pub fn all_statuses(&self) -> Vec<PeerLinkStatus> {
        let mut slots: Vec<Arc<PeerSlot>> = self.slots.read().values().cloned().collect();
        slots.sort_by(|a, b| a.peer_name.cmp(&b.peer_name));
        let node_meta = self.peer_state.node_meta();
        let socket_stats = aggregate_socket_stats(&self.socket_probes.read());
        slots
            .iter()
            .map(|slot| self.build_slot_status(slot, &node_meta, socket_stats))
            .collect()
    }

    pub fn local_cert_info(&self) -> &TlsCertInfo {
        &self.local_cert_info
    }

    pub fn local_node_name(&self) -> String {
        let cfg_guard = self.peers_config.load();
        (**cfg_guard)
            .as_ref()
            .map(|c| c.node_name.clone())
            .unwrap_or_default()
    }

    pub fn peer_target_meta(&self, peer_name: &str, is_ui_users: bool) -> Option<PeerTargetMeta> {
        let slot = self.slots.read().get(peer_name).cloned()?;
        let st = slot.status.read();
        if is_ui_users {
            st.peer_ui_users_meta
        } else {
            st.peer_config_meta
        }
    }

    pub fn update_peer_target_meta(
        &self,
        peer_name: &str,
        is_ui_users: bool,
        meta: PeerTargetMeta,
    ) {
        let Some(slot) = self.slots.read().get(peer_name).cloned() else {
            return;
        };
        if !slot.conn_connected.load(Ordering::Acquire) {
            return;
        }
        let mut st = slot.status.write();
        if is_ui_users {
            st.peer_ui_users_meta = Some(meta);
        } else {
            st.peer_config_meta = Some(meta);
        }
    }

    pub fn update_peer_group_hellos(&self, peer_name: &str, groups: Vec<WireGroupHello>) {
        let Some(slot) = self.slots.read().get(peer_name).cloned() else {
            return;
        };
        if !slot.conn_connected.load(Ordering::Acquire) {
            return;
        }
        let needs_rebootstrap = self.any_shared_group_needs_rebootstrap(peer_name, &groups);
        let mut st = slot.status.write();
        if slot.conn_connected.load(Ordering::Acquire) {
            st.peer_group_hellos = groups;
            st.state = if needs_rebootstrap {
                PeerConnectionState::NeedsRebootstrap
            } else {
                PeerConnectionState::Connected
            };
        }
    }

    pub fn subscribe_peer_events(&self) -> broadcast::Receiver<PeerConnEvent> {
        self.events_tx.subscribe()
    }

    pub fn active_sync_repos_counter(&self, peer_name: &str) -> Option<Arc<AtomicUsize>> {
        self.slots
            .read()
            .get(peer_name)
            .map(|s| Arc::clone(&s.active_sync_repos))
    }

    pub async fn wait_connected(&self, peer_name: &str, timeout: Duration) -> Result<(), PeerError> {
        let slot = self
            .slots
            .read()
            .get(peer_name)
            .cloned()
            .ok_or_else(|| PeerError::UnknownPeer(peer_name.to_string()))?;
        if slot.conn_connected.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.cancel.is_cancelled() || slot.slot_cancel.is_cancelled() {
            return Err(PeerError::NotConnected);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = slot.conn_notify.notified();
            if slot.conn_connected.load(Ordering::Acquire) {
                return Ok(());
            }
            if self.cancel.is_cancelled() || slot.slot_cancel.is_cancelled() {
                return Err(PeerError::NotConnected);
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(PeerError::NotConnected),
                _ = slot.slot_cancel.cancelled() => return Err(PeerError::NotConnected),
                res = tokio::time::timeout_at(deadline, notified) => {
                    if res.is_err() {
                        return if slot.conn_connected.load(Ordering::Acquire) {
                            Ok(())
                        } else {
                            Err(PeerError::NotConnected)
                        };
                    }
                }
            }
        }
    }

    pub async fn force_disconnect_peer(&self, peer_name: &str, reason: &str) {
        let Some(slot) = self.slots.read().get(peer_name).cloned() else {
            return;
        };
        let cleared = {
            let mut guard = slot.active_conn.lock().await;
            if let Some(active) = guard.take() {
                active.conn.close(2u32.into(), reason.as_bytes());
                active.accept_task.abort();
                slot.conn_connected.store(false, Ordering::Release);
                Some((active.accept_task, active.peer_node_id))
            } else {
                None
            }
        };
        if let Some((accept_task, peer_node_id)) = cleared {
            let _ = accept_task.await;
            slot.mark_disconnected(Some(reason.to_string()));
            let event_gen = slot.conn_gen.load(Ordering::Acquire);
            let _ = self.events_tx.send(PeerConnEvent {
                peer_name: slot.peer_name.clone(),
                peer_node_id,
                r#gen: event_gen,
                state: PeerConnectionState::Disconnected,
            });
            slot.conn_notify.notify_waiters();
        }
    }

    pub async fn ping_peer(&self, peer_name: &str) -> Result<PingResponse, PeerError> {
        let slot = self
            .slots
            .read()
            .get(peer_name)
            .cloned()
            .ok_or_else(|| PeerError::UnknownPeer(peer_name.to_string()))?;
        self.ping_slot(&slot).await
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();

        let server_eps = std::mem::take(&mut *self.server_endpoints.write());
        for ep in server_eps {
            ep.close(0u32.into(), b"shutdown");
        }
        self.outbound_endpoint.close(0u32.into(), b"shutdown");
        if let Some(ep) = self.alt_dial_v4.lock().take() {
            ep.close(0u32.into(), b"shutdown");
        }
        if let Some(ep) = self.alt_dial_v6.lock().take() {
            ep.close(0u32.into(), b"shutdown");
        }

        let slots: Vec<Arc<PeerSlot>> = {
            let mut guard = self.slots.write();
            guard.drain().map(|(_, s)| s).collect()
        };
        for slot in slots {
            self.teardown_slot(slot, b"shutdown").await;
        }

        let accept_handles = {
            let mut guard = self.accept_tasks.lock().await;
            std::mem::take(&mut *guard)
        };
        for h in accept_handles {
            let _ = h.await;
        }

        drop(std::mem::take(&mut *self.socket_probes.write()));
    }

    pub fn peer_config(&self) -> &PeerConfig {
        &self.peer_cfg
    }

    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    pub fn peer_state(&self) -> &Arc<PeerStateStore> {
        &self.peer_state
    }

    pub fn peers_config(&self) -> &Arc<ArcSwap<Option<PeersConfig>>> {
        &self.peers_config
    }

    fn build_slot_status(
        &self,
        slot: &PeerSlot,
        node_meta: &NodeMeta,
        socket_stats: Option<PeerSocketStats>,
    ) -> PeerLinkStatus {
        let mut st = slot.status.read().clone();
        st.config_version = node_meta.config_version;
        st.config_conflict = node_meta.config_conflict;
        st.ui_users_version = node_meta.ui_users_version;
        st.ui_users_conflict = node_meta.ui_users_conflict;
        st.socket_stats = socket_stats;

        let connected = slot.conn_connected.load(Ordering::Acquire);
        if connected {
            let needs_rebootstrap =
                self.any_shared_group_needs_rebootstrap(&slot.peer_name, &st.peer_group_hellos);
            st.state = if needs_rebootstrap {
                PeerConnectionState::NeedsRebootstrap
            } else {
                PeerConnectionState::Connected
            };
            if let Ok(guard) = slot.active_conn.try_lock()
                && let Some(active) = guard.as_ref()
            {
                let qs = PeerQuicStats::from_quinn(&active.conn.stats());
                st.quic_rates = slot.sample_quic_stats(active.id, qs);
                st.quic_stats = Some(qs);
            }
        } else {
            st.state = PeerConnectionState::Disconnected;
            st.quic_stats = None;
            st.quic_rates = None;
        }
        st
    }

    async fn spawn_slot_tasks(self: &Arc<Self>, slot: Arc<PeerSlot>) {
        let has_endpoint = slot.entry.read().endpoint.is_some();
        if has_endpoint {
            let task = tokio::spawn(Arc::clone(self).dial_loop(Arc::clone(&slot)));
            *slot.dial_task.lock().await = Some(task);
        }
        let ping = tokio::spawn(Arc::clone(self).ping_loop(Arc::clone(&slot)));
        *slot.ping_task.lock().await = Some(ping);
    }

    async fn teardown_slot(&self, slot: Arc<PeerSlot>, reason: &[u8]) {
        slot.slot_cancel.cancel();
        let (active_accept_task, cleared_peer_node_id) = {
            let mut guard = slot.active_conn.lock().await;
            if let Some(active) = guard.take() {
                active.conn.close(0u32.into(), reason);
                slot.conn_connected.store(false, Ordering::Release);
                (Some(active.accept_task), Some(active.peer_node_id))
            } else {
                (None, None)
            }
        };
        if let Some(task) = active_accept_task {
            let _ = task.await;
        }
        if let Some(peer_node_id) = cleared_peer_node_id {
            slot.mark_disconnected(None);
            let event_gen = slot.conn_gen.load(Ordering::Acquire);
            let _ = self.events_tx.send(PeerConnEvent {
                peer_name: slot.peer_name.clone(),
                peer_node_id,
                r#gen: event_gen,
                state: PeerConnectionState::Disconnected,
            });
            slot.conn_notify.notify_waiters();
        }
        if let Some(t) = slot.dial_task.lock().await.take() {
            let _ = t.await;
        }
        if let Some(t) = slot.ping_task.lock().await.take() {
            let _ = t.await;
        }
    }

    async fn ping_slot(&self, slot: &PeerSlot) -> Result<PingResponse, PeerError> {
        let started = Instant::now();
        let conn = {
            let guard = slot.active_conn.lock().await;
            let Some(active) = guard.as_ref() else {
                return Err(PeerError::NotConnected);
            };
            if active.conn.close_reason().is_some() {
                return Err(PeerError::NotConnected);
            }
            active.conn.clone()
        };
        let (mut send, mut recv) = conn.open_bi().await?;
        let _ = send.set_priority(PEER_STREAM_PRIORITY_CONTROL);
        let nonce = self.next_nonce.fetch_add(1, Ordering::Relaxed);
        let req = PingRequest {
            sent_unix_ms: unix_now_ms(),
            nonce,
        };
        write_frame_header(&mut send, PeerOp::Ping, &req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;

        let resp: PingResponse = read_typed_frame(&mut recv, PeerOp::Ping).await?;
        let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
        let sampled = slot.active_conn.try_lock().ok().and_then(|guard| {
            guard.as_ref().map(|a| {
                let qs = PeerQuicStats::from_quinn(&a.conn.stats());
                let rates = slot.sample_quic_stats(a.id, qs);
                (qs, rates)
            })
        });
        {
            let mut st = slot.status.write();
            st.rtt_ms = Some(rtt_ms);
            st.last_ping_unix = Some(unix_now_secs());
            st.remote_free_bytes = Some(resp.free_bytes);
            if let Some((qs, rates)) = sampled {
                st.quic_stats = Some(qs);
                st.quic_rates = rates;
            }
        }
        Ok(resp)
    }

    fn build_hello_req(&self, peer_name: &str) -> HelloRequest {
        let meta = self.peer_state.node_meta();
        HelloRequest {
            protocol_version: PROTOCOL_VERSION,
            node_id: meta.node_id,
            node_name: self.local_node_name(),
            config_version: meta.config_version,
            config_updated_unix: meta.config_updated_unix,
            config_origin_node: meta.config_origin_node,
            config_sha256: meta.config_sha256,
            ui_users_version: meta.ui_users_version,
            ui_users_updated_unix: meta.ui_users_updated_unix,
            ui_users_origin_node: meta.ui_users_origin_node,
            ui_users_sha256: meta.ui_users_sha256,
            groups: (self.group_hellos_fn)(peer_name),
        }
    }

    fn build_hello_ack(&self, peer_name: &str, ok: bool, error: Option<String>) -> HelloAck {
        let meta = self.peer_state.node_meta();
        HelloAck {
            ok,
            error,
            protocol_version: PROTOCOL_VERSION,
            node_id: meta.node_id,
            node_name: self.local_node_name(),
            config_version: meta.config_version,
            config_updated_unix: meta.config_updated_unix,
            config_origin_node: meta.config_origin_node,
            config_sha256: meta.config_sha256,
            ui_users_version: meta.ui_users_version,
            ui_users_updated_unix: meta.ui_users_updated_unix,
            ui_users_origin_node: meta.ui_users_origin_node,
            ui_users_sha256: meta.ui_users_sha256,
            groups: (self.group_hellos_fn)(peer_name),
        }
    }

    /// Evaluates shared group epochs from a remote hello. Never closes the QUIC connection:
    /// only marks `needs_rebootstrap = true` on local shared groups where `remote_epoch > local_epoch`
    /// and this peer is not locally fenced.
    fn check_group_epochs_on_hello(&self, peer_name: &str, remote_groups: &[WireGroupHello]) {
        if remote_groups.is_empty() {
            return;
        }
        let cfg_guard = self.peers_config.load();
        let Some(cfg) = (**cfg_guard).as_ref() else {
            return;
        };
        let local_groups = (self.group_hellos_fn)(peer_name);
        if local_groups.is_empty() {
            return;
        }
        let local_by_name: HashMap<&str, &WireGroupHello> = local_groups
            .iter()
            .filter_map(|g| {
                cfg.translate_remote_to_local(peer_name, &g.group)
                    .map(|local_name| (local_name, g))
            })
            .collect();

        for remote_g in remote_groups {
            let Some(local_group) = cfg.translate_remote_to_local(peer_name, &remote_g.group)
            else {
                continue;
            };
            let Some(local_g) = local_by_name.get(local_group) else {
                continue;
            };
            let local_state = match self.peer_state.get_group_epoch(local_group) {
                Ok(st) => st,
                Err(err) => {
                    tracing::warn!(
                        peer = peer_name,
                        group = local_group,
                        error = %err,
                        "failed to read local group epoch during hello"
                    );
                    continue;
                }
            };
            let effective_local_epoch = local_state
                .as_ref()
                .map(|s| s.group_epoch)
                .unwrap_or(local_g.group_epoch);
            let locally_fenced = local_g.fenced
                || local_state
                    .as_ref()
                    .is_some_and(|s| s.fenced_peers.contains(peer_name));

            if remote_g.group_epoch > effective_local_epoch && !locally_fenced {
                let res = self.peer_state.update_group_epoch(local_group, |st| {
                    if remote_g.group_epoch > st.group_epoch
                        && !st.fenced_peers.contains(peer_name)
                    {
                        st.needs_rebootstrap = true;
                    }
                    Ok(())
                });
                if let Err(err) = res {
                    tracing::warn!(
                        peer = peer_name,
                        group = local_group,
                        remote_epoch = remote_g.group_epoch,
                        error = %err,
                        "failed to persist needs_rebootstrap for group"
                    );
                } else {
                    tracing::warn!(
                        peer = peer_name,
                        group = local_group,
                        local_epoch = effective_local_epoch,
                        remote_epoch = remote_g.group_epoch,
                        "group epoch mismatch detected; marking group needs_rebootstrap while keeping QUIC link open"
                    );
                }
            }
        }
    }

    fn any_shared_group_needs_rebootstrap(
        &self,
        peer_name: &str,
        peer_group_hellos: &[WireGroupHello],
    ) -> bool {
        if peer_group_hellos.is_empty() {
            return false;
        }
        let cfg_guard = self.peers_config.load();
        let Some(cfg) = (**cfg_guard).as_ref() else {
            return false;
        };
        let local_groups = (self.group_hellos_fn)(peer_name);
        if local_groups.is_empty() {
            return false;
        }
        let local_names: HashSet<&str> = local_groups
            .iter()
            .filter_map(|g| cfg.translate_remote_to_local(peer_name, &g.group))
            .collect();

        for remote_g in peer_group_hellos {
            let Some(local_group) = cfg.translate_remote_to_local(peer_name, &remote_g.group)
            else {
                continue;
            };
            if !local_names.contains(local_group) {
                continue;
            }
            if let Ok(Some(state)) = self.peer_state.get_group_epoch(local_group)
                && state.needs_rebootstrap
            {
                return true;
            }
        }
        false
    }

    fn dial_endpoint_for(&self, target: SocketAddr) -> Result<quinn::Endpoint, PeerError> {
        let ep_is_v4 = self
            .outbound_endpoint
            .local_addr()
            .map(|a| a.is_ipv4())
            .unwrap_or(true);
        if target.is_ipv4() == ep_is_v4 {
            return Ok(self.outbound_endpoint.clone());
        }

        let cache = if target.is_ipv6() {
            &self.alt_dial_v6
        } else {
            &self.alt_dial_v4
        };
        let mut guard = cache.lock();
        if let Some(ep) = guard.as_ref() {
            return Ok(ep.clone());
        }

        let bind_addr = if target.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp = UdpSocket::bind(bind_addr)
            .map_err(|e| PeerError::Handshake(format!("bind dial socket {bind_addr}: {e}")))?;
        udp.set_nonblocking(true)
            .map_err(|e| PeerError::Handshake(format!("nonblocking dial socket: {e}")))?;
        tune_peer_udp_socket(&udp);
        if let Ok(cloned) = udp.try_clone() {
            self.socket_probes.write().push(cloned);
        }
        let ep = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            udp,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| PeerError::Handshake(format!("create dial endpoint: {e}")))?;
        *guard = Some(ep.clone());
        Ok(ep)
    }

    async fn accept_loop(self: Arc<Self>, ep: quinn::Endpoint) {
        let mut handshakes = JoinSet::new();
        loop {
            while handshakes.try_join_next().is_some() {}
            let incoming_opt = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                inc = ep.accept() => inc,
            };
            let Some(incoming) = incoming_opt else {
                break;
            };
            let me = Arc::clone(&self);
            handshakes.spawn(async move {
                let conn_res = tokio::select! {
                    biased;
                    _ = me.cancel.cancelled() => return,
                    res = incoming => res,
                };
                match conn_res {
                    Ok(conn) => {
                        if let Err(err) = me.handle_inbound_conn(conn).await {
                            tracing::debug!(error = %err, "inbound peer connection failed handshake");
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "incoming peer QUIC handshake failed");
                    }
                }
            });
        }
        handshakes.abort_all();
        while handshakes.join_next().await.is_some() {}
    }

    async fn dial_loop(self: Arc<Self>, slot: Arc<PeerSlot>) {
        let mut backoff = Duration::from_secs(1);

        loop {
            if slot.slot_cancel.is_cancelled() || self.cancel.is_cancelled() {
                break;
            }
            let Some(endpoint_str) = slot.entry.read().endpoint.clone() else {
                break;
            };
            if slot.conn_connected.load(Ordering::Acquire) {
                let notified = slot.conn_notify.notified();
                if slot.conn_connected.load(Ordering::Acquire) {
                    tokio::select! {
                        biased;
                        _ = slot.slot_cancel.cancelled() => break,
                        _ = notified => {}
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                    continue;
                }
            }

            let entry = slot.entry.read().clone();
            match self.dial_once(&slot, &entry, &endpoint_str).await {
                Ok(()) => {
                    backoff = Duration::from_secs(1);
                    let notified = slot.conn_notify.notified();
                    tokio::select! {
                        biased;
                        _ = slot.slot_cancel.cancelled() => break,
                        _ = notified => {}
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        peer = %slot.peer_name,
                        endpoint = %endpoint_str,
                        error = %err,
                        "peer dial attempt failed"
                    );
                    if !slot.conn_connected.load(Ordering::Acquire) {
                        slot.status.write().last_error = Some(err.to_string());
                    }
                    let jitter_pct: f64 = rand::rng().random_range(0.80..=1.20);
                    let wait = Duration::from_secs_f64(backoff.as_secs_f64() * jitter_pct);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    tokio::select! {
                        biased;
                        _ = slot.slot_cancel.cancelled() => break,
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
            }
        }
    }

    async fn dial_once(
        self: &Arc<Self>,
        slot: &Arc<PeerSlot>,
        entry: &PeerEntryConfig,
        endpoint_str: &str,
    ) -> Result<(), PeerError> {
        let cc = entry
            .congestion_control
            .unwrap_or(self.peer_cfg.congestion_control);
        let client_cfg = build_peer_client_config(
            self.local_certs.clone(),
            self.local_key.clone_key(),
            entry.cert_sha256,
            cc,
        )
        .map_err(PeerError::Handshake)?;

        let addrs: Vec<SocketAddr> = tokio::select! {
            biased;
            _ = slot.slot_cancel.cancelled() => return Err(PeerError::NotConnected),
            res = tokio::net::lookup_host(endpoint_str) => res
                .map_err(|e| PeerError::Handshake(format!("resolve {endpoint_str}: {e}")))?
                .collect(),
        };
        if addrs.is_empty() {
            return Err(PeerError::Handshake(format!(
                "no addresses resolved for {endpoint_str}"
            )));
        }
        let ordered = interleave_addr_families(addrs);
        let routable: Vec<SocketAddr> = ordered
            .into_iter()
            .filter(|a| {
                let ok = probe_udp_routable(*a);
                if !ok {
                    tracing::debug!(
                        peer = %slot.peer_name,
                        addr = %a,
                        "skipping unroutable peer address"
                    );
                }
                ok
            })
            .collect();
        if routable.is_empty() {
            return Err(PeerError::Handshake(format!(
                "no routable addresses for {endpoint_str}"
            )));
        }

        let conn = self
            .connect_happy_eyeballs(slot, client_cfg, &routable)
            .await?;
        tokio::select! {
            biased;
            _ = slot.slot_cancel.cancelled() => {
                conn.close(0u32.into(), b"shutdown");
                Err(PeerError::NotConnected)
            }
            res = self.handle_outbound_conn(slot, conn.clone(), entry.cert_sha256) => res,
        }
    }

    async fn connect_happy_eyeballs(
        self: &Arc<Self>,
        slot: &Arc<PeerSlot>,
        client_cfg: quinn::ClientConfig,
        targets: &[SocketAddr],
    ) -> Result<quinn::Connection, PeerError> {
        if targets.is_empty() {
            return Err(PeerError::Handshake("no target addresses".into()));
        }

        let spawn_attempt =
            |js: &mut JoinSet<(SocketAddr, Result<quinn::Connection, PeerError>)>,
             target: SocketAddr| {
                let ep_res = self.dial_endpoint_for(target);
                let cfg = client_cfg.clone();
                js.spawn(async move {
                    let ep = match ep_res {
                        Ok(ep) => ep,
                        Err(e) => return (target, Err(e)),
                    };
                    let connecting = match ep.connect_with(cfg, target, PEER_SNI) {
                        Ok(c) => c,
                        Err(e) => {
                            return (
                                target,
                                Err(PeerError::Handshake(format!("quinn connect {target}: {e}"))),
                            );
                        }
                    };
                    let res = tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, connecting)
                        .await
                        .map_err(|_| {
                            PeerError::Handshake(format!("quinn connect {target} timed out"))
                        })
                        .and_then(|r| r.map_err(PeerError::from));
                    (target, res)
                });
            };

        let close_losers =
            |js: &mut JoinSet<(SocketAddr, Result<quinn::Connection, PeerError>)>| {
                js.abort_all();
                while let Some(res) = js.try_join_next() {
                    if let Ok((_, Ok(extra))) = res {
                        extra.close(0u32.into(), b"happy-eyeballs superseded");
                    }
                }
            };

        let mut attempts = JoinSet::new();
        spawn_attempt(&mut attempts, targets[0]);
        let mut next_idx = 1usize;
        let mut last_err: Option<PeerError> = None;

        while next_idx < targets.len() || !attempts.is_empty() {
            if next_idx < targets.len() {
                let timer = tokio::time::sleep(HAPPY_EYEBALLS_DELAY);
                tokio::pin!(timer);
                tokio::select! {
                    biased;
                    _ = slot.slot_cancel.cancelled() => {
                        close_losers(&mut attempts);
                        return Err(PeerError::NotConnected);
                    }
                    joined = attempts.join_next(), if !attempts.is_empty() => {
                        match joined {
                            Some(Ok((_addr, Ok(conn)))) => {
                                close_losers(&mut attempts);
                                return Ok(conn);
                            }
                            Some(Ok((addr, Err(err)))) => {
                                tracing::debug!(peer = %slot.peer_name, %addr, error = %err, "peer connect attempt failed");
                                last_err = Some(err);
                                spawn_attempt(&mut attempts, targets[next_idx]);
                                next_idx += 1;
                            }
                            Some(Err(join_err)) => {
                                last_err = Some(PeerError::Handshake(format!("connect task failed: {join_err}")));
                                spawn_attempt(&mut attempts, targets[next_idx]);
                                next_idx += 1;
                            }
                            None => {}
                        }
                    }
                    _ = &mut timer => {
                        spawn_attempt(&mut attempts, targets[next_idx]);
                        next_idx += 1;
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = slot.slot_cancel.cancelled() => {
                        close_losers(&mut attempts);
                        return Err(PeerError::NotConnected);
                    }
                    joined = attempts.join_next() => {
                        match joined {
                            Some(Ok((_addr, Ok(conn)))) => {
                                close_losers(&mut attempts);
                                return Ok(conn);
                            }
                            Some(Ok((addr, Err(err)))) => {
                                tracing::debug!(peer = %slot.peer_name, %addr, error = %err, "peer connect attempt failed");
                                last_err = Some(err);
                            }
                            Some(Err(join_err)) => {
                                last_err = Some(PeerError::Handshake(format!("connect task failed: {join_err}")));
                            }
                            None => break,
                        }
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| PeerError::Handshake("all peer addresses failed".into())))
    }

    async fn handle_outbound_conn(
        self: &Arc<Self>,
        slot: &Arc<PeerSlot>,
        conn: quinn::Connection,
        expected_sha256: [u8; 32],
    ) -> Result<(), PeerError> {
        let (cert_sha256, peer_cert) = extract_verified_peer_cert(&conn).map_err(|e| {
            conn.close(3u32.into(), b"invalid peer certificate");
            PeerError::Handshake(e)
        })?;
        if !ct_eq_32(&cert_sha256, &expected_sha256) {
            conn.close(3u32.into(), b"peer pin mismatch");
            return Err(PeerError::Handshake("peer certificate pin mismatch".into()));
        }

        let (mut send, mut recv) = conn.open_bi().await?;
        let _ = send.set_priority(PEER_STREAM_PRIORITY_CONTROL);
        let req = self.build_hello_req(&slot.peer_name);
        write_frame_header(&mut send, PeerOp::Hello, &req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;

        let ack: HelloAck =
            tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, read_typed_frame(&mut recv, PeerOp::Hello))
                .await
                .map_err(|_| {
                    conn.close(3u32.into(), b"hello timeout");
                    PeerError::Handshake("timed out waiting for HelloAck".into())
                })??;

        if !ack.ok {
            let msg = ack.error.unwrap_or_else(|| "hello rejected".to_string());
            conn.close(3u32.into(), msg.as_bytes());
            return Err(PeerError::Handshake(msg));
        }
        if ack.protocol_version != PROTOCOL_VERSION {
            let msg = format!("unsupported protocol version {}", ack.protocol_version);
            conn.close(3u32.into(), msg.as_bytes());
            return Err(PeerError::Handshake(msg));
        }
        if ack.node_id == [0u8; 16] {
            conn.close(3u32.into(), b"invalid peer node_id");
            return Err(PeerError::Handshake("peer returned zero node_id".into()));
        }
        if let Err(err) = self
            .peer_state
            .record_peer_identity(&slot.peer_name, ack.node_id)
        {
            let msg = format!("record peer identity: {err}");
            conn.close(3u32.into(), b"identity error");
            return Err(PeerError::Handshake(msg));
        }

        self.check_group_epochs_on_hello(&slot.peer_name, &ack.groups);

        let peer_config_meta = PeerTargetMeta {
            version: ack.config_version,
            updated_unix: ack.config_updated_unix,
            origin_node: ack.config_origin_node,
            sha256: ack.config_sha256,
        };
        let peer_ui_users_meta = PeerTargetMeta {
            version: ack.ui_users_version,
            updated_unix: ack.ui_users_updated_unix,
            origin_node: ack.ui_users_origin_node,
            sha256: ack.ui_users_sha256,
        };

        self.install_connection(
            slot,
            conn,
            ConnDirection::Outbound,
            cert_sha256,
            peer_cert,
            ack.node_id,
            ack.node_name,
            ack.groups,
            peer_config_meta,
            peer_ui_users_meta,
        )
        .await;
        Ok(())
    }

    async fn handle_inbound_conn(self: &Arc<Self>, conn: quinn::Connection) -> Result<(), PeerError> {
        let (cert_sha256, peer_cert) = extract_verified_peer_cert(&conn).map_err(|e| {
            conn.close(3u32.into(), b"invalid peer certificate");
            PeerError::Handshake(e)
        })?;

        let peer_name = match lookup_pin_constant_time(&self.pin_map.load(), &cert_sha256) {
            Some(name) => name,
            None => {
                conn.close(3u32.into(), b"unknown peer pin");
                return Err(PeerError::Handshake("unknown peer pin".into()));
            }
        };

        let Some(slot) = self.slots.read().get(&peer_name).cloned() else {
            conn.close(3u32.into(), b"unknown peer");
            return Err(PeerError::UnknownPeer(peer_name));
        };
        if !ct_eq_32(&slot.entry.read().cert_sha256, &cert_sha256) {
            conn.close(3u32.into(), b"peer pin changed");
            return Err(PeerError::Handshake("peer pin rotated mid-handshake".into()));
        }

        let (mut send, mut recv) = tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, conn.accept_bi())
            .await
            .map_err(|_| {
                conn.close(3u32.into(), b"hello timeout");
                PeerError::Handshake("timed out waiting for Hello stream".into())
            })??;
        let _ = send.set_priority(PEER_STREAM_PRIORITY_CONTROL);

        let req: HelloRequest =
            tokio::time::timeout(PEER_HANDSHAKE_TIMEOUT, read_typed_frame(&mut recv, PeerOp::Hello))
                .await
                .map_err(|_| {
                    conn.close(3u32.into(), b"hello timeout");
                    PeerError::Handshake("timed out reading HelloRequest".into())
                })??;

        if req.protocol_version != PROTOCOL_VERSION {
            let ack = self.build_hello_ack(
                &peer_name,
                false,
                Some(format!(
                    "unsupported protocol version {}",
                    req.protocol_version
                )),
            );
            let _ = write_frame_header(&mut send, PeerOp::Hello, &ack).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
            conn.close(3u32.into(), b"unsupported protocol version");
            return Err(PeerError::Handshake("unsupported protocol version".into()));
        }

        if req.node_id == [0u8; 16] {
            let ack = self.build_hello_ack(&peer_name, false, Some("invalid zero node_id".into()));
            let _ = write_frame_header(&mut send, PeerOp::Hello, &ack).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
            conn.close(3u32.into(), b"invalid peer node_id");
            return Err(PeerError::Handshake("peer sent zero node_id".into()));
        }

        if let Err(err) = self
            .peer_state
            .record_peer_identity(&peer_name, req.node_id)
        {
            let msg = format!("record peer identity: {err}");
            let ack = self.build_hello_ack(&peer_name, false, Some(msg.clone()));
            let _ = write_frame_header(&mut send, PeerOp::Hello, &ack).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
            conn.close(3u32.into(), b"identity error");
            return Err(PeerError::Handshake(msg));
        }

        self.check_group_epochs_on_hello(&peer_name, &req.groups);

        let ack = self.build_hello_ack(&peer_name, true, None);
        write_frame_header(&mut send, PeerOp::Hello, &ack).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;

        let peer_config_meta = PeerTargetMeta {
            version: req.config_version,
            updated_unix: req.config_updated_unix,
            origin_node: req.config_origin_node,
            sha256: req.config_sha256,
        };
        let peer_ui_users_meta = PeerTargetMeta {
            version: req.ui_users_version,
            updated_unix: req.ui_users_updated_unix,
            origin_node: req.ui_users_origin_node,
            sha256: req.ui_users_sha256,
        };

        self.install_connection(
            &slot,
            conn,
            ConnDirection::Inbound,
            cert_sha256,
            peer_cert,
            req.node_id,
            req.node_name,
            req.groups,
            peer_config_meta,
            peer_ui_users_meta,
        )
        .await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_connection(
        self: &Arc<Self>,
        slot: &Arc<PeerSlot>,
        conn: quinn::Connection,
        dir: ConnDirection,
        cert_sha256: [u8; 32],
        peer_cert: TlsCertInfo,
        peer_node_id: [u8; 16],
        peer_node_name: String,
        peer_group_hellos: Vec<WireGroupHello>,
        peer_config_meta: PeerTargetMeta,
        peer_ui_users_meta: PeerTargetMeta,
    ) {
        let local_node_id = self.peer_state.node_meta().node_id;
        let needs_rebootstrap =
            self.any_shared_group_needs_rebootstrap(&slot.peer_name, &peer_group_hellos);

        let mut guard = slot.active_conn.lock().await;
        if self.cancel.is_cancelled() || slot.slot_cancel.is_cancelled() {
            conn.close(0u32.into(), b"shutdown");
            return;
        }
        if !ct_eq_32(&slot.entry.read().cert_sha256, &cert_sha256) {
            conn.close(3u32.into(), b"peer pin changed");
            return;
        }

        if let Some(prev) = guard.as_ref()
            && prev.conn.close_reason().is_none()
        {
            let keep_new = match (prev.dir, dir) {
                // Rule: the node with the lexicographically higher node_id keeps its outbound connection.
                (ConnDirection::Outbound, ConnDirection::Inbound) => local_node_id < peer_node_id,
                (ConnDirection::Inbound, ConnDirection::Outbound) => local_node_id > peer_node_id,
                _ => true,
            };
            if !keep_new {
                conn.close(1u32.into(), b"dual-dial tie-break");
                return;
            }
        }

        if let Some(prev) = guard.take() {
            prev.conn.close(1u32.into(), b"dual-dial superseded");
            prev.accept_task.abort();
        }

        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let event_gen = self.next_event_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let me = Arc::clone(self);
        let slot_for_task = Arc::clone(slot);
        let conn_clone = conn.clone();
        let accept_task = tokio::spawn(async move {
            me.connection_accept_loop(slot_for_task, id, peer_node_id, conn_clone)
                .await;
        });

        let remote_addr = conn.remote_address();
        *guard = Some(ActiveConn {
            id,
            conn,
            dir,
            peer_node_id,
            accept_task,
        });
        // Publish peer_node_id and status before flipping conn_connected=true so waiters
        // waking from wait_connected/is_connected never observe None node_id or empty hellos.
        *slot.peer_node_id.write() = Some(peer_node_id);
        {
            let mut st = slot.status.write();
            st.state = if needs_rebootstrap {
                PeerConnectionState::NeedsRebootstrap
            } else {
                PeerConnectionState::Connected
            };
            st.peer_node_name = peer_node_name;
            st.remote_addr = Some(remote_addr.to_string());
            st.peer_node_id_hex = Some(hex::encode(peer_node_id));
            st.peer_cert = Some(peer_cert);
            st.peer_group_hellos = peer_group_hellos;
            st.peer_config_meta = Some(peer_config_meta);
            st.peer_ui_users_meta = Some(peer_ui_users_meta);
            st.connected_since_unix = Some(unix_now_secs());
            st.last_error = None;
        }
        slot.conn_gen.store(event_gen, Ordering::Release);
        slot.conn_connected.store(true, Ordering::Release);
        drop(guard);
        let _ = self.events_tx.send(PeerConnEvent {
            peer_name: slot.peer_name.clone(),
            peer_node_id,
            r#gen: event_gen,
            state: PeerConnectionState::Connected,
        });
        slot.conn_notify.notify_waiters();

        // Populate initial RTT and remote free_bytes right away.
        let me_ping = Arc::clone(self);
        let slot_ping = Arc::clone(slot);
        tokio::spawn(async move {
            let _ = me_ping.ping_slot(&slot_ping).await;
        });
    }

    async fn connection_accept_loop(
        self: Arc<Self>,
        slot: Arc<PeerSlot>,
        conn_id: u64,
        peer_node_id: [u8; 16],
        conn: quinn::Connection,
    ) {
        let mut stream_tasks = JoinSet::new();
        loop {
            while stream_tasks.try_join_next().is_some() {}
            let stream_res = tokio::select! {
                biased;
                _ = slot.slot_cancel.cancelled() => break,
                bi = conn.accept_bi() => bi,
            };
            match stream_res {
                Ok((send, recv)) => {
                    let me = Arc::clone(&self);
                    let slot_stream = Arc::clone(&slot);
                    stream_tasks.spawn(async move {
                        me.dispatch_stream(&slot_stream, peer_node_id, send, recv)
                            .await;
                    });
                }
                Err(_) => break,
            }
        }
        stream_tasks.abort_all();
        while stream_tasks.join_next().await.is_some() {}

        let mut cleared = false;
        {
            let mut guard = slot.active_conn.lock().await;
            if guard.as_ref().is_some_and(|a| a.id == conn_id) {
                guard.take();
                slot.conn_connected.store(false, Ordering::Release);
                cleared = true;
            }
        }
        if cleared {
            slot.mark_disconnected(None);
            let event_gen = slot.conn_gen.load(Ordering::Acquire);
            let _ = self.events_tx.send(PeerConnEvent {
                peer_name: slot.peer_name.clone(),
                peer_node_id,
                r#gen: event_gen,
                state: PeerConnectionState::Disconnected,
            });
            slot.conn_notify.notify_waiters();
        }
    }

    async fn dispatch_stream(
        &self,
        slot: &PeerSlot,
        peer_node_id: [u8; 16],
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let (op, header_json) = match read_frame_header(&mut recv).await {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(peer = %slot.peer_name, error = %err, "malformed peer stream header");
                return;
            }
        };

        let priority = if op == PeerOp::FetchBlob {
            PEER_STREAM_PRIORITY_BULK
        } else {
            PEER_STREAM_PRIORITY_CONTROL
        };
        let _ = send.set_priority(priority);

        if op == PeerOp::Ping {
            let req: PingRequest = match serde_json::from_slice(&header_json) {
                Ok(r) => r,
                Err(_) => return,
            };
            let resp = PingResponse {
                nonce: req.nonce,
                server_unix_ms: unix_now_ms(),
                free_bytes: (self.free_bytes_fn)(),
                active_sync_repos: slot.active_sync_repos.load(Ordering::Relaxed),
            };
            let _ = write_frame_header(&mut send, PeerOp::Ping, &resp).await;
            let _ = send.finish();
            return;
        }

        self.rpc_handler
            .handle_stream(&slot.peer_name, peer_node_id, op, header_json, send, recv)
            .await;
    }

    async fn ping_loop(self: Arc<Self>, slot: Arc<PeerSlot>) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = slot.slot_cancel.cancelled() => break,
                _ = interval.tick() => {
                    if slot.conn_connected.load(Ordering::Acquire) {
                        tokio::select! {
                            biased;
                            _ = slot.slot_cancel.cancelled() => break,
                            res = self.ping_slot(&slot) => {
                                if let Err(err) = res {
                                    tracing::debug!(
                                        peer = %slot.peer_name,
                                        error = %err,
                                        "periodic peer ping failed"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn build_peer_slot(
    entry: &PeerEntryConfig,
    node_meta: &NodeMeta,
    local_addrs: &[SocketAddr],
    local_cert: &TlsCertInfo,
    socket_stats: Option<PeerSocketStats>,
    slot_cancel: CancellationToken,
) -> PeerSlot {
    let status = PeerLinkStatus {
        peer_name: entry.name.clone(),
        peer_node_name: String::new(),
        state: PeerConnectionState::Disconnected,
        local_node_id_hex: hex::encode(node_meta.node_id),
        local_addrs: local_addrs.iter().map(ToString::to_string).collect(),
        configured_endpoint: entry.endpoint.clone(),
        remote_addr: None,
        peer_node_id_hex: None,
        local_cert: local_cert.clone(),
        peer_cert: None,
        peer_group_hellos: Vec::new(),
        sync_config: entry.sync_config.as_str().to_string(),
        connected_since_unix: None,
        last_ping_unix: None,
        rtt_ms: None,
        remote_free_bytes: None,
        quic_stats: None,
        quic_rates: None,
        socket_stats,
        last_error: None,
        config_version: node_meta.config_version,
        config_conflict: node_meta.config_conflict,
        ui_users_version: node_meta.ui_users_version,
        ui_users_conflict: node_meta.ui_users_conflict,
        peer_config_meta: None,
        peer_ui_users_meta: None,
    };

    PeerSlot {
        peer_name: entry.name.clone(),
        entry: RwLock::new(entry.clone()),
        slot_cancel,
        active_conn: Mutex::new(None),
        conn_connected: AtomicBool::new(false),
        peer_node_id: RwLock::new(None),
        status: RwLock::new(status),
        conn_gen: AtomicU64::new(0),
        active_sync_repos: Arc::new(AtomicUsize::new(0)),
        quic_rate_tracker: parking_lot::Mutex::new(None),
        dial_task: Mutex::new(None),
        ping_task: Mutex::new(None),
        conn_notify: Arc::new(Notify::new()),
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn lookup_pin_constant_time(pins: &HashMap<[u8; 32], String>, actual: &[u8; 32]) -> Option<String> {
    let mut found: Option<&str> = None;
    for (expected, name) in pins {
        if ct_eq_32(actual, expected) {
            found = Some(name.as_str());
        }
    }
    found.map(str::to_owned)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
impl PeerTransport {
    async fn active_direction(&self, peer_name: &str) -> Option<ConnDirection> {
        let slot = self.slots.read().get(peer_name)?.clone();
        slot.active_conn.lock().await.as_ref().map(|a| a.dir)
    }

    async fn active_peer_node_id(&self, peer_name: &str) -> Option<[u8; 16]> {
        let slot = self.slots.read().get(peer_name)?.clone();
        slot.active_conn
            .lock()
            .await
            .as_ref()
            .map(|a| a.peer_node_id)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tempfile::TempDir;

    use super::super::cert::{PeerKeyAlg, generate_self_signed_peer_cert, write_peer_cert_files};
    use super::*;

    struct TestNode {
        transport: Arc<PeerTransport>,
        peer_state: Arc<PeerStateStore>,
        node_id: [u8; 16],
        _cert_dir: TempDir,
        _pool_dir: TempDir,
    }

    fn make_node_certs(dir: &Path, alg: PeerKeyAlg, cn: &str) -> String {
        let generated = generate_self_signed_peer_cert(alg, cn, 365).unwrap();
        let _ = write_peer_cert_files(dir, &generated, true).unwrap();
        generated.sha256_hex
    }

    fn build_peers_toml(node_name: &str, entries: &[String]) -> PeersConfig {
        let mut toml = format!("node_name = \"{node_name}\"\n");
        for entry in entries {
            toml.push('\n');
            toml.push_str(entry);
            toml.push('\n');
        }
        PeersConfig::from_toml_str(&toml).unwrap()
    }

    fn peer_toml_block(
        name: &str,
        cert_sha256_hex: &str,
        endpoint: Option<&str>,
        extra: &str,
    ) -> String {
        let mut s = format!(
            "[[peers]]\nname = \"{name}\"\ncert_sha256 = \"{cert_sha256_hex}\"\n"
        );
        if let Some(ep) = endpoint {
            s.push_str(&format!("endpoint = \"{ep}\"\n"));
        }
        if !extra.is_empty() {
            s.push_str(extra);
            if !extra.ends_with('\n') {
                s.push('\n');
            }
        }
        s
    }

    fn bind_local_udp() -> (UdpSocket, String) {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let addr = udp.local_addr().unwrap().to_string();
        (udp, addr)
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_test_node_with(
        cert_dir: TempDir,
        udp_sockets: Vec<UdpSocket>,
        peers_cfg: PeersConfig,
        override_node_id: Option<[u8; 16]>,
        free_bytes: u64,
        group_hellos_fn: GroupHellosFn,
        rpc_handler: Arc<dyn PeerRpcHandler>,
    ) -> TestNode {
        let pool_dir = TempDir::new().unwrap();
        let store = Arc::new(PeerStateStore::init_on_base_path(pool_dir.path()).unwrap());
        let node_id = if let Some(id) = override_node_id {
            store
                .update_node_meta(|m| {
                    m.node_id = id;
                    Ok(())
                })
                .unwrap();
            id
        } else {
            store.node_meta().node_id
        };

        let cfg = PeerConfig {
            enabled: true,
            tls_cert_file: Some(cert_dir.path().join("peer.crt")),
            tls_key_file: Some(cert_dir.path().join("peer.key")),
            ..PeerConfig::default()
        };

        let transport = PeerTransport::start(
            cfg,
            Arc::new(ArcSwap::from_pointee(Some(peers_cfg))),
            Arc::clone(&store),
            udp_sockets,
            Arc::new(move || free_bytes),
            group_hellos_fn,
            rpc_handler,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        TestNode {
            transport,
            peer_state: store,
            node_id,
            _cert_dir: cert_dir,
            _pool_dir: pool_dir,
        }
    }

    fn simple_group_hello(group: &str, role: &str, group_epoch: u64, fenced: bool) -> WireGroupHello {
        WireGroupHello {
            group: group.to_string(),
            role: role.to_string(),
            group_epoch,
            fenced,
        }
    }

    #[tokio::test]
    async fn bidirectional_mldsa65_and_mldsa87_handshakes_and_symmetric_ping() {
        for alg in [PeerKeyAlg::MlDsa65, PeerKeyAlg::MlDsa87] {
            let cert_a = TempDir::new().unwrap();
            let cert_b = TempDir::new().unwrap();
            let sha_a = make_node_certs(cert_a.path(), alg, "node-a");
            let sha_b = make_node_certs(cert_b.path(), alg, "node-b");

            let (udp_b, addr_b) = bind_local_udp();
            let listener = start_test_node_with(
                cert_b,
                vec![udp_b],
                build_peers_toml("colo", &[peer_toml_block("node-a", &sha_a, None, "")]),
                None,
                123_456_789,
                Arc::new(|_| vec![simple_group_hello("alice", "active", 1, false)]),
                Arc::new(DefaultPeerRpcHandler),
            )
            .await;

            let dialer = start_test_node_with(
                cert_a,
                Vec::new(),
                build_peers_toml(
                    "home",
                    &[peer_toml_block("node-b", &sha_b, Some(&addr_b), "")],
                ),
                None,
                987_654_321,
                Arc::new(|_| vec![simple_group_hello("alice", "active", 1, false)]),
                Arc::new(DefaultPeerRpcHandler),
            )
            .await;

            dialer
                .transport
                .wait_connected("node-b", Duration::from_secs(5))
                .await
                .unwrap();
            listener
                .transport
                .wait_connected("node-a", Duration::from_secs(5))
                .await
                .unwrap();

            // Dialer -> Listener RPC over connection
            let p1 = dialer.transport.ping_peer("node-b").await.unwrap();
            assert_eq!(p1.free_bytes, 123_456_789);

            // Listener -> Dialer reverse RPC over the SAME connection (NAT traversal)
            let p2 = listener.transport.ping_peer("node-a").await.unwrap();
            assert_eq!(p2.free_bytes, 987_654_321);

            let st_d = dialer.transport.slot_status("node-b").unwrap();
            assert_eq!(st_d.peer_name, "node-b");
            assert_eq!(st_d.peer_node_name, "colo");
            assert_eq!(st_d.state, PeerConnectionState::Connected);
            assert_eq!(st_d.local_cert.sig_alg, alg.display_name());
            assert_eq!(st_d.peer_cert.as_ref().unwrap().sig_alg, alg.display_name());
            assert_eq!(st_d.local_node_id_hex, hex::encode(dialer.node_id));
            assert_eq!(
                st_d.peer_node_id_hex.as_deref(),
                Some(hex::encode(listener.node_id).as_str())
            );
            let qs = st_d
                .quic_stats
                .expect("connected PeerLinkStatus should include quic_stats");
            assert!(qs.current_mtu >= 1200, "unexpected MTU {}", qs.current_mtu);

            dialer.transport.shutdown().await;
            listener.transport.shutdown().await;
        }
    }

    #[tokio::test]
    async fn unknown_pin_rejected_at_mtls_handshake() {
        let cert_a = TempDir::new().unwrap();
        let cert_b = TempDir::new().unwrap();
        let cert_rogue = TempDir::new().unwrap();
        let sha_a = make_node_certs(cert_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let sha_b = make_node_certs(cert_b.path(), PeerKeyAlg::MlDsa65, "node-b");
        let sha_rogue = make_node_certs(cert_rogue.path(), PeerKeyAlg::MlDsa65, "rogue");

        let (udp_b, addr_b) = bind_local_udp();
        let listener = start_test_node_with(
            cert_b,
            vec![udp_b],
            build_peers_toml("colo", &[peer_toml_block("node-a", &sha_a, None, "")]),
            None,
            1,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        // Case 1: dialer expects wrong pin for listener.
        let wrong_expected = start_test_node_with(
            cert_a,
            Vec::new(),
            build_peers_toml(
                "home",
                &[peer_toml_block("node-b", &sha_rogue, Some(&addr_b), "")],
            ),
            None,
            2,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        assert!(
            wrong_expected
                .transport
                .wait_connected("node-b", Duration::from_millis(500))
                .await
                .is_err()
        );
        assert!(!listener.transport.is_connected("node-a"));

        // Case 2: rogue client knows listener's real pin, but listener doesn't pin rogue.
        let rogue = start_test_node_with(
            cert_rogue,
            Vec::new(),
            build_peers_toml(
                "rogue",
                &[peer_toml_block("node-b", &sha_b, Some(&addr_b), "")],
            ),
            None,
            3,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        assert!(
            rogue
                .transport
                .wait_connected("node-b", Duration::from_millis(500))
                .await
                .is_err()
        );
        assert!(listener.transport.connected_peers().is_empty());

        rogue.transport.shutdown().await;
        wrong_expected.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    #[tokio::test]
    async fn dual_dial_tie_breaking_keeps_higher_node_id_outbound_and_closes_duplicate() {
        let cert_low = TempDir::new().unwrap();
        let cert_high = TempDir::new().unwrap();
        let sha_low = make_node_certs(cert_low.path(), PeerKeyAlg::MlDsa65, "low");
        let sha_high = make_node_certs(cert_high.path(), PeerKeyAlg::MlDsa65, "high");

        let id_low = [0x11u8; 16];
        let id_high = [0x99u8; 16];

        let (udp_low, addr_low) = bind_local_udp();
        let (udp_high, addr_high) = bind_local_udp();

        let low = start_test_node_with(
            cert_low,
            vec![udp_low],
            build_peers_toml(
                "low",
                &[peer_toml_block("high", &sha_high, Some(&addr_high), "")],
            ),
            Some(id_low),
            1,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        let high = start_test_node_with(
            cert_high,
            vec![udp_high],
            build_peers_toml(
                "high",
                &[peer_toml_block("low", &sha_low, Some(&addr_low), "")],
            ),
            Some(id_high),
            2,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        low.transport
            .wait_connected("high", Duration::from_secs(5))
            .await
            .unwrap();
        high.transport
            .wait_connected("low", Duration::from_secs(5))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(low.transport.active_peer_node_id("high").await, Some(id_high));
        assert_eq!(high.transport.active_peer_node_id("low").await, Some(id_low));
        assert_eq!(
            high.transport.active_direction("low").await,
            Some(ConnDirection::Outbound)
        );
        assert_eq!(
            low.transport.active_direction("high").await,
            Some(ConnDirection::Inbound)
        );

        assert_eq!(low.transport.ping_peer("high").await.unwrap().free_bytes, 2);
        assert_eq!(high.transport.ping_peer("low").await.unwrap().free_bytes, 1);

        low.transport.shutdown().await;
        high.transport.shutdown().await;
    }

    #[derive(Default)]
    struct IdentityRecordingRpcHandler {
        recorded: Arc<parking_lot::Mutex<Vec<(String, [u8; 16], PeerOp, i32)>>>,
    }

    impl PeerRpcHandler for IdentityRecordingRpcHandler {
        fn handle_stream<'a>(
            &'a self,
            peer_name: &'a str,
            peer_node_id: [u8; 16],
            op: PeerOp,
            _header_json: Vec<u8>,
            mut send: quinn::SendStream,
            _recv: quinn::RecvStream,
        ) -> RpcBoxFuture<'a> {
            Box::pin(async move {
                self.recorded.lock().push((
                    peer_name.to_string(),
                    peer_node_id,
                    op,
                    send.priority().unwrap_or_default(),
                ));
                let err = BasicErrorResponse {
                    ok: false,
                    code: "test".to_string(),
                    message: "ok".to_string(),
                };
                let _ = write_frame_header(&mut send, op, &err).await;
                let _ = send.finish();
            })
        }
    }

    #[tokio::test]
    async fn three_node_mesh_connects_and_routes_independently() {
        let cert_a = TempDir::new().unwrap();
        let cert_b = TempDir::new().unwrap();
        let cert_c = TempDir::new().unwrap();
        let sha_a = make_node_certs(cert_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let sha_b = make_node_certs(cert_b.path(), PeerKeyAlg::MlDsa65, "node-b");
        let sha_c = make_node_certs(cert_c.path(), PeerKeyAlg::MlDsa65, "node-c");

        let (udp_a, addr_a) = bind_local_udp();
        let (udp_b, addr_b) = bind_local_udp();
        let (udp_c, addr_c) = bind_local_udp();

        let rec_c = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node_a = start_test_node_with(
            cert_a,
            vec![udp_a],
            build_peers_toml(
                "node-a",
                &[
                    peer_toml_block("node-b", &sha_b, Some(&addr_b), ""),
                    peer_toml_block("node-c", &sha_c, Some(&addr_c), ""),
                ],
            ),
            Some([0x11; 16]),
            100,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        let node_b = start_test_node_with(
            cert_b,
            vec![udp_b],
            build_peers_toml(
                "node-b",
                &[
                    peer_toml_block("node-a", &sha_a, Some(&addr_a), ""),
                    peer_toml_block("node-c", &sha_c, Some(&addr_c), ""),
                ],
            ),
            Some([0x22; 16]),
            200,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        let node_c = start_test_node_with(
            cert_c,
            vec![udp_c],
            build_peers_toml(
                "node-c",
                &[
                    peer_toml_block("node-a", &sha_a, Some(&addr_a), ""),
                    peer_toml_block("node-b", &sha_b, Some(&addr_b), ""),
                ],
            ),
            Some([0x33; 16]),
            300,
            Arc::new(|_| Vec::new()),
            Arc::new(IdentityRecordingRpcHandler {
                recorded: Arc::clone(&rec_c),
            }),
        )
        .await;

        for (node, expected) in [
            (&node_a, ["node-b", "node-c"]),
            (&node_b, ["node-a", "node-c"]),
            (&node_c, ["node-a", "node-b"]),
        ] {
            for peer in expected {
                node.transport
                    .wait_connected(peer, Duration::from_secs(5))
                    .await
                    .unwrap();
            }
            assert_eq!(
                node.transport.connected_peers(),
                expected.iter().map(|s| s.to_string()).collect::<Vec<_>>()
            );
        }

        assert_eq!(node_a.transport.ping_peer("node-b").await.unwrap().free_bytes, 200);
        assert_eq!(node_a.transport.ping_peer("node-c").await.unwrap().free_bytes, 300);
        assert_eq!(node_b.transport.ping_peer("node-c").await.unwrap().free_bytes, 300);

        use super::super::wire::ListReposRequest;
        for (src, expected_name, expected_id) in [
            (&node_a, "node-a", [0x11; 16]),
            (&node_b, "node-b", [0x22; 16]),
        ] {
            let (mut send, mut recv) = src.transport.open_bi("node-c").await.unwrap();
            write_frame_header(
                &mut send,
                PeerOp::ListRepos,
                &ListReposRequest { groups: Vec::new() },
            )
            .await
            .unwrap();
            send.finish().unwrap();
            let _: BasicErrorResponse =
                read_typed_frame(&mut recv, PeerOp::ListRepos).await.unwrap();
            assert!(
                rec_c
                    .lock()
                    .iter()
                    .any(|(name, id, op, _)| name == expected_name
                        && *id == expected_id
                        && *op == PeerOp::ListRepos)
            );
        }

        node_a.transport.shutdown().await;
        node_b.transport.shutdown().await;
        node_c.transport.shutdown().await;
    }

    #[tokio::test]
    async fn per_group_epoch_mismatch_flags_only_affected_group_and_keeps_connection_alive() {
        let cert_a = TempDir::new().unwrap();
        let cert_b = TempDir::new().unwrap();
        let sha_a = make_node_certs(cert_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let sha_b = make_node_certs(cert_b.path(), PeerKeyAlg::MlDsa65, "node-b");

        let (udp_b, addr_b) = bind_local_udp();
        // node-b uses local "from-a-photos" mapped to shared wire name "from-a-photos" with
        // higher epoch (2), while "docs" matches at epoch 1 on both nodes.
        let node_b = start_test_node_with(
            cert_b,
            vec![udp_b],
            build_peers_toml(
                "node-b",
                &[peer_toml_block(
                    "node-a",
                    &sha_a,
                    None,
                    "sync_config = \"bidirectional\"\n[[peers.groups]]\nlocal = \"from-a-photos\"\nremote = \"from-a-photos\"\nrole = \"active\"\n",
                )],
            ),
            None,
            222,
            Arc::new(|_| {
                vec![
                    simple_group_hello("from-a-photos", "active", 2, true),
                    simple_group_hello("docs", "active", 1, false),
                ]
            }),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;
        node_b
            .peer_state
            .bump_group_epoch_fence_peer("from-a-photos", "node-a")
            .unwrap();

        let node_a = start_test_node_with(
            cert_a,
            Vec::new(),
            build_peers_toml(
                "node-a",
                &[peer_toml_block(
                    "node-b",
                    &sha_b,
                    Some(&addr_b),
                    "sync_config = \"bidirectional\"\n[[peers.groups]]\nlocal = \"photos\"\nremote = \"from-a-photos\"\nrole = \"active\"\n",
                )],
            ),
            None,
            111,
            Arc::new(|_| {
                vec![
                    simple_group_hello("from-a-photos", "active", 1, false),
                    simple_group_hello("docs", "active", 1, false),
                ]
            }),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        node_a
            .transport
            .wait_connected("node-b", Duration::from_secs(5))
            .await
            .unwrap();
        node_b
            .transport
            .wait_connected("node-a", Duration::from_secs(5))
            .await
            .unwrap();

        // QUIC link stays connected on both sides despite group epoch mismatch.
        assert!(node_a.transport.is_connected("node-b"));
        assert!(node_b.transport.is_connected("node-a"));

        // Lower-epoch side flags only "photos"; "docs" remains healthy.
        assert!(
            node_a
                .peer_state
                .get_group_epoch("photos")
                .unwrap()
                .unwrap()
                .needs_rebootstrap
        );
        assert!(
            node_a
                .peer_state
                .get_group_epoch("docs")
                .unwrap()
                .is_none_or(|g| !g.needs_rebootstrap)
        );
        assert_eq!(
            node_a.transport.slot_status("node-b").unwrap().state,
            PeerConnectionState::NeedsRebootstrap
        );

        // Higher-epoch side does NOT mark itself as needing rebootstrap.
        assert!(
            !node_b
                .peer_state
                .get_group_epoch("from-a-photos")
                .unwrap()
                .unwrap()
                .needs_rebootstrap
        );
        assert_eq!(
            node_b.transport.slot_status("node-a").unwrap().state,
            PeerConnectionState::Connected
        );

        // RPCs continue working over the live QUIC connection.
        assert_eq!(node_a.transport.ping_peer("node-b").await.unwrap().free_bytes, 222);
        assert_eq!(node_b.transport.ping_peer("node-a").await.unwrap().free_bytes, 111);

        // Once the lower-epoch group finishes rebootstrap, status returns to Connected.
        node_a
            .peer_state
            .update_group_epoch("photos", |st| {
                st.group_epoch = 2;
                st.needs_rebootstrap = false;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            node_a.transport.slot_status("node-b").unwrap().state,
            PeerConnectionState::Connected
        );

        node_a.transport.shutdown().await;
        node_b.transport.shutdown().await;
    }

    #[tokio::test]
    async fn reload_peers_isolates_remove_repin_and_preserves_policy_only_connection() {
        let cert_a = TempDir::new().unwrap();
        let cert_b = TempDir::new().unwrap();
        let cert_c = TempDir::new().unwrap();
        let sha_a = make_node_certs(cert_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let sha_b = make_node_certs(cert_b.path(), PeerKeyAlg::MlDsa65, "node-b");
        let sha_c = make_node_certs(cert_c.path(), PeerKeyAlg::MlDsa65, "node-c");

        let (udp_a, addr_a) = bind_local_udp();
        let (udp_b, addr_b) = bind_local_udp();
        let (udp_c, addr_c) = bind_local_udp();

        let node_a = start_test_node_with(
            cert_a,
            vec![udp_a],
            build_peers_toml(
                "node-a",
                &[
                    peer_toml_block(
                        "node-b",
                        &sha_b,
                        Some(&addr_b),
                        "sync_config = \"push\"\nmax_bandwidth = \"10MiB/s\"\n",
                    ),
                    peer_toml_block("node-c", &sha_c, Some(&addr_c), ""),
                ],
            ),
            Some([0x11; 16]),
            1,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        let node_b = start_test_node_with(
            cert_b,
            vec![udp_b],
            build_peers_toml(
                "node-b",
                &[peer_toml_block("node-a", &sha_a, Some(&addr_a), "")],
            ),
            Some([0x22; 16]),
            2,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        let node_c = start_test_node_with(
            cert_c,
            vec![udp_c],
            build_peers_toml(
                "node-c",
                &[peer_toml_block("node-a", &sha_a, Some(&addr_a), "")],
            ),
            Some([0x33; 16]),
            3,
            Arc::new(|_| Vec::new()),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        node_a
            .transport
            .wait_connected("node-b", Duration::from_secs(5))
            .await
            .unwrap();
        node_a
            .transport
            .wait_connected("node-c", Duration::from_secs(5))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut events = node_a.transport.subscribe_peer_events();

        // 1. Policy-only update on node-b preserves both connections without disconnecting.
        let policy_cfg = build_peers_toml(
            "node-a",
            &[
                peer_toml_block(
                    "node-b",
                    &sha_b,
                    Some(&addr_b),
                    "sync_config = \"bidirectional\"\nmax_bandwidth = \"50MiB/s\"\n",
                ),
                peer_toml_block("node-c", &sha_c, Some(&addr_c), ""),
            ],
        );
        let diff = node_a.transport.reload_peers(&policy_cfg).await.unwrap();
        assert_eq!(
            diff,
            PeersReloadDiff {
                policy_updated: vec!["node-b".to_string()],
                ..Default::default()
            }
        );
        assert_eq!(
            node_a.transport.slot_status("node-b").unwrap().sync_config,
            "bidirectional"
        );
        assert!(node_a.transport.is_connected("node-b"));
        assert!(node_a.transport.is_connected("node-c"));
        assert!(events.try_recv().is_err());

        // 2. Re-pinning node-b disconnects only node-b while node-c remains untouched.
        let new_b_dir = TempDir::new().unwrap();
        let new_sha_b = make_node_certs(new_b_dir.path(), PeerKeyAlg::MlDsa65, "node-b-new");
        let repin_cfg = build_peers_toml(
            "node-a",
            &[
                peer_toml_block(
                    "node-b",
                    &new_sha_b,
                    Some(&addr_b),
                    "sync_config = \"bidirectional\"\nmax_bandwidth = \"50MiB/s\"\n",
                ),
                peer_toml_block("node-c", &sha_c, Some(&addr_c), ""),
            ],
        );
        let diff = node_a.transport.reload_peers(&repin_cfg).await.unwrap();
        assert_eq!(
            diff,
            PeersReloadDiff {
                repinned: vec!["node-b".to_string()],
                ..Default::default()
            }
        );

        let mut saw_b_disconnect = false;
        while let Ok(ev) = events.try_recv() {
            assert_ne!(ev.peer_name, "node-c", "node-c must not disconnect");
            if ev.peer_name == "node-b" && ev.state == PeerConnectionState::Disconnected {
                saw_b_disconnect = true;
            }
        }
        assert!(saw_b_disconnect, "expected disconnect event for repinned node-b");
        assert!(!node_a.transport.is_connected("node-b"));
        assert!(node_a.transport.is_connected("node-c"));
        assert_eq!(node_a.transport.ping_peer("node-c").await.unwrap().free_bytes, 3);

        // 3. Removing node-b leaves node-c connected uninterrupted.
        let remove_cfg = build_peers_toml(
            "node-a",
            &[peer_toml_block("node-c", &sha_c, Some(&addr_c), "")],
        );
        let diff = node_a.transport.reload_peers(&remove_cfg).await.unwrap();
        assert_eq!(
            diff,
            PeersReloadDiff {
                removed: vec!["node-b".to_string()],
                ..Default::default()
            }
        );
        assert_eq!(node_a.transport.peer_names(), vec!["node-c".to_string()]);
        assert!(node_a.transport.is_connected("node-c"));
        assert_eq!(node_a.transport.ping_peer("node-c").await.unwrap().free_bytes, 3);
        while let Ok(ev) = events.try_recv() {
            assert_ne!(ev.peer_name, "node-c", "node-c must not disconnect");
        }

        // 4. Re-adding node-b with its actual pin reconnects cleanly.
        let readd_cfg = build_peers_toml(
            "node-a",
            &[
                peer_toml_block("node-b", &sha_b, Some(&addr_b), ""),
                peer_toml_block("node-c", &sha_c, Some(&addr_c), ""),
            ],
        );
        let diff = node_a.transport.reload_peers(&readd_cfg).await.unwrap();
        assert_eq!(
            diff,
            PeersReloadDiff {
                added: vec!["node-b".to_string()],
                ..Default::default()
            }
        );
        node_a
            .transport
            .wait_connected("node-b", Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(node_a.transport.ping_peer("node-b").await.unwrap().free_bytes, 2);
        assert!(node_a.transport.is_connected("node-c"));

        node_a.transport.shutdown().await;
        node_b.transport.shutdown().await;
        node_c.transport.shutdown().await;
    }

    #[test]
    fn tune_peer_udp_socket_does_not_shrink_buffers() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let before_rx = socket2::SockRef::from(&udp).recv_buffer_size().unwrap();
        let before_tx = socket2::SockRef::from(&udp).send_buffer_size().unwrap();
        tune_peer_udp_socket(&udp);
        let after_rx = socket2::SockRef::from(&udp).recv_buffer_size().unwrap();
        let after_tx = socket2::SockRef::from(&udp).send_buffer_size().unwrap();
        assert!(after_rx >= before_rx);
        assert!(after_tx >= before_tx);
    }

    #[tokio::test]
    async fn control_rpcs_get_higher_stream_priority_than_fetch_blob() {
        use super::super::wire::{FetchBlobRequest, ListReposRequest};

        let cert_a = TempDir::new().unwrap();
        let cert_b = TempDir::new().unwrap();
        let sha_a = make_node_certs(cert_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let sha_b = make_node_certs(cert_b.path(), PeerKeyAlg::MlDsa65, "node-b");

        let (udp_b, addr_b) = bind_local_udp();
        let recorded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let listener = start_test_node_with(
            cert_b,
            vec![udp_b],
            build_peers_toml("colo", &[peer_toml_block("dialer", &sha_a, None, "")]),
            Some([0xBB; 16]),
            123_456_789,
            Arc::new(|_| vec![simple_group_hello("alice", "active", 1, false)]),
            Arc::new(IdentityRecordingRpcHandler {
                recorded: Arc::clone(&recorded),
            }),
        )
        .await;

        let dialer = start_test_node_with(
            cert_a,
            Vec::new(),
            build_peers_toml(
                "home",
                &[peer_toml_block("colo", &sha_b, Some(&addr_b), "")],
            ),
            Some([0xAA; 16]),
            1,
            Arc::new(|_| vec![simple_group_hello("alice", "active", 1, false)]),
            Arc::new(DefaultPeerRpcHandler),
        )
        .await;

        dialer
            .transport
            .wait_connected("colo", Duration::from_secs(5))
            .await
            .unwrap();
        listener
            .transport
            .wait_connected("dialer", Duration::from_secs(5))
            .await
            .unwrap();

        // Initiator streams get control priority.
        let (mut send, mut recv) = dialer.transport.open_bi("colo").await.unwrap();
        assert_eq!(send.priority().unwrap(), PEER_STREAM_PRIORITY_CONTROL);
        write_frame_header(
            &mut send,
            PeerOp::ListRepos,
            &ListReposRequest { groups: Vec::new() },
        )
        .await
        .unwrap();
        send.finish().unwrap();
        let _: BasicErrorResponse = read_typed_frame(&mut recv, PeerOp::ListRepos).await.unwrap();

        // Bulk FetchBlob responder streams get bulk priority (0 < control priority 10).
        let (mut send, mut recv) = dialer.transport.open_bi("colo").await.unwrap();
        assert_eq!(send.priority().unwrap(), PEER_STREAM_PRIORITY_CONTROL);
        write_frame_header(
            &mut send,
            PeerOp::FetchBlob,
            &FetchBlobRequest {
                group: "alice".to_string(),
                repo: "r".to_string(),
                kind: 0,
                sha256_hex: None,
            },
        )
        .await
        .unwrap();
        send.finish().unwrap();
        let _: BasicErrorResponse = read_typed_frame(&mut recv, PeerOp::FetchBlob).await.unwrap();

        let observed = recorded.lock().clone();
        assert_eq!(
            observed,
            vec![
                (
                    "dialer".to_string(),
                    [0xAA; 16],
                    PeerOp::ListRepos,
                    PEER_STREAM_PRIORITY_CONTROL
                ),
                (
                    "dialer".to_string(),
                    [0xAA; 16],
                    PeerOp::FetchBlob,
                    PEER_STREAM_PRIORITY_BULK
                ),
            ]
        );

        dialer.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    #[test]
    fn read_udp_socket_stats_returns_nonzero_buffers() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let st = read_udp_socket_stats(&udp);
        assert!(st.rcvbuf_bytes > 0);
        assert!(st.sndbuf_bytes > 0);
        assert_eq!(st.drops, 0);
    }

    #[test]
    fn peer_quic_rates_from_delta_computes_rates_and_guards_zero_denominators() {
        let prev = PeerQuicStats {
            sent_packets: 100,
            lost_packets: 2,
            congestion_events: 1,
            udp_tx_datagrams: 100,
            udp_tx_ios: 20,
            udp_tx_bytes: 100_000,
            udp_rx_datagrams: 200,
            udp_rx_bytes: 200_000,
            tx_acks: 10,
            ..Default::default()
        };
        let cur = PeerQuicStats {
            sent_packets: 600,
            lost_packets: 7,
            congestion_events: 3,
            udp_tx_datagrams: 600,
            udp_tx_ios: 120,
            udp_tx_bytes: 600_000,
            udp_rx_datagrams: 450,
            udp_rx_bytes: 450_000,
            tx_acks: 35,
            ..Default::default()
        };

        assert!(PeerQuicRates::from_delta(&prev, &cur, 0.0).is_none());
        assert!(PeerQuicRates::from_delta(&prev, &cur, f64::NAN).is_none());

        let r = PeerQuicRates::from_delta(&prev, &cur, 5.0).unwrap();
        assert!((r.tx_bytes_per_sec - 100_000.0).abs() < 1e-6);
        assert!((r.rx_bytes_per_sec - 50_000.0).abs() < 1e-6);
        assert!((r.tx_dgrams_per_sec - 100.0).abs() < 1e-6);
        assert!((r.rx_dgrams_per_sec - 50.0).abs() < 1e-6);
        assert!((r.loss_pct - 1.0).abs() < 1e-6);
        assert!((r.congestion_events_per_min - 24.0).abs() < 1e-6);
        assert!((r.tx_dgrams_per_io - 5.0).abs() < 1e-6);
        assert!((r.rx_dgrams_per_tx_ack - 10.0).abs() < 1e-6);

        let zero = PeerQuicRates::from_delta(&cur, &cur, 5.0).unwrap();
        assert_eq!(zero.loss_pct, 0.0);
        assert_eq!(zero.tx_dgrams_per_io, 0.0);
        assert_eq!(zero.rx_dgrams_per_tx_ack, 0.0);
    }

    #[test]
    fn interleave_addr_families_dedups_and_alternates_families() {
        let v6_a: SocketAddr = "[2001:db8::1]:7443".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8::2]:7443".parse().unwrap();
        let v4_a: SocketAddr = "192.0.2.1:7443".parse().unwrap();
        let v4_b: SocketAddr = "192.0.2.2:7443".parse().unwrap();

        assert_eq!(
            interleave_addr_families(vec![v6_a, v6_b, v6_a, v4_a, v4_b, v4_a]),
            vec![v6_a, v4_a, v6_b, v4_b]
        );
        assert_eq!(
            interleave_addr_families(vec![v4_a, v4_b, v6_a]),
            vec![v4_a, v6_a, v4_b]
        );
    }

    #[test]
    fn probe_udp_routable_accepts_loopback() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(probe_udp_routable(udp.local_addr().unwrap()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn happy_eyeballs_falls_back_past_unresponsive_first_address() {
        let cert_l = TempDir::new().unwrap();
        let cert_d = TempDir::new().unwrap();
        let sha_l = make_node_certs(cert_l.path(), PeerKeyAlg::MlDsa65, "listener");
        let sha_d = make_node_certs(cert_d.path(), PeerKeyAlg::MlDsa65, "dialer");

        let (udp_l, addr_l_str) = bind_local_udp();
        let addr_l: SocketAddr = addr_l_str.parse().unwrap();
        // Bind a UDP socket nobody reads from so QUIC Initials are silently blackholed.
        let blackhole_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_blackhole = blackhole_udp.local_addr().unwrap();

        let peers_l = build_peers_toml("listener", &[peer_toml_block("dialer", &sha_d, None, "")]);
        let peers_d = build_peers_toml("dialer", &[peer_toml_block("listener", &sha_l, None, "")]);

        let noop_rpc: Arc<dyn PeerRpcHandler> = Arc::new(DefaultPeerRpcHandler);
        let listener = start_test_node_with(
            cert_l,
            vec![udp_l],
            peers_l,
            None,
            0,
            Arc::new(|_| Vec::new()),
            Arc::clone(&noop_rpc),
        )
        .await;
        let dialer = start_test_node_with(
            cert_d,
            Vec::new(),
            peers_d,
            None,
            0,
            Arc::new(|_| Vec::new()),
            noop_rpc,
        )
        .await;

        let slot = dialer.transport.slots.read().get("listener").cloned().unwrap();
        let entry = slot.entry.read().clone();
        let client_cfg = build_peer_client_config(
            dialer.transport.local_certs.clone(),
            dialer.transport.local_key.clone_key(),
            entry.cert_sha256,
            dialer.transport.peer_cfg.congestion_control,
        )
        .unwrap();

        let started = std::time::Instant::now();
        let conn = dialer
            .transport
            .connect_happy_eyeballs(&slot, client_cfg, &[addr_blackhole, addr_l])
            .await
            .expect("happy eyeballs should fall back to live listener address");
        let elapsed = started.elapsed();
        assert_eq!(conn.remote_address(), addr_l);
        assert!(
            elapsed < Duration::from_secs(2),
            "expected staggered fallback well under 2s, took {elapsed:?}"
        );
        conn.close(0u32.into(), b"done");

        dialer.transport.shutdown().await;
        listener.transport.shutdown().await;
        drop(blackhole_udp);
    }
}
