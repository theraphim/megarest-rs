//! Symmetric NAT-friendly QUIC peer transport (`megarest-peer-v1`) with dual-dial tie-breaking,
//! epoch verification, keepalive health probes, and backoff reconnection.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::config::PeerConfig;
use crate::storage::peer_state::PeerStateStore;
use crate::storage::unix_now_secs;
use crate::x509::{TlsCertInfo, parse_x509_leaf};

use super::tls::{
    PEER_SNI, PEER_STREAM_PRIORITY_BULK, PEER_STREAM_PRIORITY_CONTROL, build_peer_quic_configs,
};
use super::wire::{
    BasicErrorResponse, HelloAck, HelloRequest, PROTOCOL_VERSION, PeerOp, PingRequest,
    PingResponse, WireError, read_frame_header, read_typed_frame, write_frame_header,
};

const PEER_UDP_SOCKET_BUF_BYTES: usize = 8 * 1024 * 1024;
const PEER_UDP_SOCKET_BUF_WARN_MIN: usize = 4 * 1024 * 1024;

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
pub type ReplicatedGroupsFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;
pub type RpcBoxFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerConnectionState {
    Disconnected,
    Connected,
    NeedsRebootstrap,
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
    pub state: PeerConnectionState,
    pub node_id_hex: String,
    pub cluster_epoch: u64,
    pub standalone_mode: bool,
    pub local_addrs: Vec<String>,
    pub configured_endpoint: Option<String>,
    pub remote_addr: Option<String>,
    pub peer_node_id_hex: Option<String>,
    pub peer_cluster_epoch: Option<u64>,
    pub peer_standalone_mode: Option<bool>,
    pub local_cert: TlsCertInfo,
    pub peer_cert: Option<TlsCertInfo>,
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
    #[error("peer is not connected")]
    NotConnected,
    #[error("peer cluster epoch mismatch (rebootstrap required)")]
    NeedsRebootstrap,
    #[error("peer handshake rejected: {0}")]
    Handshake(String),
    #[error("peer QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("peer wire protocol error: {0}")]
    Wire(#[from] WireError),
}

pub trait PeerRpcHandler: Send + Sync {
    fn handle_stream<'a>(
        &'a self,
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
    #[cfg_attr(not(test), allow(dead_code))]
    peer_node_id: [u8; 16],
    accept_task: JoinHandle<()>,
}

struct QuicRateTracker {
    conn_id: u64,
    prev_at: Instant,
    prev: PeerQuicStats,
    last_rates: Option<PeerQuicRates>,
}

pub struct PeerTransport {
    peer_cfg: PeerConfig,
    peer_state: Arc<PeerStateStore>,
    primary_endpoint: quinn::Endpoint,
    client_cfg: quinn::ClientConfig,
    all_endpoints: RwLock<Vec<quinn::Endpoint>>,
    socket_probes: RwLock<Vec<UdpSocket>>,
    local_addrs: Vec<SocketAddr>,
    status: RwLock<PeerLinkStatus>,
    active_conn: Mutex<Option<ActiveConn>>,
    quic_rate_tracker: parking_lot::Mutex<Option<QuicRateTracker>>,
    next_conn_id: AtomicU64,
    next_nonce: AtomicU64,
    conn_event_gen: AtomicU64,
    conn_events_tx: watch::Sender<(u64, PeerConnectionState)>,
    conn_notify: Notify,
    active_sync_repos: Arc<AtomicUsize>,
    free_bytes_fn: FreeBytesFn,
    replicated_groups_fn: ReplicatedGroupsFn,
    rpc_handler: Arc<dyn PeerRpcHandler>,
    cancel: CancellationToken,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl PeerTransport {
    /// Starts the PQC mTLS QUIC peer transport from optional systemd/configured UDP sockets
    /// and/or an outbound `MEGAREST_PEER_ENDPOINT`.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        peer_cfg: PeerConfig,
        peer_state: Arc<PeerStateStore>,
        peer_udp_sockets: Vec<UdpSocket>,
        free_bytes_fn: FreeBytesFn,
        replicated_groups_fn: ReplicatedGroupsFn,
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
        let peer_sha256 = peer_cfg
            .cert_sha256
            .ok_or("MEGAREST_PEER_CERT_SHA256 is required when peer transport starts")?;

        let (server_cfg, client_cfg, local_cert) = build_peer_quic_configs(
            cert_path,
            key_path,
            peer_sha256,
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

        let primary_endpoint = if let Some(first) = server_endpoints.first() {
            let mut ep = first.clone();
            ep.set_default_client_config(client_cfg.clone());
            ep
        } else {
            let bind_addr = if peer_cfg
                .endpoint
                .as_deref()
                .is_some_and(|e| e.trim_start().starts_with('['))
            {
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
            let mut ep = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                udp,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| format!("quinn dial-only endpoint: {e}"))?;
            ep.set_default_client_config(client_cfg.clone());
            if let Ok(addr) = ep.local_addr() {
                local_addrs.push(addr);
            }
            ep
        };

        let mut all_endpoints = if server_endpoints.is_empty() {
            vec![primary_endpoint.clone()]
        } else {
            server_endpoints.clone()
        };
        if !all_endpoints.iter().any(|e| {
            e.local_addr().ok() == primary_endpoint.local_addr().ok()
        }) {
            all_endpoints.push(primary_endpoint.clone());
        }

        let meta = peer_state.meta();
        let initial_status = PeerLinkStatus {
            state: PeerConnectionState::Disconnected,
            node_id_hex: hex::encode(meta.node_id),
            cluster_epoch: meta.cluster_epoch,
            standalone_mode: meta.standalone_mode,
            local_addrs: local_addrs.iter().map(ToString::to_string).collect(),
            configured_endpoint: peer_cfg.endpoint.clone(),
            remote_addr: None,
            peer_node_id_hex: None,
            peer_cluster_epoch: None,
            peer_standalone_mode: None,
            local_cert,
            peer_cert: None,
            connected_since_unix: None,
            last_ping_unix: None,
            rtt_ms: None,
            remote_free_bytes: None,
            quic_stats: None,
            quic_rates: None,
            socket_stats: aggregate_socket_stats(&sockets_for_probe),
            last_error: None,
            config_version: meta.config_version,
            config_conflict: meta.config_conflict,
            ui_users_version: meta.ui_users_version,
            ui_users_conflict: meta.ui_users_conflict,
            peer_config_meta: None,
            peer_ui_users_meta: None,
        };

        let (conn_events_tx, _) = watch::channel((0u64, PeerConnectionState::Disconnected));
        let transport = Arc::new(Self {
            peer_cfg,
            peer_state,
            primary_endpoint,
            client_cfg,
            all_endpoints: RwLock::new(all_endpoints),
            socket_probes: RwLock::new(sockets_for_probe),
            local_addrs,
            status: RwLock::new(initial_status),
            active_conn: Mutex::new(None),
            quic_rate_tracker: parking_lot::Mutex::new(None),
            next_conn_id: AtomicU64::new(1),
            next_nonce: AtomicU64::new(1),
            conn_event_gen: AtomicU64::new(0),
            conn_events_tx,
            conn_notify: Notify::new(),
            active_sync_repos: Arc::new(AtomicUsize::new(0)),
            free_bytes_fn,
            replicated_groups_fn,
            rpc_handler,
            cancel,
            tasks: Mutex::new(Vec::new()),
        });

        let mut handles = Vec::new();
        for ep in server_endpoints {
            handles.push(tokio::spawn(Arc::clone(&transport).accept_loop(ep)));
        }
        if transport.peer_cfg.endpoint.is_some() {
            handles.push(tokio::spawn(Arc::clone(&transport).dial_loop()));
        }
        handles.push(tokio::spawn(Arc::clone(&transport).ping_loop()));

        if let Ok(mut guard) = transport.tasks.try_lock() {
            *guard = handles;
        }
        Ok(transport)
    }

    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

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

    pub fn status(&self) -> PeerLinkStatus {
        let meta = self.peer_state.meta();
        let mut st = self.status.read().clone();
        st.cluster_epoch = meta.cluster_epoch;
        st.standalone_mode = meta.standalone_mode;
        st.config_version = meta.config_version;
        st.config_conflict = meta.config_conflict;
        st.ui_users_version = meta.ui_users_version;
        st.ui_users_conflict = meta.ui_users_conflict;
        st.socket_stats = aggregate_socket_stats(&self.socket_probes.read());
        if st.state == PeerConnectionState::Connected
            && let Ok(guard) = self.active_conn.try_lock()
            && let Some(active) = guard.as_ref()
        {
            let qs = PeerQuicStats::from_quinn(&active.conn.stats());
            st.quic_rates = self.sample_quic_stats(active.id, qs);
            st.quic_stats = Some(qs);
        }
        st
    }

    pub fn peer_target_meta(&self, is_ui_users: bool) -> Option<PeerTargetMeta> {
        let st = self.status.read();
        if is_ui_users {
            st.peer_ui_users_meta
        } else {
            st.peer_config_meta
        }
    }

    pub fn peer_node_id(&self) -> Option<[u8; 16]> {
        let st = self.status.read();
        let hex_str = st.peer_node_id_hex.as_deref()?;
        let bytes = hex::decode(hex_str).ok()?;
        bytes.try_into().ok()
    }

    pub fn update_peer_target_meta(&self, is_ui_users: bool, meta: PeerTargetMeta) {
        let mut st = self.status.write();
        if st.state == PeerConnectionState::Connected {
            if is_ui_users {
                st.peer_ui_users_meta = Some(meta);
            } else {
                st.peer_config_meta = Some(meta);
            }
        }
    }

    pub fn is_connected(&self) -> bool {
        self.status.read().state == PeerConnectionState::Connected
    }

    pub fn subscribe_connection_events(&self) -> watch::Receiver<(u64, PeerConnectionState)> {
        self.conn_events_tx.subscribe()
    }

    pub fn active_sync_repos_counter(&self) -> &Arc<AtomicUsize> {
        &self.active_sync_repos
    }

    pub fn peer_state(&self) -> &Arc<PeerStateStore> {
        &self.peer_state
    }

    pub fn peer_config(&self) -> &PeerConfig {
        &self.peer_cfg
    }

    /// Force-closes any active connection and enters `Disconnected` after a local epoch bump.
    pub async fn force_disconnect_for_epoch_change(&self, reason: &[u8]) {
        {
            let mut guard = self.active_conn.lock().await;
            if let Some(active) = guard.take() {
                active.conn.close(2u32.into(), reason);
                active.accept_task.abort();
            }
        }
        {
            let mut st = self.status.write();
            st.state = PeerConnectionState::Disconnected;
            st.remote_addr = None;
            st.connected_since_unix = None;
            st.rtt_ms = None;
            st.peer_cluster_epoch = None;
            st.peer_config_meta = None;
            st.peer_ui_users_meta = None;
            st.quic_stats = None;
            st.quic_rates = None;
            st.last_error = Some("local cluster epoch bumped".to_string());
        }
        let conn_gen = self.conn_event_gen.load(Ordering::Relaxed);
        let _ = self
            .conn_events_tx
            .send_replace((conn_gen, PeerConnectionState::Disconnected));
        self.conn_notify.notify_waiters();
    }

    /// Clears `NeedsRebootstrap` state after adopting peer epoch and wakes `dial_loop` to reconnect.
    pub async fn reset_rebootstrap_state(&self) {
        {
            let mut guard = self.active_conn.lock().await;
            if let Some(active) = guard.take() {
                active.conn.close(0u32.into(), b"rebootstrap");
                active.accept_task.abort();
            }
        }
        {
            let mut st = self.status.write();
            st.state = PeerConnectionState::Disconnected;
            st.remote_addr = None;
            st.connected_since_unix = None;
            st.rtt_ms = None;
            st.peer_cluster_epoch = None;
            st.peer_config_meta = None;
            st.peer_ui_users_meta = None;
            st.quic_stats = None;
            st.quic_rates = None;
            st.last_error = None;
        }
        let conn_gen = self.conn_event_gen.load(Ordering::Relaxed);
        let _ = self
            .conn_events_tx
            .send_replace((conn_gen, PeerConnectionState::Disconnected));
        self.conn_notify.notify_waiters();
    }

    /// Waits up to `timeout` for the peer link to enter `Connected` state.
    pub async fn wait_connected(&self, timeout: Duration) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        if self.is_connected() {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.conn_notify.notified();
            if self.cancel.is_cancelled() {
                return false;
            }
            if self.is_connected() {
                return true;
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return false,
                res = tokio::time::timeout_at(deadline, notified) => {
                    if res.is_err() {
                        return self.is_connected();
                    }
                }
            }
        }
    }

    /// Opens an outbound bidirectional stream over the active peer QUIC connection.
    pub async fn open_bi(&self) -> Result<(quinn::SendStream, quinn::RecvStream), PeerError> {
        let conn = {
            if self.status.read().state == PeerConnectionState::NeedsRebootstrap {
                return Err(PeerError::NeedsRebootstrap);
            }
            let guard = self.active_conn.lock().await;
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

    /// Executes an authenticated `Ping` RPC over the active connection and refreshes RTT status.
    pub async fn ping(&self) -> Result<PingResponse, PeerError> {
        let started = Instant::now();
        let (mut send, mut recv) = self.open_bi().await?;
        let nonce = self.next_nonce.fetch_add(1, Ordering::Relaxed);
        let req = PingRequest {
            sent_unix_ms: unix_now_ms(),
            nonce,
        };
        write_frame_header(&mut send, PeerOp::Ping, &req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;

        let resp: PingResponse = read_typed_frame(&mut recv, PeerOp::Ping).await?;
        let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
        let sampled = self
            .active_conn
            .try_lock()
            .ok()
            .and_then(|guard| {
                guard.as_ref().map(|a| {
                    let qs = PeerQuicStats::from_quinn(&a.conn.stats());
                    let rates = self.sample_quic_stats(a.id, qs);
                    (qs, rates)
                })
            });
        {
            let mut st = self.status.write();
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

    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let active_accept_task = {
            let mut guard = self.active_conn.lock().await;
            if let Some(active) = guard.take() {
                active.conn.close(0u32.into(), b"shutdown");
                Some(active.accept_task)
            } else {
                None
            }
        };
        if let Some(task) = active_accept_task {
            let _ = task.await;
        }
        let endpoints = std::mem::take(&mut *self.all_endpoints.write());
        for ep in endpoints {
            ep.close(0u32.into(), b"shutdown");
        }
        drop(std::mem::take(&mut *self.socket_probes.write()));
        let handles = {
            let mut guard = self.tasks.lock().await;
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.await;
        }
        let mut st = self.status.write();
        st.socket_stats = None;
        if st.state == PeerConnectionState::Connected {
            st.state = PeerConnectionState::Disconnected;
            st.remote_addr = None;
            st.quic_stats = None;
            st.quic_rates = None;
        }
    }

    fn build_hello_req(&self) -> HelloRequest {
        let meta = self.peer_state.meta();
        HelloRequest {
            protocol_version: PROTOCOL_VERSION,
            node_id: meta.node_id,
            cluster_epoch: meta.cluster_epoch,
            standalone_mode: meta.standalone_mode,
            config_version: meta.config_version,
            config_updated_unix: meta.config_updated_unix,
            config_origin_node: meta.config_origin_node,
            config_sha256: meta.config_sha256,
            ui_users_version: meta.ui_users_version,
            ui_users_updated_unix: meta.ui_users_updated_unix,
            ui_users_origin_node: meta.ui_users_origin_node,
            ui_users_sha256: meta.ui_users_sha256,
            replicated_groups: (self.replicated_groups_fn)(),
        }
    }

    fn build_hello_ack(&self, ok: bool, epoch_mismatch: bool, error: Option<String>) -> HelloAck {
        let meta = self.peer_state.meta();
        HelloAck {
            ok,
            epoch_mismatch,
            error,
            protocol_version: PROTOCOL_VERSION,
            node_id: meta.node_id,
            cluster_epoch: meta.cluster_epoch,
            standalone_mode: meta.standalone_mode,
            config_version: meta.config_version,
            config_updated_unix: meta.config_updated_unix,
            config_origin_node: meta.config_origin_node,
            config_sha256: meta.config_sha256,
            ui_users_version: meta.ui_users_version,
            ui_users_updated_unix: meta.ui_users_updated_unix,
            ui_users_origin_node: meta.ui_users_origin_node,
            ui_users_sha256: meta.ui_users_sha256,
            replicated_groups: (self.replicated_groups_fn)(),
        }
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

    async fn dial_loop(self: Arc<Self>) {
        let Some(endpoint_str) = self.peer_cfg.endpoint.clone() else {
            return;
        };
        let mut backoff = Duration::from_secs(1);

        loop {
            if self.cancel.is_cancelled() {
                break;
            }
            let cur_state = self.status.read().state;
            if cur_state == PeerConnectionState::NeedsRebootstrap {
                let local_epoch = self.peer_state.meta().cluster_epoch;
                let peer_epoch = self.status.read().peer_cluster_epoch;
                let is_higher_survivor = peer_epoch.is_some_and(|pe| local_epoch > pe);
                let notified = self.conn_notify.notified();
                if is_higher_survivor {
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        _ = notified => continue,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                    // Allow higher-epoch dialer behind NAT to retry after peer rebootstraps.
                } else {
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        _ = notified => continue,
                    }
                }
            }
            if cur_state == PeerConnectionState::Connected {
                // Wait until disconnected or cancelled before checking again.
                let notified = self.conn_notify.notified();
                if self.is_connected() {
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        _ = notified => {}
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                    continue;
                }
            }

            match self.dial_once(&endpoint_str).await {
                Ok(()) => {
                    backoff = Duration::from_secs(1);
                    // Wait until this connection drops or tie-break settles.
                    let notified = self.conn_notify.notified();
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        _ = notified => {}
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                }
                Err(err) => {
                    tracing::debug!(endpoint = %endpoint_str, error = %err, "peer dial attempt failed");
                    {
                        let mut st = self.status.write();
                        if st.state == PeerConnectionState::Disconnected {
                            st.last_error = Some(err.to_string());
                        }
                    }
                    let jitter_pct: f64 = rand::rng().random_range(0.80..=1.20);
                    let wait = Duration::from_secs_f64(backoff.as_secs_f64() * jitter_pct);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
            }
        }
    }

    async fn dial_once(self: &Arc<Self>, endpoint_str: &str) -> Result<(), PeerError> {
        let mut addrs: Vec<SocketAddr> = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(PeerError::NotConnected),
            res = tokio::net::lookup_host(endpoint_str) => res
                .map_err(|e| PeerError::Handshake(format!("resolve {endpoint_str}: {e}")))?
                .collect(),
        };
        if addrs.is_empty() {
            return Err(PeerError::Handshake(format!(
                "no addresses resolved for {endpoint_str}"
            )));
        }
        let ep_is_v4 = self
            .primary_endpoint
            .local_addr()
            .map(|a| a.is_ipv4())
            .unwrap_or(true);
        addrs.sort_by_key(|a| if a.is_ipv4() == ep_is_v4 { 0 } else { 1 });

        let target = addrs[0];
        let ep = if target.is_ipv4() == ep_is_v4 {
            self.primary_endpoint.clone()
        } else {
            // Bind a matching IPv4/IPv6 ephemeral dial socket when dial-only node hit opposite family.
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
            let mut ep = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                udp,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| PeerError::Handshake(format!("create dial endpoint: {e}")))?;
            ep.set_default_client_config(self.client_cfg.clone());
            self.all_endpoints.write().push(ep.clone());
            ep
        };

        let connecting = ep
            .connect(target, PEER_SNI)
            .map_err(|e| PeerError::Handshake(format!("quinn connect: {e}")))?;
        let conn = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(PeerError::NotConnected),
            res = connecting => res?,
        };
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {
                conn.close(0u32.into(), b"shutdown");
                Err(PeerError::NotConnected)
            }
            res = self.handle_outbound_conn(conn.clone()) => res,
        }
    }

    async fn handle_outbound_conn(self: &Arc<Self>, conn: quinn::Connection) -> Result<(), PeerError> {
        let (mut send, mut recv) = conn.open_bi().await?;
        let _ = send.set_priority(PEER_STREAM_PRIORITY_CONTROL);
        let req = self.build_hello_req();
        write_frame_header(&mut send, PeerOp::Hello, &req).await?;
        send.finish().map_err(|_| PeerError::NotConnected)?;

        let ack: HelloAck = read_typed_frame(&mut recv, PeerOp::Hello).await?;
        if ack.epoch_mismatch || !ack.ok {
            if ack.epoch_mismatch {
                self.mark_needs_rebootstrap(
                    ack.error
                        .unwrap_or_else(|| "cluster epoch mismatch".to_string()),
                    ack.cluster_epoch,
                );
                conn.close(2u32.into(), b"epoch mismatch");
                return Err(PeerError::NeedsRebootstrap);
            }
            let msg = ack.error.unwrap_or_else(|| "hello rejected".to_string());
            conn.close(3u32.into(), msg.as_bytes());
            return Err(PeerError::Handshake(msg));
        }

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
            conn,
            ConnDirection::Outbound,
            ack.node_id,
            ack.cluster_epoch,
            ack.standalone_mode,
            peer_config_meta,
            peer_ui_users_meta,
        )
        .await;
        Ok(())
    }

    async fn handle_inbound_conn(self: &Arc<Self>, conn: quinn::Connection) -> Result<(), PeerError> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let _ = send.set_priority(PEER_STREAM_PRIORITY_CONTROL);
        let req: HelloRequest = read_typed_frame(&mut recv, PeerOp::Hello).await?;
        let local_meta = self.peer_state.meta();

        if req.protocol_version != PROTOCOL_VERSION {
            let ack = self.build_hello_ack(
                false,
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

        if req.cluster_epoch != local_meta.cluster_epoch {
            let reason = format!(
                "cluster epoch mismatch: local={} peer={}",
                local_meta.cluster_epoch, req.cluster_epoch
            );
            self.mark_needs_rebootstrap(reason.clone(), req.cluster_epoch);
            let ack = self.build_hello_ack(false, true, Some(reason.clone()));
            let _ = write_frame_header(&mut send, PeerOp::Hello, &ack).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
            conn.close(2u32.into(), b"epoch mismatch");
            return Err(PeerError::NeedsRebootstrap);
        }

        let ack = self.build_hello_ack(true, false, None);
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
            conn,
            ConnDirection::Inbound,
            req.node_id,
            req.cluster_epoch,
            req.standalone_mode,
            peer_config_meta,
            peer_ui_users_meta,
        )
        .await;
        Ok(())
    }

    fn mark_needs_rebootstrap(&self, reason: String, peer_epoch: u64) {
        {
            let mut st = self.status.write();
            st.state = PeerConnectionState::NeedsRebootstrap;
            st.peer_cluster_epoch = Some(peer_epoch);
            st.peer_config_meta = None;
            st.peer_ui_users_meta = None;
            st.last_error = Some(reason);
        }
        let conn_gen = self.conn_event_gen.load(Ordering::Relaxed);
        let _ = self
            .conn_events_tx
            .send_replace((conn_gen, PeerConnectionState::NeedsRebootstrap));
        self.conn_notify.notify_waiters();
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_connection(
        self: &Arc<Self>,
        conn: quinn::Connection,
        dir: ConnDirection,
        peer_node_id: [u8; 16],
        peer_cluster_epoch: u64,
        peer_standalone_mode: bool,
        peer_config_meta: PeerTargetMeta,
        peer_ui_users_meta: PeerTargetMeta,
    ) {
        let local_node_id = self.peer_state.meta().node_id;
        let peer_cert = extract_peer_cert_info(&conn);

        let mut guard = self.active_conn.lock().await;
        if self.cancel.is_cancelled() {
            conn.close(0u32.into(), b"shutdown");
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
        let me = Arc::clone(self);
        let conn_clone = conn.clone();
        let accept_task = tokio::spawn(async move {
            me.connection_accept_loop(id, conn_clone).await;
        });

        let remote_addr = conn.remote_address();
        *guard = Some(ActiveConn {
            id,
            conn,
            dir,
            peer_node_id,
            accept_task,
        });
        drop(guard);

        {
            let mut st = self.status.write();
            st.state = PeerConnectionState::Connected;
            st.remote_addr = Some(remote_addr.to_string());
            st.peer_node_id_hex = Some(hex::encode(peer_node_id));
            st.peer_cluster_epoch = Some(peer_cluster_epoch);
            st.peer_standalone_mode = Some(peer_standalone_mode);
            st.peer_cert = peer_cert;
            st.peer_config_meta = Some(peer_config_meta);
            st.peer_ui_users_meta = Some(peer_ui_users_meta);
            st.connected_since_unix = Some(unix_now_secs());
            st.last_error = None;
        }
        let conn_gen = self.conn_event_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self
            .conn_events_tx
            .send_replace((conn_gen, PeerConnectionState::Connected));
        self.conn_notify.notify_waiters();

        // Populate initial RTT & remote free_bytes right away.
        let me_ping = Arc::clone(self);
        tokio::spawn(async move {
            let _ = me_ping.ping().await;
        });
    }

    async fn connection_accept_loop(self: Arc<Self>, conn_id: u64, conn: quinn::Connection) {
        let mut stream_tasks = JoinSet::new();
        loop {
            while stream_tasks.try_join_next().is_some() {}
            let stream_res = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                bi = conn.accept_bi() => bi,
            };
            match stream_res {
                Ok((send, recv)) => {
                    let me = Arc::clone(&self);
                    stream_tasks.spawn(async move {
                        me.dispatch_stream(send, recv).await;
                    });
                }
                Err(_) => break,
            }
        }
        stream_tasks.abort_all();
        while stream_tasks.join_next().await.is_some() {}

        let mut cleared = false;
        {
            let mut guard = self.active_conn.lock().await;
            if guard.as_ref().is_some_and(|a| a.id == conn_id) {
                guard.take();
                cleared = true;
            }
        }
        if cleared {
            let mut st = self.status.write();
            if st.state == PeerConnectionState::Connected {
                st.state = PeerConnectionState::Disconnected;
                st.remote_addr = None;
                st.connected_since_unix = None;
                st.rtt_ms = None;
                st.peer_config_meta = None;
                st.peer_ui_users_meta = None;
                st.quic_stats = None;
                st.quic_rates = None;
            }
            let conn_gen = self.conn_event_gen.load(Ordering::Relaxed);
            let _ = self
                .conn_events_tx
                .send_replace((conn_gen, PeerConnectionState::Disconnected));
            self.conn_notify.notify_waiters();
        }
    }

    async fn dispatch_stream(
        &self,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let (op, header_json) = match read_frame_header(&mut recv).await {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(error = %err, "malformed peer stream header");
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
                active_sync_repos: self.active_sync_repos.load(Ordering::Relaxed),
            };
            let _ = write_frame_header(&mut send, PeerOp::Ping, &resp).await;
            let _ = send.finish();
            return;
        }

        self.rpc_handler
            .handle_stream(op, header_json, send, recv)
            .await;
    }

    async fn ping_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = interval.tick() => {
                    if self.is_connected() {
                        tokio::select! {
                            biased;
                            _ = self.cancel.cancelled() => break,
                            res = self.ping() => {
                                if let Err(err) = res {
                                    tracing::debug!(error = %err, "periodic peer ping failed");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn extract_peer_cert_info(conn: &quinn::Connection) -> Option<TlsCertInfo> {
    let any = conn.peer_identity()?;
    let certs = any.downcast_ref::<Vec<rustls::pki_types::CertificateDer<'static>>>()?;
    let leaf = certs.first()?;
    parse_x509_leaf(leaf.as_ref(), certs.len()).ok()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
impl PeerTransport {
    async fn active_direction(&self) -> Option<ConnDirection> {
        self.active_conn.lock().await.as_ref().map(|a| a.dir)
    }

    async fn active_peer_node_id(&self) -> Option<[u8; 16]> {
        self.active_conn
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
        _dir: TempDir,
    }

    fn make_node_certs(dir: &Path, alg: PeerKeyAlg, cn: &str) -> (String, String, [u8; 32]) {
        let generated = generate_self_signed_peer_cert(alg, cn, 365).unwrap();
        let (cert_p, key_p) = write_peer_cert_files(dir, &generated, true).unwrap();
        let sha: [u8; 32] = crate::storage::parse_hex_sha256(&generated.sha256_hex).unwrap();
        (
            cert_p.display().to_string(),
            key_p.display().to_string(),
            sha,
        )
    }

    fn start_test_node(
        alg: PeerKeyAlg,
        node_name: &str,
        listen: bool,
        endpoint: Option<String>,
        override_node_id: Option<[u8; 16]>,
        peer_sha: [u8; 32],
        cert_dir: &Path,
    ) -> TestNode {
        let dir = TempDir::new().unwrap();
        let pool_dir = dir.path().join("pool");
        std::fs::create_dir_all(&pool_dir).unwrap();
        let store = Arc::new(PeerStateStore::init_on_base_path(&pool_dir).unwrap());
        if let Some(id) = override_node_id {
            store
                .update_meta(|m| {
                    m.node_id = id;
                    Ok(())
                })
                .unwrap();
        }
        let cert_path = cert_dir.join("peer.crt");
        let key_path = cert_dir.join("peer.key");
        let _ = (alg, node_name);

        let udp_sockets = if listen {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_nonblocking(true).unwrap();
            vec![udp]
        } else {
            Vec::new()
        };

        let cfg = PeerConfig {
            enabled: true,
            listen_quic: Vec::new(),
            endpoint,
            tls_cert_file: Some(cert_path),
            tls_key_file: Some(key_path),
            cert_sha256: Some(peer_sha),
            ..PeerConfig::default()
        };

        let transport = PeerTransport::start(
            cfg,
            Arc::clone(&store),
            udp_sockets,
            Arc::new(|| 123_456_789),
            Arc::new(|| vec!["alice".to_string()]),
            Arc::new(DefaultPeerRpcHandler),
            CancellationToken::new(),
        )
        .unwrap();

        TestNode {
            transport,
            peer_state: store,
            _dir: dir,
        }
    }

    #[tokio::test]
    async fn bidirectional_mldsa65_and_mldsa87_handshakes_and_symmetric_ping() {
        for alg in [PeerKeyAlg::MlDsa65, PeerKeyAlg::MlDsa87] {
            let cert_dir_a = TempDir::new().unwrap();
            let cert_dir_b = TempDir::new().unwrap();
            let (_, _, sha_a) = make_node_certs(cert_dir_a.path(), alg, "node-a");
            let (_, _, sha_b) = make_node_certs(cert_dir_b.path(), alg, "node-b");

            // Listener-only server ("colo")
            let listener = start_test_node(alg, "colo", true, None, None, sha_a, cert_dir_b.path());
            let listen_addr = listener.transport.local_addrs()[0].to_string();

            // Dial-only NAT node ("home")
            let dialer = start_test_node(
                alg,
                "home",
                false,
                Some(listen_addr),
                None,
                sha_b,
                cert_dir_a.path(),
            );

            assert!(dialer.transport.wait_connected(Duration::from_secs(5)).await);
            assert!(listener.transport.wait_connected(Duration::from_secs(5)).await);

            // Dialer -> Listener RPC over connection
            let p1 = dialer.transport.ping().await.unwrap();
            assert_eq!(p1.free_bytes, 123_456_789);

            // Listener -> Dialer reverse RPC over the SAME connection (NAT traversal)
            let p2 = listener.transport.ping().await.unwrap();
            assert_eq!(p2.free_bytes, 123_456_789);

            let st_d = dialer.transport.status();
            assert_eq!(st_d.state, PeerConnectionState::Connected);
            assert_eq!(st_d.local_cert.sig_alg, alg.display_name());
            assert_eq!(
                st_d.peer_cert.as_ref().unwrap().sig_alg,
                alg.display_name()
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
    async fn wrong_pin_rejected_at_mtls_handshake() {
        let cert_dir_a = TempDir::new().unwrap();
        let cert_dir_b = TempDir::new().unwrap();
        let cert_dir_rogue = TempDir::new().unwrap();
        let (_, _, sha_a) = make_node_certs(cert_dir_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let (_, _, _) = make_node_certs(cert_dir_b.path(), PeerKeyAlg::MlDsa65, "node-b");
        let (_, _, wrong_sha) =
            make_node_certs(cert_dir_rogue.path(), PeerKeyAlg::MlDsa65, "rogue");

        let listener = start_test_node(
            PeerKeyAlg::MlDsa65,
            "colo",
            true,
            None,
            None,
            sha_a,
            cert_dir_b.path(),
        );
        let listen_addr = listener.transport.local_addrs()[0].to_string();

        // Dialer expects `wrong_sha`, so Node B's cert fails mTLS verification immediately.
        let dialer = start_test_node(
            PeerKeyAlg::MlDsa65,
            "home",
            false,
            Some(listen_addr),
            None,
            wrong_sha,
            cert_dir_a.path(),
        );

        assert!(!dialer.transport.wait_connected(Duration::from_millis(600)).await);
        assert!(!listener.transport.is_connected());

        dialer.transport.shutdown().await;
        listener.transport.shutdown().await;
    }

    #[tokio::test]
    async fn dual_dial_tie_breaking_keeps_higher_node_id_outbound_and_closes_duplicate() {
        let cert_dir_a = TempDir::new().unwrap();
        let cert_dir_b = TempDir::new().unwrap();
        let (_, _, sha_a) = make_node_certs(cert_dir_a.path(), PeerKeyAlg::MlDsa65, "low");
        let (_, _, sha_b) = make_node_certs(cert_dir_b.path(), PeerKeyAlg::MlDsa65, "high");

        let id_low = [0x11u8; 16];
        let id_high = [0x99u8; 16];

        // Bind both UDP sockets up front so both nodes can dial each other simultaneously.
        let udp_low = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_low.set_nonblocking(true).unwrap();
        let addr_low = udp_low.local_addr().unwrap().to_string();

        let udp_high = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_high.set_nonblocking(true).unwrap();
        let addr_high = udp_high.local_addr().unwrap().to_string();

        let pool_low = TempDir::new().unwrap();
        let store_low = Arc::new(PeerStateStore::init_on_base_path(pool_low.path()).unwrap());
        store_low
            .update_meta(|m| {
                m.node_id = id_low;
                Ok(())
            })
            .unwrap();

        let pool_high = TempDir::new().unwrap();
        let store_high = Arc::new(PeerStateStore::init_on_base_path(pool_high.path()).unwrap());
        store_high
            .update_meta(|m| {
                m.node_id = id_high;
                Ok(())
            })
            .unwrap();

        let cancel_low = CancellationToken::new();
        let cancel_high = CancellationToken::new();

        let low = PeerTransport::start(
            PeerConfig {
                enabled: true,
                endpoint: Some(addr_high),
                tls_cert_file: Some(cert_dir_a.path().join("peer.crt")),
                tls_key_file: Some(cert_dir_a.path().join("peer.key")),
                cert_sha256: Some(sha_b),
                ..PeerConfig::default()
            },
            store_low,
            vec![udp_low],
            Arc::new(|| 1),
            Arc::new(Vec::new),
            Arc::new(DefaultPeerRpcHandler),
            cancel_low,
        )
        .unwrap();

        let high = PeerTransport::start(
            PeerConfig {
                enabled: true,
                endpoint: Some(addr_low),
                tls_cert_file: Some(cert_dir_b.path().join("peer.crt")),
                tls_key_file: Some(cert_dir_b.path().join("peer.key")),
                cert_sha256: Some(sha_a),
                ..PeerConfig::default()
            },
            store_high,
            vec![udp_high],
            Arc::new(|| 2),
            Arc::new(Vec::new),
            Arc::new(DefaultPeerRpcHandler),
            cancel_high,
        )
        .unwrap();

        assert!(low.wait_connected(Duration::from_secs(5)).await);
        assert!(high.wait_connected(Duration::from_secs(5)).await);

        // Give dual-dial tie-break a brief moment to settle if both arrived within microseconds.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(low.active_peer_node_id().await, Some(id_high));
        assert_eq!(high.active_peer_node_id().await, Some(id_low));
        assert_eq!(high.active_direction().await, Some(ConnDirection::Outbound));
        assert_eq!(low.active_direction().await, Some(ConnDirection::Inbound));

        assert_eq!(low.ping().await.unwrap().free_bytes, 2);
        assert_eq!(high.ping().await.unwrap().free_bytes, 1);

        low.shutdown().await;
        high.shutdown().await;
    }

    #[tokio::test]
    async fn epoch_mismatch_sets_needs_rebootstrap_on_both_nodes() {
        let cert_dir_a = TempDir::new().unwrap();
        let cert_dir_b = TempDir::new().unwrap();
        let (_, _, sha_a) = make_node_certs(cert_dir_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let (_, _, sha_b) = make_node_certs(cert_dir_b.path(), PeerKeyAlg::MlDsa65, "node-b");

        let listener =
            start_test_node(PeerKeyAlg::MlDsa65, "colo", true, None, None, sha_a, cert_dir_b.path());
        listener.peer_state.bump_epoch_standalone().unwrap(); // epoch = 2
        let listen_addr = listener.transport.local_addrs()[0].to_string();

        let dialer = start_test_node(
            PeerKeyAlg::MlDsa65,
            "home",
            false,
            Some(listen_addr),
            None,
            sha_b,
            cert_dir_a.path(),
        ); // epoch = 1

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while dialer.transport.status().state != PeerConnectionState::NeedsRebootstrap
            || listener.transport.status().state != PeerConnectionState::NeedsRebootstrap
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for NeedsRebootstrap: dialer={:?} listener={:?}",
                dialer.transport.status().state,
                listener.transport.status().state
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            dialer.transport.status().state,
            PeerConnectionState::NeedsRebootstrap
        );
        assert_eq!(
            listener.transport.status().state,
            PeerConnectionState::NeedsRebootstrap
        );

        dialer.transport.shutdown().await;
        listener.transport.shutdown().await;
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

    #[derive(Default)]
    struct PriorityRecordingRpcHandler {
        recorded: Arc<parking_lot::Mutex<Vec<(PeerOp, i32)>>>,
    }

    impl PeerRpcHandler for PriorityRecordingRpcHandler {
        fn handle_stream<'a>(
            &'a self,
            op: PeerOp,
            _header_json: Vec<u8>,
            mut send: quinn::SendStream,
            _recv: quinn::RecvStream,
        ) -> RpcBoxFuture<'a> {
            Box::pin(async move {
                self.recorded
                    .lock()
                    .push((op, send.priority().unwrap_or_default()));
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
    async fn control_rpcs_get_higher_stream_priority_than_fetch_blob() {
        use super::super::wire::{FetchBlobRequest, ListReposRequest};

        let cert_dir_a = TempDir::new().unwrap();
        let cert_dir_b = TempDir::new().unwrap();
        let (_, _, sha_a) = make_node_certs(cert_dir_a.path(), PeerKeyAlg::MlDsa65, "node-a");
        let (_, _, sha_b) = make_node_certs(cert_dir_b.path(), PeerKeyAlg::MlDsa65, "node-b");

        let listener_dir = TempDir::new().unwrap();
        let listener_pool = listener_dir.path().join("pool");
        std::fs::create_dir_all(&listener_pool).unwrap();
        let listener_store = Arc::new(PeerStateStore::init_on_base_path(&listener_pool).unwrap());
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let recorded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let handler = Arc::new(PriorityRecordingRpcHandler {
            recorded: Arc::clone(&recorded),
        });
        let listener = PeerTransport::start(
            PeerConfig {
                enabled: true,
                tls_cert_file: Some(cert_dir_b.path().join("peer.crt")),
                tls_key_file: Some(cert_dir_b.path().join("peer.key")),
                cert_sha256: Some(sha_a),
                ..PeerConfig::default()
            },
            listener_store,
            vec![udp],
            Arc::new(|| 123_456_789),
            Arc::new(|| vec!["alice".to_string()]),
            handler,
            CancellationToken::new(),
        )
        .unwrap();
        let listen_addr = listener.local_addrs()[0].to_string();

        let dialer = start_test_node(
            PeerKeyAlg::MlDsa65,
            "dialer",
            false,
            Some(listen_addr),
            None,
            sha_b,
            cert_dir_a.path(),
        );
        assert!(dialer.transport.wait_connected(Duration::from_secs(5)).await);
        assert!(listener.wait_connected(Duration::from_secs(5)).await);

        // Initiator streams get control priority.
        let (mut send, mut recv) = dialer.transport.open_bi().await.unwrap();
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
        let (mut send, mut recv) = dialer.transport.open_bi().await.unwrap();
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
                (PeerOp::ListRepos, PEER_STREAM_PRIORITY_CONTROL),
                (PeerOp::FetchBlob, PEER_STREAM_PRIORITY_BULK),
            ]
        );

        dialer.transport.shutdown().await;
        listener.shutdown().await;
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
}
