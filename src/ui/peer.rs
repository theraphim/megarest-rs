//! Admin UI Tab 6 (`/peer`) — Multi-peer cluster status, Group x Peer matrix,
//! read-only `peers.toml` view, SSE updates, targeted resync, per-group break-glass
//! fencing, unfence / exit-standalone, rebootstrap, and conflict resolution.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use askama::Template;
use bytes::Bytes;
use http::header::HeaderMap;
use http::{Method, Request, Response, StatusCode};
use serde::Serialize;

use crate::auth::{EffectiveBackend, GroupLocalRole};
use crate::config::human_bytes;
use crate::http::handlers::{AppState, MegaBody};
use crate::http::telemetry::{ListenerPolicy, PeerInfo};
use crate::peer::config::{PeerGroupRole, RedactedPeersConfig, validate_node_or_peer_name};
use crate::peer::replicator::{ReconcileReport, RepoReplicationMetrics};
use crate::peer::{
    PeerConnectionState, PeerPipelineStats, PeerQuicRates, PeerQuicStats, PeerSocketStats,
};
use crate::storage::peer_state::{PeerRepoCursor, RepoSyncState};
use crate::storage::{ObjectRepo, unix_now_secs, validate_repo_or_group_name};
use crate::telemetry::{self, ProcessResourceStats};

use super::auth::{SessionUser, encode_query_value, is_htmx_request};
use super::flash::FlashStore;
use super::handlers::{
    LayoutData, UiHandlerRef, build_layout, error_response, fmt_unix_or_dash, form_confirm,
    form_first, json_response, method_not_allowed, parse_form_urlencoded, redirect_see_other,
    render_template,
};
use super::proxy::ProxyMeta;
use super::sse::stream_html_sse;

pub const CONFIRM_CLEAR_CONFLICT: &str = "CLEAR CONFLICT";
pub const CONFIRM_BREAK_GLASS: &str = "ENABLE STANDALONE MODE";
pub const CONFIRM_REBOOTSTRAP: &str = "REBOOTSTRAP FROM PEER";

#[derive(Debug, Clone, Serialize)]
pub struct PeerCertExpiryView {
    pub subject: String,
    pub expires: String,
    pub days_remaining: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerSummaryView {
    pub name: String,
    pub node_id: Option<String>,
    pub endpoint: Option<String>,
    pub state: String,
    pub sync_config: String,
    pub rtt_ms: Option<f64>,
    pub rtt_human: String,
    pub remote_addr: Option<String>,
    pub remote_free_bytes: Option<u64>,
    pub remote_free_human: String,
    pub connected_since_rfc3339: String,
    pub last_ping_rfc3339: String,
    pub quic_stats: Option<PeerQuicStats>,
    pub quic_rates: Option<PeerQuicRates>,
    pub socket_stats: Option<PeerSocketStats>,
    pub cert_expiry: Option<PeerCertExpiryView>,
    pub config_version: Option<u64>,
    pub config_conflict: bool,
    pub ui_users_version: Option<u64>,
    pub ui_users_conflict: bool,
    pub last_error: Option<String>,
    pub last_push_unix: Option<u64>,
    pub last_push_rfc3339: String,
    pub pipeline_stats: PeerPipelineStats,
    #[serde(skip)]
    pub endpoint_display: String,
    #[serde(skip)]
    pub node_id_display: String,
    #[serde(skip)]
    pub quic_cwnd_human: String,
    #[serde(skip)]
    pub quic_rtt_human: String,
    #[serde(skip)]
    pub quic_min_rtt_human: String,
    #[serde(skip)]
    pub quic_tx_mbps_human: String,
    #[serde(skip)]
    pub quic_rx_mbps_human: String,
    #[serde(skip)]
    pub quic_loss_pct_human: String,
    #[serde(skip)]
    pub quic_cong_rate_human: String,
    #[serde(skip)]
    pub quic_gso_ratio_human: String,
    #[serde(skip)]
    pub quic_ack_ratio_human: String,
    #[serde(skip)]
    pub quic_lost_bytes_human: String,
    #[serde(skip)]
    pub quic_udp_bytes_human: String,
    #[serde(skip)]
    pub socket_buf_human: String,
    #[serde(skip)]
    pub socket_queued_human: String,
    #[serde(skip)]
    pub pipeline_out_summary: String,
    #[serde(skip)]
    pub pipeline_in_summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupPeerAssignmentView {
    pub peer_name: String,
    pub role: String,
    pub remote_group: String,
    pub ignore_deletes: bool,
    pub connected: bool,
    pub fenced: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupMatrixRowView {
    pub group: String,
    pub local_role: String,
    pub group_epoch: u64,
    pub standalone_mode: bool,
    pub needs_rebootstrap: bool,
    pub fenced_peers: Vec<String>,
    pub assignments: Vec<GroupPeerAssignmentView>,
    #[serde(skip)]
    pub detail_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerRepoLagRow {
    pub peer_name: String,
    pub group: String,
    pub repo: String,
    pub peer_pulled_seq: u64,
    pub peer_acked_seq: u64,
    pub peer_known_max_local_seq: u64,
    pub lag_seqs: u64,
    pub unsynced_bytes: u64,
    pub state: String,
    pub replication_lag_human: String,
    pub last_sync_unix: u64,
    pub last_sync_rfc3339: String,
    pub last_full_reconcile_unix: u64,
    pub last_full_reconcile_rfc3339: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip)]
    pub detail_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerView {
    pub node_name: String,
    pub node_id: String,
    pub peer_enabled: bool,
    pub config_read_only: bool,
    pub peers_config_redacted: Option<RedactedPeersConfig>,
    pub peers: Vec<PeerSummaryView>,
    pub groups: Vec<GroupMatrixRowView>,
    pub repos: Vec<PeerRepoLagRow>,
    pub config_version: u64,
    pub config_conflict: bool,
    pub ui_users_version: u64,
    pub ui_users_conflict: bool,
    pub process_resources: ProcessResourceStats,
    #[serde(skip)]
    pub process_cpu_human: String,
    #[serde(skip)]
    pub process_rss_human: String,
    #[serde(skip)]
    pub local_addrs: Vec<String>,
    #[serde(skip)]
    pub local_cert_subject: String,
    #[serde(skip)]
    pub local_cert_expires: String,
    #[serde(skip)]
    pub total_lag_seqs: u64,
    #[serde(skip)]
    pub total_unsynced_bytes: u64,
    #[serde(skip)]
    pub total_lag_human: String,
    #[serde(skip)]
    pub active_sync_repos: usize,
    #[serde(skip)]
    pub connected_peers_count: usize,
    #[serde(skip)]
    pub resync_action: String,
    #[serde(skip)]
    pub unfence_action: String,
    #[serde(skip)]
    pub exit_standalone_action: String,
}

#[derive(Template)]
#[template(path = "peer.html")]
struct PeerTemplate {
    layout: LayoutData,
    data: PeerView,
}

#[derive(Template)]
#[template(path = "peer_body.html")]
struct PeerBodyTemplate {
    data: PeerView,
}

fn sync_state_str(st: RepoSyncState) -> &'static str {
    match st {
        RepoSyncState::Synced => "synced",
        RepoSyncState::CatchingUp => "catching_up",
        RepoSyncState::Bootstrapping => "bootstrapping",
        RepoSyncState::NeedsRebootstrap => "needs_rebootstrap",
    }
}

fn conn_state_str(st: PeerConnectionState) -> &'static str {
    match st {
        PeerConnectionState::Disconnected => "disconnected",
        PeerConnectionState::Connected => "connected",
        PeerConnectionState::NeedsRebootstrap => "needs_rebootstrap",
    }
}

fn fmt_mbps(bytes_per_sec: f64) -> String {
    format!("{:.1} Mbps", (bytes_per_sec * 8.0) / 1_000_000.0)
}

fn fmt_process_cpu(p: &ProcessResourceStats) -> String {
    format!(
        "{:.1}% (user {:.1}%, sys {:.1}%) | tot {:.1}s / {:.1}s",
        p.cpu_user_pct + p.cpu_sys_pct,
        p.cpu_user_pct,
        p.cpu_sys_pct,
        p.cpu_user_secs,
        p.cpu_sys_secs
    )
}

fn fmt_pipeline_out(p: &PeerPipelineStats) -> String {
    let avg_blob = p
        .out_bytes
        .checked_div(p.out_blobs)
        .map(human_bytes)
        .unwrap_or_else(|| "-".to_string());
    let avg_chunk = p
        .out_bytes
        .checked_div(p.out_chunks)
        .map(human_bytes)
        .unwrap_or_else(|| "-".to_string());
    format!(
        "{} active | {} blobs ({}, avg {}) | {} chunks (avg {}) | open {:.1}ms disk {:.1}ms quic {:.1}ms fin {:.1}ms",
        p.out_in_flight,
        p.out_blobs,
        human_bytes(p.out_bytes),
        avg_blob,
        p.out_chunks,
        avg_chunk,
        p.out_open_index_us as f64 / 1000.0,
        p.out_disk_read_us as f64 / 1000.0,
        p.out_quic_write_us as f64 / 1000.0,
        p.out_finish_us as f64 / 1000.0,
    )
}

fn fmt_pipeline_in(p: &PeerPipelineStats) -> String {
    let avg_blob = p
        .in_bytes
        .checked_div(p.in_blobs)
        .map(human_bytes)
        .unwrap_or_else(|| "-".to_string());
    let avg_chunk = p
        .in_bytes
        .checked_div(p.in_read_chunks)
        .map(human_bytes)
        .unwrap_or_else(|| "-".to_string());
    format!(
        "{} active | {} blobs ({}, avg {}) | {} read_chunks (avg {}) | hdr {:.1}ms quic {:.1}ms stage {:.1}ms commit {:.1}ms",
        p.in_in_flight,
        p.in_blobs,
        human_bytes(p.in_bytes),
        avg_blob,
        p.in_read_chunks,
        avg_chunk,
        p.in_rpc_header_us as f64 / 1000.0,
        p.in_quic_read_us as f64 / 1000.0,
        p.in_stage_write_us as f64 / 1000.0,
        p.in_commit_us as f64 / 1000.0,
    )
}

pub fn build_peer_view(state: &AppState, proxy: &ProxyMeta) -> PeerView {
    let resync_action = proxy.prefixed("/peer/resync");
    let unfence_action = proxy.prefixed("/peer/unfence");
    let exit_standalone_action = proxy.prefixed("/peer/exit-standalone");
    let process_resources = telemetry::sample_process_resources();
    let process_cpu_human = fmt_process_cpu(&process_resources);
    let process_rss_human = human_bytes(process_resources.rss_bytes);
    let config_read_only = state.config_store().is_read_only();

    let Some(ref repl) = state.peer_replicator else {
        let node_name = state
            .config_store()
            .validator()
            .local_node_name
            .clone()
            .unwrap_or_default();
        return PeerView {
            node_name,
            node_id: "-".to_string(),
            peer_enabled: false,
            config_read_only,
            peers_config_redacted: None,
            peers: Vec::new(),
            groups: Vec::new(),
            repos: Vec::new(),
            config_version: 0,
            config_conflict: false,
            ui_users_version: 0,
            ui_users_conflict: false,
            process_resources,
            process_cpu_human,
            process_rss_human,
            local_addrs: Vec::new(),
            local_cert_subject: "-".to_string(),
            local_cert_expires: "-".to_string(),
            total_lag_seqs: 0,
            total_unsynced_bytes: 0,
            total_lag_human: human_bytes(0),
            active_sync_repos: 0,
            connected_peers_count: 0,
            resync_action,
            unfence_action,
            exit_standalone_action,
        };
    };

    let node_meta = repl.peer_state().node_meta();
    let peers_cfg_guard = repl.peers_config().load();
    let peers_cfg_ref = (**peers_cfg_guard).as_ref();
    let node_name = peers_cfg_ref
        .map(|c| c.node_name.clone())
        .or_else(|| state.config_store().validator().local_node_name.clone())
        .unwrap_or_default();
    let peers_config_redacted = peers_cfg_ref.map(|c| c.redacted_summary());

    let transport = repl.transport();
    let pipeline_stage = repl.pipeline_stage_snapshot();
    let now_epoch_i64 = unix_now_secs() as i64;

    let mut id_to_name: HashMap<[u8; 16], String> = HashMap::new();
    for (name, id) in repl.peer_state().list_peer_identities().unwrap_or_default() {
        id_to_name.insert(id, name);
    }
    if let Some(ref t) = transport {
        for name in t.peer_names() {
            if let Some(id) = t.peer_node_id(&name) {
                id_to_name.insert(id, name);
            }
        }
    }

    let (local_addrs, local_cert_subject, local_cert_expires, active_sync_repos) =
        if let Some(ref t) = transport {
            let c = t.local_cert_info();
            let addrs = t.local_addrs().iter().map(ToString::to_string).collect();
            let active = t
                .peer_names()
                .into_iter()
                .filter_map(|p| t.active_sync_repos_counter(&p))
                .map(|ctr| ctr.load(Ordering::Relaxed))
                .sum::<usize>();
            (
                addrs,
                c.subject.clone(),
                c.not_after_rfc3339.clone(),
                active,
            )
        } else {
            (Vec::new(), "-".to_string(), "-".to_string(), 0)
        };

    let mut peers = Vec::new();
    if let Some(ref t) = transport {
        for link in t.all_statuses() {
            let peer_name = link.peer_name;
            let cached_node_id = t
                .peer_node_id(&peer_name)
                .or_else(|| repl.peer_state().peer_node_id_by_name(&peer_name).ok().flatten());
            let node_id = link
                .peer_node_id_hex
                .clone()
                .or_else(|| cached_node_id.map(hex::encode));
            let node_id_display = node_id.clone().unwrap_or_else(|| "-".to_string());
            let endpoint_display = link
                .configured_endpoint
                .clone()
                .unwrap_or_else(|| "inbound-only".to_string());
            let last_push_unix = cached_node_id
                .and_then(|id| repl.peer_state().get_peer_config_sync(id).ok().flatten())
                .map(|s| s.last_push_unix)
                .filter(|&ts| ts > 0);
            let pipeline_stats = pipeline_stage
                .by_peer
                .get(&peer_name)
                .copied()
                .unwrap_or_default();
            let cert_expiry = link.peer_cert.as_ref().map(|c| PeerCertExpiryView {
                subject: c.subject.clone(),
                expires: c.not_after_rfc3339.clone(),
                days_remaining: (c.not_after_epoch - now_epoch_i64).div_euclid(86_400),
            });
            let socket_buf_human = link
                .socket_stats
                .map(|s| {
                    format!(
                        "rcv {} / snd {}",
                        human_bytes(s.rcvbuf_bytes),
                        human_bytes(s.sndbuf_bytes)
                    )
                })
                .unwrap_or_else(|| "-".to_string());
            let socket_queued_human = link
                .socket_stats
                .map(|s| {
                    format!(
                        "rmem {} / wmem {}",
                        human_bytes(s.rmem_alloc_bytes),
                        human_bytes(s.wmem_alloc_bytes)
                    )
                })
                .unwrap_or_else(|| "-".to_string());

            let sync_enabled = link.sync_config != "none";
            peers.push(PeerSummaryView {
                name: peer_name,
                node_id,
                endpoint: link.configured_endpoint,
                endpoint_display,
                node_id_display,
                state: conn_state_str(link.state).to_string(),
                sync_config: link.sync_config,
                rtt_ms: link.rtt_ms,
                rtt_human: link
                    .rtt_ms
                    .map(|v| format!("{v:.1} ms"))
                    .unwrap_or_else(|| "-".to_string()),
                remote_addr: link.remote_addr,
                remote_free_bytes: link.remote_free_bytes,
                remote_free_human: link
                    .remote_free_bytes
                    .map(human_bytes)
                    .unwrap_or_else(|| "-".to_string()),
                connected_since_rfc3339: fmt_unix_or_dash(link.connected_since_unix.unwrap_or(0)),
                last_ping_rfc3339: fmt_unix_or_dash(link.last_ping_unix.unwrap_or(0)),
                quic_cwnd_human: link
                    .quic_stats
                    .map(|q| human_bytes(q.cwnd_bytes))
                    .unwrap_or_else(|| "-".to_string()),
                quic_rtt_human: link
                    .quic_stats
                    .map(|q| format!("{:.1} ms", q.rtt_ms))
                    .unwrap_or_else(|| "-".to_string()),
                quic_min_rtt_human: link
                    .quic_stats
                    .map(|q| format!("{:.1} ms", q.min_rtt_ms))
                    .unwrap_or_else(|| "-".to_string()),
                quic_tx_mbps_human: link
                    .quic_rates
                    .map(|r| fmt_mbps(r.tx_bytes_per_sec))
                    .unwrap_or_else(|| "-".to_string()),
                quic_rx_mbps_human: link
                    .quic_rates
                    .map(|r| fmt_mbps(r.rx_bytes_per_sec))
                    .unwrap_or_else(|| "-".to_string()),
                quic_loss_pct_human: link
                    .quic_rates
                    .map(|r| format!("{:.2}%", r.loss_pct))
                    .unwrap_or_else(|| "-".to_string()),
                quic_cong_rate_human: link
                    .quic_rates
                    .map(|r| format!("{:.1}/min", r.congestion_events_per_min))
                    .unwrap_or_else(|| "-".to_string()),
                quic_gso_ratio_human: link
                    .quic_rates
                    .map(|r| format!("{:.1} pkts/IO", r.tx_dgrams_per_io))
                    .unwrap_or_else(|| "-".to_string()),
                quic_ack_ratio_human: link
                    .quic_rates
                    .map(|r| format!("{:.1} pkts/ACK", r.rx_dgrams_per_tx_ack))
                    .unwrap_or_else(|| "-".to_string()),
                quic_lost_bytes_human: link
                    .quic_stats
                    .map(|q| human_bytes(q.lost_bytes))
                    .unwrap_or_else(|| "-".to_string()),
                quic_udp_bytes_human: link
                    .quic_stats
                    .map(|q| {
                        format!(
                            "TX {} / RX {}",
                            human_bytes(q.udp_tx_bytes),
                            human_bytes(q.udp_rx_bytes)
                        )
                    })
                    .unwrap_or_else(|| "-".to_string()),
                quic_stats: link.quic_stats,
                quic_rates: link.quic_rates,
                socket_stats: link.socket_stats,
                socket_buf_human,
                socket_queued_human,
                cert_expiry,
                config_version: link.peer_config_meta.map(|m| m.version),
                // Show per-peer SHA divergence instead of copying the local node's conflict flag.
                config_conflict: sync_enabled
                    && link.peer_config_meta.is_some_and(|pm| {
                        pm.sha256 != [0u8; 32]
                            && node_meta.config_sha256 != [0u8; 32]
                            && pm.sha256 != node_meta.config_sha256
                    }),
                ui_users_version: link.peer_ui_users_meta.map(|m| m.version),
                ui_users_conflict: sync_enabled
                    && link.peer_ui_users_meta.is_some_and(|pm| {
                        pm.sha256 != [0u8; 32]
                            && node_meta.ui_users_sha256 != [0u8; 32]
                            && pm.sha256 != node_meta.ui_users_sha256
                    }),
                last_error: link.last_error,
                last_push_unix,
                last_push_rfc3339: fmt_unix_or_dash(last_push_unix.unwrap_or(0)),
                pipeline_out_summary: fmt_pipeline_out(&pipeline_stats),
                pipeline_in_summary: fmt_pipeline_in(&pipeline_stats),
                pipeline_stats,
            });
        }
    } else if let Some(cfg) = peers_cfg_ref {
        for p in &cfg.peers {
            let cached_node_id = repl
                .peer_state()
                .peer_node_id_by_name(&p.name)
                .ok()
                .flatten();
            let node_id = cached_node_id.map(hex::encode);
            let node_id_display = node_id.clone().unwrap_or_else(|| "-".to_string());
            let endpoint_display = p
                .endpoint
                .clone()
                .unwrap_or_else(|| "inbound-only".to_string());
            let last_push_unix = cached_node_id
                .and_then(|id| repl.peer_state().get_peer_config_sync(id).ok().flatten())
                .map(|s| s.last_push_unix)
                .filter(|&ts| ts > 0);
            let pipeline_stats = pipeline_stage
                .by_peer
                .get(&p.name)
                .copied()
                .unwrap_or_default();
            peers.push(PeerSummaryView {
                name: p.name.clone(),
                node_id,
                endpoint: p.endpoint.clone(),
                endpoint_display,
                node_id_display,
                state: "disconnected".to_string(),
                sync_config: p.sync_config.as_str().to_string(),
                rtt_ms: None,
                rtt_human: "-".to_string(),
                remote_addr: None,
                remote_free_bytes: None,
                remote_free_human: "-".to_string(),
                connected_since_rfc3339: "-".to_string(),
                last_ping_rfc3339: "-".to_string(),
                quic_stats: None,
                quic_rates: None,
                socket_stats: None,
                cert_expiry: None,
                config_version: None,
                config_conflict: false,
                ui_users_version: None,
                ui_users_conflict: false,
                last_error: None,
                last_push_unix,
                last_push_rfc3339: fmt_unix_or_dash(last_push_unix.unwrap_or(0)),
                quic_cwnd_human: "-".to_string(),
                quic_rtt_human: "-".to_string(),
                quic_min_rtt_human: "-".to_string(),
                quic_tx_mbps_human: "-".to_string(),
                quic_rx_mbps_human: "-".to_string(),
                quic_loss_pct_human: "-".to_string(),
                quic_cong_rate_human: "-".to_string(),
                quic_gso_ratio_human: "-".to_string(),
                quic_ack_ratio_human: "-".to_string(),
                quic_lost_bytes_human: "-".to_string(),
                quic_udp_bytes_human: "-".to_string(),
                socket_buf_human: "-".to_string(),
                socket_queued_human: "-".to_string(),
                pipeline_out_summary: fmt_pipeline_out(&pipeline_stats),
                pipeline_in_summary: fmt_pipeline_in(&pipeline_stats),
                pipeline_stats,
            });
        }
        peers.sort_by(|a, b| a.name.cmp(&b.name));
    }

    let connected_peers_count = peers
        .iter()
        .filter(|p| p.state == "connected" || p.state == "needs_rebootstrap")
        .count();

    let auth_snap = state.auth.snapshot();
    let mut groups = Vec::new();
    for g in auth_snap.groups.values() {
        if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
            continue;
        }
        let epoch_state = repl.group_epoch_state(&g.name);
        let fenced_peers: Vec<String> = epoch_state.fenced_peers.iter().cloned().collect();
        let mut assignments: Vec<GroupPeerAssignmentView> = g
            .peer_assignments
            .iter()
            .map(|a| {
                let ignore_deletes = a.role == PeerGroupRole::PassiveSource
                    && (g.local_role == GroupLocalRole::Archive
                        || peers_cfg_ref
                            .and_then(|c| c.peer(&a.peer_name))
                            .and_then(|p| p.group_mapping_by_local(&g.name))
                            .is_some_and(|m| m.ignore_deletes));
                let connected = transport
                    .as_ref()
                    .is_some_and(|t| t.is_connected(&a.peer_name));
                let fenced = epoch_state.fenced_peers.contains(&a.peer_name);
                GroupPeerAssignmentView {
                    peer_name: a.peer_name.clone(),
                    role: a.role.as_str().to_string(),
                    remote_group: a.remote_group.clone(),
                    ignore_deletes,
                    connected,
                    fenced,
                }
            })
            .collect();
        assignments.sort_by(|a, b| a.peer_name.cmp(&b.peer_name));
        groups.push(GroupMatrixRowView {
            detail_url: proxy.prefixed(&format!("/groups/{}", encode_query_value(&g.name))),
            group: g.name.clone(),
            local_role: g.local_role.as_str().to_string(),
            group_epoch: epoch_state.group_epoch,
            standalone_mode: epoch_state.standalone_mode,
            needs_rebootstrap: epoch_state.needs_rebootstrap,
            fenced_peers,
            assignments,
        });
    }

    let cursors = repl
        .peer_state()
        .list_all_peer_cursors()
        .unwrap_or_default();
    let metrics = repl.metrics_snapshot();

    let mut merged: BTreeMap<
        (String, String, String),
        (Option<PeerRepoCursor>, Option<RepoReplicationMetrics>),
    > = BTreeMap::new();
    for (peer_node_id, g, r, c) in cursors {
        let peer_name = id_to_name
            .get(&peer_node_id)
            .cloned()
            .unwrap_or_else(|| hex::encode(peer_node_id));
        merged.entry((peer_name, g, r)).or_default().0 = Some(c);
    }
    for m in metrics.repos {
        let peer_name = id_to_name
            .get(&m.peer_node_id)
            .cloned()
            .unwrap_or_else(|| m.peer_name.clone());
        let key = (peer_name, m.group.clone(), m.repo.clone());
        merged.entry(key).or_default().1 = Some(m);
    }

    let mut total_lag_seqs = 0u64;
    let mut total_unsynced_bytes = 0u64;
    let mut repos = Vec::with_capacity(merged.len());
    for ((peer_name, group, repo), (cur_opt, met_opt)) in merged {
        let pulled = met_opt
            .as_ref()
            .map(|m| m.peer_pulled_seq)
            .or_else(|| cur_opt.as_ref().map(|c| c.peer_pulled_seq))
            .unwrap_or(0);
        let acked = met_opt
            .as_ref()
            .map(|m| m.peer_acked_seq)
            .or_else(|| cur_opt.as_ref().map(|c| c.peer_acked_seq))
            .unwrap_or(0);
        let known_max = met_opt
            .as_ref()
            .map(|m| m.peer_known_max_local_seq)
            .unwrap_or(pulled);
        let lag_seqs = met_opt.as_ref().map(|m| m.lag_seqs).unwrap_or(0);
        let unsynced_bytes = met_opt.as_ref().map(|m| m.unsynced_bytes).unwrap_or(0);
        let st = met_opt
            .as_ref()
            .map(|m| m.state)
            .or_else(|| cur_opt.as_ref().map(|c| c.state))
            .unwrap_or(RepoSyncState::Synced);
        let last_sync = cur_opt.as_ref().map(|c| c.last_sync_unix).unwrap_or(0);
        let last_reconcile = cur_opt
            .as_ref()
            .map(|c| c.last_full_reconcile_unix)
            .unwrap_or(0);

        total_lag_seqs = total_lag_seqs.saturating_add(lag_seqs);
        total_unsynced_bytes = total_unsynced_bytes.saturating_add(unsynced_bytes);
        repos.push(PeerRepoLagRow {
            detail_url: proxy.prefixed(&format!(
                "/groups/{}/repos/{}",
                encode_query_value(&group),
                encode_query_value(&repo)
            )),
            peer_name,
            group,
            repo,
            peer_pulled_seq: pulled,
            peer_acked_seq: acked,
            peer_known_max_local_seq: known_max,
            lag_seqs,
            unsynced_bytes,
            state: sync_state_str(st).to_string(),
            replication_lag_human: human_bytes(unsynced_bytes),
            last_sync_unix: last_sync,
            last_sync_rfc3339: fmt_unix_or_dash(last_sync),
            last_full_reconcile_unix: last_reconcile,
            last_full_reconcile_rfc3339: fmt_unix_or_dash(last_reconcile),
            last_error: met_opt.as_ref().and_then(|m| m.last_error.clone()),
        });
    }

    PeerView {
        node_name,
        node_id: hex::encode(node_meta.node_id),
        peer_enabled: true,
        config_read_only,
        peers_config_redacted,
        peers,
        groups,
        repos,
        config_version: node_meta.config_version,
        config_conflict: node_meta.config_conflict,
        ui_users_version: node_meta.ui_users_version,
        ui_users_conflict: node_meta.ui_users_conflict,
        process_resources,
        process_cpu_human,
        process_rss_human,
        local_addrs,
        local_cert_subject,
        local_cert_expires,
        total_lag_seqs,
        total_unsynced_bytes,
        total_lag_human: human_bytes(total_unsynced_bytes),
        active_sync_repos,
        connected_peers_count,
        resync_action,
        unfence_action,
        exit_standalone_action,
    }
}

fn redirect_peer_with_flash(proxy: &ProxyMeta, level: &str, msg: &str) -> Response<MegaBody> {
    let mut resp = redirect_see_other(&proxy.prefixed("/peer"));
    FlashStore::set(resp.headers_mut(), proxy, level, msg);
    resp
}

impl UiHandlerRef {
    pub(super) async fn handle_peer(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        req_headers: &HeaderMap,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let data = build_peer_view(state, proxy);
        if is_json {
            return json_response(method, StatusCode::OK, &data);
        }
        if is_htmx_request(req_headers) {
            return render_template(method, StatusCode::OK, PeerBodyTemplate { data });
        }
        let mut layout = build_layout(
            proxy,
            session,
            "Peer Replication",
            "peer",
            Some(proxy.prefixed("/peer")),
            "#peer-live-body",
            true,
        );
        let mut temp_resp = Response::new(MegaBody::empty());
        layout.flash = FlashStore::pop(req_headers, temp_resp.headers_mut(), proxy);
        let mut resp = render_template(method, StatusCode::OK, PeerTemplate { layout, data });
        resp.headers_mut().extend(temp_resp.headers().clone());
        resp
    }

    pub(super) async fn handle_peer_events(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        proxy: &ProxyMeta,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let guard = state
            .http_telemetry
            .begin_sse_stream("/peer/events", peer, policy, req_id);
        let st = Arc::clone(state);
        let px = proxy.clone();
        stream_html_sse(
            method,
            self.sse_timings,
            vec![Arc::clone(&self.ui_notify)],
            state.shutdown_rx.clone(),
            Some(guard),
            move || {
                let st = Arc::clone(&st);
                let px = px.clone();
                async move {
                    let data = build_peer_view(&st, &px);
                    PeerBodyTemplate { data }
                        .render()
                        .map_err(|e| format!("render peer body: {e}"))
                }
            },
        )
    }

    pub(super) async fn handle_peer_resync(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some(ref repl) = state.peer_replicator else {
            if is_json {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    true,
                    "peer replication is not enabled",
                );
            }
            return redirect_peer_with_flash(
                proxy,
                "danger",
                "Peer replication is not enabled on this node.",
            );
        };

        let form = parse_form_urlencoded(req.body());
        let peer_opt = form_first(&form, "peer")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let group_opt = form_first(&form, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let repo_spec = form_first(&form, "repo").unwrap_or("").trim();

        if let Some(p) = peer_opt
            && let Err(e) = validate_node_or_peer_name(p)
        {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }
        if let Some(g) = group_opt
            && let Err(e) = validate_repo_or_group_name(g)
        {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        let target_repo = if repo_spec.is_empty() {
            None
        } else if let Some((g, r)) = repo_spec.split_once('/') {
            if g.is_empty()
                || r.is_empty()
                || r.contains('/')
                || validate_repo_or_group_name(g).is_err()
                || validate_repo_or_group_name(r).is_err()
            {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    is_json,
                    "invalid repo target: expected GROUP/REPO",
                );
            }
            if let Some(gf) = group_opt
                && gf != g
            {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    is_json,
                    "group selector conflicts with GROUP/REPO target",
                );
            }
            Some(ObjectRepo {
                group: g.to_string(),
                repo: r.to_string(),
            })
        } else if let Some(g) = group_opt {
            if let Err(e) = validate_repo_or_group_name(repo_spec) {
                return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
            }
            Some(ObjectRepo {
                group: g.to_string(),
                repo: repo_spec.to_string(),
            })
        } else {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "invalid repo target: expected GROUP/REPO",
            );
        };

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_resync",
            peer = ?peer_opt,
            group = ?group_opt,
            target = ?target_repo.as_ref().map(|r| r.to_string()),
            "Admin UI triggered manual peer resync"
        );

        let report = match (target_repo, peer_opt, group_opt) {
            (Some(rk), Some(p), _) => repl
                .bootstrap_repo_from_peer(p, &rk, false)
                .await
                .map_err(|e| e.to_string()),
            (Some(rk), None, _) => repl
                .bootstrap_repo(&rk, false)
                .await
                .map_err(|e| e.to_string()),
            (None, None, None) => repl.reconcile_all_now().await,
            (None, p_opt, g_opt) => repl.reconcile_now(p_opt, g_opt, None).await.map(
                |repos_checked| ReconcileReport {
                    repos_checked,
                    ..Default::default()
                },
            ),
        };
        match report {
            Ok(rep) => {
                self.notify_ui();
                if is_json {
                    return json_response(method, StatusCode::OK, &rep);
                }
                redirect_peer_with_flash(
                    proxy,
                    "success",
                    &format!(
                        "Peer resync completed ({} checked, {} bootstrapped, {} blobs / {}).",
                        rep.repos_checked,
                        rep.repos_bootstrapped,
                        rep.blobs_fetched,
                        human_bytes(rep.bytes_fetched),
                    ),
                )
            }
            Err(e) => {
                if is_json {
                    error_response(method, StatusCode::BAD_GATEWAY, true, &e)
                } else {
                    redirect_peer_with_flash(proxy, "danger", &format!("Peer resync failed: {e}"))
                }
            }
        }
    }

    pub(super) async fn handle_peer_break_glass(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let confirm = form_confirm(&form);
        if confirm != CONFIRM_BREAK_GLASS {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {CONFIRM_BREAK_GLASS:?}"),
            );
        }
        let Some(ref repl) = state.peer_replicator else {
            if is_json {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    true,
                    "peer replication is not enabled",
                );
            }
            return redirect_peer_with_flash(
                proxy,
                "danger",
                "Peer replication is not enabled on this node.",
            );
        };

        let Some(group) = form_first(&form, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "group is required for break-glass fencing",
            );
        };
        if let Err(e) = validate_repo_or_group_name(group) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }
        let peer_opt = form_first(&form, "peer")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(p) = peer_opt
            && let Err(e) = validate_node_or_peer_name(p)
        {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_break_glass",
            group = %group,
            fence_peer = ?peer_opt,
            "Admin UI enabled break-glass fencing"
        );

        let res = match peer_opt {
            Some(p) => repl.enable_group_break_glass_fence_peer(group, p).await,
            None => repl.enable_group_break_glass_standalone(group).await,
        };
        match res {
            Ok(st) => {
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "peer": peer_opt,
                            "group_epoch": st.group_epoch,
                            "standalone_mode": st.standalone_mode,
                            "fenced_peers": st.fenced_peers,
                        }),
                    );
                }
                if let Some(p) = peer_opt {
                    redirect_peer_with_flash(
                        proxy,
                        "warning",
                        &format!(
                            "Fenced peer {p} for group {group} (group_epoch={}).",
                            st.group_epoch
                        ),
                    )
                } else {
                    redirect_peer_with_flash(
                        proxy,
                        "warning",
                        &format!(
                            "Break-glass standalone mode enabled for group {group} (group_epoch={}).",
                            st.group_epoch
                        ),
                    )
                }
            }
            Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e),
        }
    }

    pub(super) async fn handle_peer_rebootstrap(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let confirm = form_confirm(&form);
        if confirm != CONFIRM_REBOOTSTRAP {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {CONFIRM_REBOOTSTRAP:?}"),
            );
        }
        let epoch = match form_first(&form, "epoch")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some(raw) => match raw.parse::<u64>() {
                Ok(v) if v > 0 => Some(v),
                _ => {
                    return error_response(
                        method,
                        StatusCode::BAD_REQUEST,
                        is_json,
                        "invalid epoch: expected a positive integer",
                    );
                }
            },
        };
        let Some(ref repl) = state.peer_replicator else {
            if is_json {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    true,
                    "peer replication is not enabled",
                );
            }
            return redirect_peer_with_flash(
                proxy,
                "danger",
                "Peer replication is not enabled on this node.",
            );
        };

        let Some(group) = form_first(&form, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "group is required for rebootstrap",
            );
        };
        if let Err(e) = validate_repo_or_group_name(group) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }
        let Some(peer) = form_first(&form, "peer")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "peer is required for rebootstrap",
            );
        };
        if let Err(e) = validate_node_or_peer_name(peer) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_rebootstrap",
            group = %group,
            peer = %peer,
            target_epoch = ?epoch,
            "Admin UI triggered peer rebootstrap"
        );

        match repl.rebootstrap_group_from_peer(group, peer, epoch).await {
            Ok(st) => {
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "peer": peer,
                            "group_epoch": st.group_epoch,
                            "standalone_mode": st.standalone_mode,
                            "needs_rebootstrap": st.needs_rebootstrap,
                            "fenced_peers": st.fenced_peers,
                            "groups": [{
                                "group": group,
                                "peer": peer,
                                "group_epoch": st.group_epoch,
                                "standalone_mode": st.standalone_mode,
                                "needs_rebootstrap": st.needs_rebootstrap,
                            }],
                        }),
                    );
                }
                redirect_peer_with_flash(
                    proxy,
                    "success",
                    &format!(
                        "Rebootstrap complete for group {group} from {peer} (group_epoch={}).",
                        st.group_epoch
                    ),
                )
            }
            Err(e) => {
                if is_json {
                    error_response(method, StatusCode::BAD_GATEWAY, true, &e)
                } else {
                    redirect_peer_with_flash(proxy, "danger", &format!("Rebootstrap failed: {e}"))
                }
            }
        }
    }

    pub(super) async fn handle_peer_unfence(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some(ref repl) = state.peer_replicator else {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "peer replication is not enabled",
            );
        };
        let form = parse_form_urlencoded(req.body());
        let Some(group) = form_first(&form, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, "group is required");
        };
        if let Err(e) = validate_repo_or_group_name(group) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }
        let Some(peer) = form_first(&form, "peer")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, "peer is required");
        };
        if let Err(e) = validate_node_or_peer_name(peer) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_unfence",
            group = %group,
            peer = %peer,
            "Admin UI unfenced peer for group"
        );

        match repl.unfence_group_peer(group, peer) {
            Ok(st) => {
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "peer": peer,
                            "group_epoch": st.group_epoch,
                            "standalone_mode": st.standalone_mode,
                            "fenced_peers": st.fenced_peers,
                        }),
                    );
                }
                redirect_peer_with_flash(
                    proxy,
                    "success",
                    &format!("Unfenced peer {peer} for group {group}."),
                )
            }
            Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e),
        }
    }

    pub(super) async fn handle_peer_exit_standalone(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some(ref repl) = state.peer_replicator else {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "peer replication is not enabled",
            );
        };
        let form = parse_form_urlencoded(req.body());
        let Some(group) = form_first(&form, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, "group is required");
        };
        if let Err(e) = validate_repo_or_group_name(group) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_exit_standalone",
            group = %group,
            "Admin UI exited standalone mode for group"
        );

        match repl.exit_group_standalone_mode(group) {
            Ok(st) => {
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "group_epoch": st.group_epoch,
                            "standalone_mode": st.standalone_mode,
                            "fenced_peers": st.fenced_peers,
                        }),
                    );
                }
                redirect_peer_with_flash(
                    proxy,
                    "success",
                    &format!("Exited standalone mode for group {group}."),
                )
            }
            Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e),
        }
    }

    pub(super) async fn handle_peer_conflicts_clear(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let target = form_first(&form, "target").unwrap_or("").trim();
        if target != "config" && target != "ui_users" {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "invalid target: expected \"config\" or \"ui_users\"",
            );
        }
        let confirm = form_confirm(&form);
        if confirm != CONFIRM_CLEAR_CONFLICT {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {CONFIRM_CLEAR_CONFLICT:?}"),
            );
        }
        let Some(ref repl) = state.peer_replicator else {
            if is_json {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    true,
                    "peer replication is not enabled",
                );
            }
            return redirect_peer_with_flash(
                proxy,
                "danger",
                "Peer replication is not enabled on this node.",
            );
        };

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_clear_conflict",
            target = target,
            "Admin UI cleared replication config conflict flag"
        );

        match repl.peer_state().clear_config_conflict(target == "ui_users") {
            Ok(meta) => {
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "target": target,
                            "config_conflict": meta.config_conflict,
                            "ui_users_conflict": meta.ui_users_conflict,
                        }),
                    );
                }
                redirect_peer_with_flash(
                    proxy,
                    "success",
                    &format!("Cleared replication conflict flag for {target}."),
                )
            }
            Err(e) => error_response(
                method,
                StatusCode::INTERNAL_SERVER_ERROR,
                is_json,
                &e.to_string(),
            ),
        }
    }
}
