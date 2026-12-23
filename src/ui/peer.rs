//! Admin UI Tab 6 (`/peer`) — Cluster status, replication lag, SSE updates,
//! manual resync, break-glass fencing, rebootstrap, and conflict resolution.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use askama::Template;
use bytes::Bytes;
use http::header::HeaderMap;
use http::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};

use crate::config::human_bytes;
use crate::http::handlers::{AppState, MegaBody};
use crate::http::telemetry::{ListenerPolicy, PeerInfo};
use crate::peer::{
    PeerConnectionState, PeerPipelineStats, PeerQuicRates, PeerQuicStats, PeerSocketStats,
};
use crate::peer::replicator::RepoReplicationMetrics;
use crate::storage::ObjectRepo;
use crate::storage::peer_state::{PeerRepoCursor, RepoSyncState};
use crate::telemetry::{self, ProcessResourceStats};

use super::auth::{SessionUser, encode_query_value, is_htmx_request};
use super::flash::FlashStore;
use super::handlers::{
    LayoutData, UiHandlerRef, build_layout, error_response, fmt_unix_or_dash,
    form_confirm, form_first, json_response, method_not_allowed, parse_form_urlencoded,
    redirect_see_other, render_template,
};
use super::proxy::ProxyMeta;
use super::sse::stream_html_sse;

pub const CONFIRM_CLEAR_CONFLICT: &str = "CLEAR CONFLICT";
pub const CONFIRM_BREAK_GLASS: &str = "ENABLE STANDALONE MODE";
pub const CONFIRM_REBOOTSTRAP: &str = "REBOOTSTRAP FROM PEER";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRepoLagRow {
    pub group: String,
    pub repo: String,
    pub detail_url: String,
    pub state: String,
    pub peer_pulled_seq: u64,
    pub peer_acked_seq: u64,
    pub peer_known_max_local_seq: u64,
    pub replication_lag_ops: u64,
    pub replication_lag_bytes: u64,
    pub replication_lag_human: String,
    pub last_sync_unix: u64,
    pub last_sync_rfc3339: String,
    pub last_full_reconcile_unix: u64,
    pub last_full_reconcile_rfc3339: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerView {
    pub replication_enabled: bool,
    pub role: String,
    pub standalone_mode: bool,
    pub cluster_epoch: u64,
    pub peer_epoch: Option<u64>,
    pub node_id_hex: String,
    pub peer_node_id_hex: Option<String>,
    pub peer_url: Option<String>,
    pub connection_state: String,
    pub local_addrs: Vec<String>,
    pub remote_addr: Option<String>,
    pub local_cert_subject: String,
    pub local_cert_expires: String,
    pub peer_cert_subject: Option<String>,
    pub peer_cert_expires: Option<String>,
    pub connected_since_rfc3339: String,
    pub last_ping_rfc3339: String,
    pub rtt_ms: Option<f64>,
    pub rtt_human: String,
    pub remote_free_bytes: Option<u64>,
    pub remote_free_human: String,
    #[serde(default)]
    pub quic_stats: Option<PeerQuicStats>,
    pub quic_cwnd_human: String,
    pub quic_rtt_human: String,
    pub quic_min_rtt_human: String,
    #[serde(default)]
    pub quic_rates: Option<PeerQuicRates>,
    pub quic_tx_mbps_human: String,
    pub quic_rx_mbps_human: String,
    pub quic_loss_pct_human: String,
    pub quic_cong_rate_human: String,
    pub quic_gso_ratio_human: String,
    pub quic_ack_ratio_human: String,
    pub quic_lost_bytes_human: String,
    pub quic_udp_bytes_human: String,
    #[serde(default)]
    pub socket_stats: Option<PeerSocketStats>,
    pub socket_buf_human: String,
    pub socket_queued_human: String,
    #[serde(default)]
    pub process_stats: ProcessResourceStats,
    pub process_cpu_human: String,
    pub process_rss_human: String,
    #[serde(default)]
    pub pipeline_stats: PeerPipelineStats,
    pub pipeline_out_summary: String,
    pub pipeline_in_summary: String,
    pub last_error: Option<String>,
    pub total_lag_ops: u64,
    pub total_lag_bytes: u64,
    pub total_lag_human: String,
    pub config_epoch: u64,
    pub peer_config_epoch: Option<u64>,
    pub config_conflict: bool,
    pub ui_users_epoch: u64,
    pub peer_ui_users_epoch: Option<u64>,
    pub ui_users_conflict: bool,
    pub active_sync_repos: usize,
    pub resync_action: String,
    pub repos: Vec<PeerRepoLagRow>,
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
    let process_stats = telemetry::sample_process_resources();
    let process_cpu_human = fmt_process_cpu(&process_stats);
    let process_rss_human = human_bytes(process_stats.rss_bytes);
    let Some(ref repl) = state.peer_replicator else {
        let pipeline_stats = PeerPipelineStats::default();
        return PeerView {
            replication_enabled: false,
            role: "standalone".to_string(),
            standalone_mode: true,
            cluster_epoch: 0,
            peer_epoch: None,
            node_id_hex: "-".to_string(),
            peer_node_id_hex: None,
            peer_url: None,
            connection_state: "disabled".to_string(),
            local_addrs: Vec::new(),
            remote_addr: None,
            local_cert_subject: "-".to_string(),
            local_cert_expires: "-".to_string(),
            peer_cert_subject: None,
            peer_cert_expires: None,
            connected_since_rfc3339: "-".to_string(),
            last_ping_rfc3339: "-".to_string(),
            rtt_ms: None,
            rtt_human: "-".to_string(),
            remote_free_bytes: None,
            remote_free_human: "-".to_string(),
            quic_stats: None,
            quic_cwnd_human: "-".to_string(),
            quic_rtt_human: "-".to_string(),
            quic_min_rtt_human: "-".to_string(),
            quic_rates: None,
            quic_tx_mbps_human: "-".to_string(),
            quic_rx_mbps_human: "-".to_string(),
            quic_loss_pct_human: "-".to_string(),
            quic_cong_rate_human: "-".to_string(),
            quic_gso_ratio_human: "-".to_string(),
            quic_ack_ratio_human: "-".to_string(),
            quic_lost_bytes_human: "-".to_string(),
            quic_udp_bytes_human: "-".to_string(),
            socket_stats: None,
            socket_buf_human: "-".to_string(),
            socket_queued_human: "-".to_string(),
            process_stats,
            process_cpu_human,
            process_rss_human,
            pipeline_out_summary: fmt_pipeline_out(&pipeline_stats),
            pipeline_in_summary: fmt_pipeline_in(&pipeline_stats),
            pipeline_stats,
            last_error: None,
            total_lag_ops: 0,
            total_lag_bytes: 0,
            total_lag_human: human_bytes(0),
            config_epoch: 0,
            peer_config_epoch: None,
            config_conflict: false,
            ui_users_epoch: 0,
            peer_ui_users_epoch: None,
            ui_users_conflict: false,
            active_sync_repos: 0,
            resync_action,
            repos: Vec::new(),
        };
    };

    let node_meta = repl.peer_state().node_meta();
    let replicated_groups = repl.replicated_group_names();
    let group_states: Vec<_> = replicated_groups
        .iter()
        .map(|g| repl.group_epoch_state(g))
        .collect();
    let (cluster_epoch, standalone_mode) = if group_states.is_empty() {
        let all = repl.peer_state().list_group_epochs().unwrap_or_default();
        if all.is_empty() {
            (1, false)
        } else {
            (
                all.iter().map(|(_, s)| s.group_epoch).max().unwrap_or(1),
                all.iter().any(|(_, s)| s.standalone_mode),
            )
        }
    } else {
        (
            group_states
                .iter()
                .map(|s| s.group_epoch)
                .max()
                .unwrap_or(1),
            group_states.iter().any(|s| s.standalone_mode),
        )
    };

    let transport = repl.transport();
    let link_opt = transport
        .as_ref()
        .and_then(|t| t.all_statuses().into_iter().next());
    let active_sync_repos = transport
        .as_ref()
        .map(|t| {
            t.peer_names()
                .into_iter()
                .filter_map(|p| t.active_sync_repos_counter(&p))
                .map(|c| c.load(Ordering::Relaxed))
                .sum::<usize>()
        })
        .unwrap_or(0);

    let cursors = repl
        .peer_state()
        .list_all_peer_cursors()
        .unwrap_or_default();
    let metrics = repl.metrics_snapshot();

    let mut merged: BTreeMap<(String, String), (Option<PeerRepoCursor>, Option<RepoReplicationMetrics>)> =
        BTreeMap::new();
    for (_peer_node_id, g, r, c) in cursors {
        merged.entry((g, r)).or_default().0 = Some(c);
    }
    for m in metrics.repos {
        let key = (m.group.clone(), m.repo.clone());
        let entry = merged.entry(key).or_default();
        match entry.1.as_mut() {
            None => entry.1 = Some(m),
            Some(existing) => {
                existing.peer_pulled_seq = existing.peer_pulled_seq.min(m.peer_pulled_seq);
                existing.peer_acked_seq = existing.peer_acked_seq.min(m.peer_acked_seq);
                existing.peer_known_max_local_seq = existing
                    .peer_known_max_local_seq
                    .max(m.peer_known_max_local_seq);
                existing.lag_seqs = existing.lag_seqs.max(m.lag_seqs);
                existing.unsynced_bytes = existing.unsynced_bytes.max(m.unsynced_bytes);
                if matches!(m.state, RepoSyncState::NeedsRebootstrap)
                    || (matches!(m.state, RepoSyncState::Bootstrapping)
                        && !matches!(existing.state, RepoSyncState::NeedsRebootstrap))
                    || (matches!(m.state, RepoSyncState::CatchingUp)
                        && matches!(existing.state, RepoSyncState::Synced))
                {
                    existing.state = m.state;
                }
            }
        }
    }

    let mut total_lag_ops = 0u64;
    let mut total_lag_bytes = 0u64;
    let mut repos = Vec::with_capacity(merged.len());
    for ((group, repo), (cur_opt, met_opt)) in merged {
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
        let lag_ops = met_opt.as_ref().map(|m| m.lag_seqs).unwrap_or(0);
        let lag_bytes = met_opt.as_ref().map(|m| m.unsynced_bytes).unwrap_or(0);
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

        total_lag_ops = total_lag_ops.saturating_add(lag_ops);
        total_lag_bytes = total_lag_bytes.saturating_add(lag_bytes);
        repos.push(PeerRepoLagRow {
            detail_url: proxy.prefixed(&format!(
                "/groups/{}/repos/{}",
                encode_query_value(&group),
                encode_query_value(&repo)
            )),
            group,
            repo,
            state: sync_state_str(st).to_string(),
            peer_pulled_seq: pulled,
            peer_acked_seq: acked,
            peer_known_max_local_seq: known_max,
            replication_lag_ops: lag_ops,
            replication_lag_bytes: lag_bytes,
            replication_lag_human: human_bytes(lag_bytes),
            last_sync_unix: last_sync,
            last_sync_rfc3339: fmt_unix_or_dash(last_sync),
            last_full_reconcile_unix: last_reconcile,
            last_full_reconcile_rfc3339: fmt_unix_or_dash(last_reconcile),
        });
    }

    let role = if standalone_mode {
        "standalone"
    } else {
        "peer"
    };

    let pipeline_stats = repl.pipeline_stats_snapshot();
    let pipeline_out_summary = fmt_pipeline_out(&pipeline_stats);
    let pipeline_in_summary = fmt_pipeline_in(&pipeline_stats);

    if let Some(link) = link_opt {
        let peer_epoch = link
            .peer_group_hellos
            .iter()
            .map(|gh| gh.group_epoch)
            .max();
        let socket_buf_human = link
            .socket_stats
            .map(|s| format!("rcv {} / snd {}", human_bytes(s.rcvbuf_bytes), human_bytes(s.sndbuf_bytes)))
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
        PeerView {
            replication_enabled: true,
            role: role.to_string(),
            standalone_mode,
            cluster_epoch,
            peer_epoch,
            node_id_hex: link.local_node_id_hex,
            peer_node_id_hex: link.peer_node_id_hex,
            peer_url: link.configured_endpoint,
            connection_state: conn_state_str(link.state).to_string(),
            local_addrs: link.local_addrs,
            remote_addr: link.remote_addr,
            local_cert_subject: link.local_cert.subject,
            local_cert_expires: link.local_cert.not_after_rfc3339,
            peer_cert_subject: link.peer_cert.as_ref().map(|c| c.subject.clone()),
            peer_cert_expires: link
                .peer_cert
                .as_ref()
                .map(|c| c.not_after_rfc3339.clone()),
            connected_since_rfc3339: fmt_unix_or_dash(link.connected_since_unix.unwrap_or(0)),
            last_ping_rfc3339: fmt_unix_or_dash(link.last_ping_unix.unwrap_or(0)),
            rtt_ms: link.rtt_ms,
            rtt_human: link
                .rtt_ms
                .map(|v| format!("{v:.1} ms"))
                .unwrap_or_else(|| "-".to_string()),
            remote_free_bytes: link.remote_free_bytes,
            remote_free_human: link
                .remote_free_bytes
                .map(human_bytes)
                .unwrap_or_else(|| "-".to_string()),
            quic_stats: link.quic_stats,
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
            quic_rates: link.quic_rates,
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
                .map(|q| format!("TX {} / RX {}", human_bytes(q.udp_tx_bytes), human_bytes(q.udp_rx_bytes)))
                .unwrap_or_else(|| "-".to_string()),
            socket_stats: link.socket_stats,
            socket_buf_human,
            socket_queued_human,
            process_stats,
            process_cpu_human,
            process_rss_human,
            pipeline_stats,
            pipeline_out_summary,
            pipeline_in_summary,
            last_error: link.last_error,
            total_lag_ops,
            total_lag_bytes,
            total_lag_human: human_bytes(total_lag_bytes),
            config_epoch: node_meta.config_version,
            peer_config_epoch: link.peer_config_meta.map(|m| m.version),
            config_conflict: node_meta.config_conflict,
            ui_users_epoch: node_meta.ui_users_version,
            peer_ui_users_epoch: link.peer_ui_users_meta.map(|m| m.version),
            ui_users_conflict: node_meta.ui_users_conflict,
            active_sync_repos,
            resync_action,
            repos,
        }
    } else {
        let (local_cert_subject, local_cert_expires) = transport
            .as_ref()
            .map(|t| {
                let c = t.local_cert_info();
                (c.subject.clone(), c.not_after_rfc3339.clone())
            })
            .unwrap_or_else(|| ("-".to_string(), "-".to_string()));
        PeerView {
            replication_enabled: true,
            role: role.to_string(),
            standalone_mode,
            cluster_epoch,
            peer_epoch: None,
            node_id_hex: hex::encode(node_meta.node_id),
            peer_node_id_hex: None,
            peer_url: None,
            connection_state: "disconnected".to_string(),
            local_addrs: Vec::new(),
            remote_addr: None,
            local_cert_subject,
            local_cert_expires,
            peer_cert_subject: None,
            peer_cert_expires: None,
            connected_since_rfc3339: "-".to_string(),
            last_ping_rfc3339: "-".to_string(),
            rtt_ms: None,
            rtt_human: "-".to_string(),
            remote_free_bytes: None,
            remote_free_human: "-".to_string(),
            quic_stats: None,
            quic_cwnd_human: "-".to_string(),
            quic_rtt_human: "-".to_string(),
            quic_min_rtt_human: "-".to_string(),
            quic_rates: None,
            quic_tx_mbps_human: "-".to_string(),
            quic_rx_mbps_human: "-".to_string(),
            quic_loss_pct_human: "-".to_string(),
            quic_cong_rate_human: "-".to_string(),
            quic_gso_ratio_human: "-".to_string(),
            quic_ack_ratio_human: "-".to_string(),
            quic_lost_bytes_human: "-".to_string(),
            quic_udp_bytes_human: "-".to_string(),
            socket_stats: None,
            socket_buf_human: "-".to_string(),
            socket_queued_human: "-".to_string(),
            process_stats,
            process_cpu_human,
            process_rss_human,
            pipeline_stats,
            pipeline_out_summary,
            pipeline_in_summary,
            last_error: None,
            total_lag_ops,
            total_lag_bytes,
            total_lag_human: human_bytes(total_lag_bytes),
            config_epoch: node_meta.config_version,
            peer_config_epoch: None,
            config_conflict: node_meta.config_conflict,
            ui_users_epoch: node_meta.ui_users_version,
            peer_ui_users_epoch: None,
            ui_users_conflict: node_meta.ui_users_conflict,
            active_sync_repos,
            resync_action,
            repos,
        }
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
        let mut resp = render_template(
            method,
            StatusCode::OK,
            PeerTemplate { layout, data },
        );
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
        let repo_spec = form_first(&form, "repo").unwrap_or("").trim();
        let target_repo = if repo_spec.is_empty() {
            None
        } else {
            let Some((g, r)) = repo_spec.split_once('/') else {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    is_json,
                    "invalid repo target: expected GROUP/REPO",
                );
            };
            if g.is_empty()
                || r.is_empty()
                || r.contains('/')
                || crate::storage::validate_repo_or_group_name(g).is_err()
                || crate::storage::validate_repo_or_group_name(r).is_err()
            {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    is_json,
                    "invalid repo target: expected GROUP/REPO",
                );
            }
            Some(ObjectRepo {
                group: g.to_string(),
                repo: r.to_string(),
            })
        };

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_resync",
            target = ?target_repo.as_ref().map(|r| r.to_string()),
            "Admin UI triggered manual peer resync"
        );

        let report = match target_repo {
            Some(rk) => repl
                .bootstrap_repo(&rk, false)
                .await
                .map_err(|e| e.to_string()),
            None => repl.reconcile_all_now().await,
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

        let group_opt = form_first(&form, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let peer_opt = form_first(&form, "peer")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(g) = group_opt
            && let Err(e) = crate::storage::validate_repo_or_group_name(g)
        {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        let target_groups = match group_opt {
            Some(g) => vec![g.to_string()],
            None => repl.replicated_group_names(),
        };

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_break_glass",
            groups = ?target_groups,
            fence_peer = ?peer_opt,
            "Admin UI enabled break-glass fencing"
        );

        let mut max_epoch = 0u64;
        let mut any_standalone = false;
        let mut updated_groups = Vec::with_capacity(target_groups.len());
        for g in &target_groups {
            let res = match peer_opt {
                Some(p) => repl.enable_group_break_glass_fence_peer(g, p).await,
                None => repl.enable_group_break_glass_standalone(g).await,
            };
            match res {
                Ok(st) => {
                    max_epoch = max_epoch.max(st.group_epoch);
                    any_standalone |= st.standalone_mode;
                    updated_groups.push(serde_json::json!({
                        "group": g,
                        "group_epoch": st.group_epoch,
                        "standalone_mode": st.standalone_mode,
                        "fenced_peers": st.fenced_peers,
                    }));
                }
                Err(e) => {
                    return error_response(
                        method,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        is_json,
                        &e,
                    );
                }
            }
        }

        self.notify_ui();
        if is_json {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "ok": true,
                    "cluster_epoch": max_epoch,
                    "standalone_mode": any_standalone,
                    "groups": updated_groups,
                }),
            );
        }
        if let Some(p) = peer_opt {
            redirect_peer_with_flash(
                proxy,
                "warning",
                &format!(
                    "Fenced peer {p} across {} group(s) (max group_epoch={max_epoch}).",
                    updated_groups.len()
                ),
            )
        } else {
            redirect_peer_with_flash(
                proxy,
                "warning",
                &format!(
                    "Break-glass standalone mode enabled across {} group(s) (cluster_epoch={max_epoch}).",
                    updated_groups.len()
                ),
            )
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
        let epoch = match form_first(&form, "epoch").map(str::trim).filter(|s| !s.is_empty()) {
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

        let group_opt = form_first(&form, "group")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let peer_opt = form_first(&form, "peer")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(g) = group_opt
            && let Err(e) = crate::storage::validate_repo_or_group_name(g)
        {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        let Some(transport) = repl.transport() else {
            let msg = "peer transport is not active";
            if is_json {
                return error_response(method, StatusCode::BAD_GATEWAY, true, msg);
            }
            return redirect_peer_with_flash(proxy, "danger", &format!("Rebootstrap failed: {msg}"));
        };

        let target_groups = match group_opt {
            Some(g) => vec![g.to_string()],
            None => repl.replicated_group_names(),
        };

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "peer_rebootstrap",
            groups = ?target_groups,
            peer = ?peer_opt,
            target_epoch = ?epoch,
            "Admin UI triggered peer rebootstrap"
        );

        let mut max_epoch = 0u64;
        let mut results = Vec::with_capacity(target_groups.len());
        let connected = transport.connected_peers();
        let all_peers = transport.peer_names();
        let auth_snap = state.auth.snapshot();

        for g in &target_groups {
            let peer_for_group = if let Some(ref p) = peer_opt {
                p.clone()
            } else {
                match auth_snap
                    .groups
                    .get(g)
                    .and_then(|cg| {
                        cg.peer_assignments
                            .iter()
                            .find(|a| connected.contains(&a.peer_name))
                            .or_else(|| cg.peer_assignments.first())
                            .map(|a| a.peer_name.clone())
                    })
                    .or_else(|| connected.first().cloned())
                    .or_else(|| all_peers.first().cloned())
                {
                    Some(p) => p,
                    None => {
                        let msg = "no peer configured or connected";
                        return if is_json {
                            error_response(method, StatusCode::BAD_GATEWAY, true, msg)
                        } else {
                            redirect_peer_with_flash(
                                proxy,
                                "danger",
                                &format!("Rebootstrap failed: {msg}"),
                            )
                        };
                    }
                }
            };
            match repl
                .rebootstrap_group_from_peer(g, &peer_for_group, epoch)
                .await
            {
                Ok(st) => {
                    max_epoch = max_epoch.max(st.group_epoch);
                    results.push(serde_json::json!({
                        "group": g,
                        "peer": peer_for_group,
                        "group_epoch": st.group_epoch,
                        "standalone_mode": st.standalone_mode,
                        "needs_rebootstrap": st.needs_rebootstrap,
                    }));
                }
                Err(e) => {
                    return if is_json {
                        error_response(method, StatusCode::BAD_GATEWAY, true, &e)
                    } else {
                        redirect_peer_with_flash(
                            proxy,
                            "danger",
                            &format!("Rebootstrap failed: {e}"),
                        )
                    };
                }
            }
        }

        self.notify_ui();
        if is_json {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "ok": true,
                    "cluster_epoch": max_epoch,
                    "groups": results,
                }),
            );
        }
        redirect_peer_with_flash(
            proxy,
            "success",
            &format!(
                "Rebootstrap complete ({} group(s), epoch={max_epoch}).",
                results.len()
            ),
        )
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
