//! Prometheus metrics registry, memory-only upkeep refresh, and `tracing` initialization.
//!
//! `render_metrics()` strictly reads atomic counters and cached in-memory `RepoStats`
//! snapshots — zero S3 network listings and zero filesystem walks ever execute on `/metrics`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use parking_lot::Mutex;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry};

use crate::auth::AuthStore;
use crate::storage::multi_repo::StorageManager;

static PROM_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
static TRACING_INIT: OnceLock<()> = OnceLock::new();
static UPKEEP_HOOKS: OnceLock<Mutex<Vec<Weak<dyn Fn() + Send + Sync>>>> = OnceLock::new();

#[derive(Default)]
struct DeltaTracker {
    auth_hits: AtomicU64,
    auth_misses: AtomicU64,
    auth_invalidated: AtomicU64,
    cache_small: AtomicU64,
    cache_main: AtomicU64,
    cache_miss: AtomicU64,
    fd_hits: AtomicU64,
    fd_misses: AtomicU64,
    fd_evictions: AtomicU64,
    s3_ops: Mutex<HashMap<(String, &'static str, &'static str), u64>>,
}

static DELTAS: OnceLock<DeltaTracker> = OnceLock::new();

fn deltas() -> &'static DeltaTracker {
    DELTAS.get_or_init(DeltaTracker::default)
}

#[inline]
fn bump_delta(prev: &AtomicU64, cur: u64) -> u64 {
    let mut old = prev.load(Ordering::Relaxed);
    loop {
        if cur <= old {
            return 0;
        }
        match prev.compare_exchange_weak(old, cur, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return cur - old,
            Err(actual) => old = actual,
        }
    }
}

fn describe_all_metrics() {
    metrics::describe_counter!(
        "megarest_http_requests_total",
        "Completed HTTP requests by method, status, and group"
    );
    metrics::describe_histogram!(
        "megarest_http_request_duration_seconds",
        "HTTP request latency in seconds (group/repo labels populated post-auth only)"
    );
    metrics::describe_counter!(
        "megarest_http_bytes_total",
        "HTTP payload bytes transferred by direction and group"
    );
    metrics::describe_gauge!(
        "megarest_http_in_flight_requests",
        "Currently active HTTP requests"
    );
    metrics::describe_gauge!(
        "megarest_http_in_flight_sse_streams",
        "Currently active Admin UI SSE streams"
    );
    metrics::describe_counter!(
        "megarest_auth_cache_total",
        "Credential cache outcomes by result"
    );
    metrics::describe_counter!(
        "megarest_auth_token_requests_total",
        "Capability token authentication attempts by result"
    );
    metrics::describe_counter!("megarest_ui_logins_total", "Admin UI login attempts by result");
    metrics::describe_gauge!(
        "megarest_group_quota_bytes",
        "Configured logical quota ceiling per group in bytes (0 if unlimited)"
    );
    metrics::describe_gauge!(
        "megarest_group_logical_bytes",
        "Total logical live blob bytes per group across repositories"
    );
    metrics::describe_gauge!(
        "megarest_fs_free_bytes",
        "Cached local storage filesystem available bytes"
    );
    metrics::describe_counter!(
        "megarest_quota_rejections_total",
        "Upload quota and free-space rejections by reason"
    );
    metrics::describe_gauge!(
        "megarest_peer_connected",
        "Whether PQC QUIC peer transport is currently connected (1 or 0)"
    );
    metrics::describe_gauge!(
        "megarest_peer_rtt_seconds",
        "Latest peer QUIC ping round-trip time in seconds"
    );
    metrics::describe_gauge!(
        "megarest_peer_cluster_epoch",
        "Current cluster fencing epoch from .peer-state.redb"
    );
    metrics::describe_gauge!(
        "megarest_peer_standalone_mode",
        "Whether node is operating in fenced break-glass standalone mode (1 or 0)"
    );
    metrics::describe_gauge!(
        "megarest_peer_needs_rebootstrap",
        "Whether peer transport requires rebootstrap due to cluster epoch mismatch (1 or 0)"
    );
    metrics::describe_gauge!(
        "megarest_peer_repo_lag_seqs",
        "Per-repository replication sequence lag relative to peer max_local_seq"
    );
    metrics::describe_gauge!(
        "megarest_peer_repo_unsynced_bytes",
        "Per-repository queued unsynced payload bytes awaiting inbound pull"
    );
    metrics::describe_counter!(
        "megarest_peer_replicated_blobs_total",
        "Blobs transferred over peer replication transport by direction"
    );
    metrics::describe_counter!(
        "megarest_peer_replicated_bytes_total",
        "Bytes transferred over peer replication transport by direction"
    );
    metrics::describe_counter!(
        "megarest_peer_healed_blobs_total",
        "Corrupt local pack blobs transparently healed from peer"
    );
    metrics::describe_counter!(
        "megarest_peer_sync_ops_total",
        "Synchronous peer-first coordination operations by op and result"
    );
    metrics::describe_gauge!(
        "megarest_peer_config_version",
        "Current replicated config.toml [meta].version tracked on this node"
    );
    metrics::describe_gauge!(
        "megarest_peer_config_conflict",
        "Whether a concurrent-edit conflict is pending on config.toml or ui-users.toml (1 or 0)"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_rtt_seconds",
        "Active peer QUIC transport path smoothed RTT in seconds"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_cwnd_bytes",
        "Active peer QUIC path congestion window in bytes"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_mtu_bytes",
        "Active peer QUIC path current MTU in bytes"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_lost_packets",
        "Cumulative peer QUIC packets detected lost on active connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_congestion_events",
        "Cumulative peer QUIC congestion events on active connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_udp_tx_datagrams",
        "Cumulative UDP datagrams transmitted on active peer QUIC connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_udp_tx_ios",
        "Cumulative UDP sendmsg syscalls on active peer QUIC connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_udp_rx_datagrams",
        "Cumulative UDP datagrams received on active peer QUIC connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_udp_rx_ios",
        "Cumulative QUIC packets processed on active peer QUIC connection (Quinn udp_rx.ios)"
    );
    metrics::describe_counter!(
        "megarest_config_store_sync_total",
        "ConfigStore write and poll sync operations by backend and result"
    );
    metrics::describe_counter!(
        "megarest_portal_logins_total",
        "User Portal login attempts by authentication method and result"
    );
    metrics::describe_counter!(
        "megarest_portal_invites_total",
        "User Portal single-use invite lifecycle events by result"
    );
    metrics::describe_counter!(
        "megarest_portal_actions_total",
        "User Portal self-service actions by action and result"
    );
    metrics::describe_gauge!(
        "megarest_bcachefs_snapshots_count",
        "Number of managed read-only bcachefs subvolume snapshots per group"
    );
    metrics::describe_gauge!(
        "megarest_bcachefs_snapshot_exclusive_bytes",
        "Cached exclusive CoW bytes referenced by read-only bcachefs snapshots per group"
    );
    metrics::describe_gauge!(
        "megarest_bcachefs_snapshot_last_success_seconds",
        "Unix timestamp of the latest managed bcachefs snapshot per group"
    );

    metrics::describe_gauge!(
        "megarest_repo_disk_bytes",
        "Allocated physical bytes on disk (or S3 object sum)"
    );
    metrics::describe_gauge!(
        "megarest_repo_apparent_bytes",
        "Apparent pack file sizes in bytes"
    );
    metrics::describe_gauge!(
        "megarest_repo_logical_bytes",
        "Total logical live blob bytes in repository"
    );
    metrics::describe_gauge!(
        "megarest_repo_reclaimable_bytes",
        "Estimated reclaimable garbage bytes in repository"
    );
    metrics::describe_gauge!(
        "megarest_repo_snapshot_count",
        "Live snapshot count tracked in repository index"
    );
    metrics::describe_gauge!(
        "megarest_repo_deletes_since_compaction",
        "Deletes recorded since last compaction"
    );
    metrics::describe_gauge!(
        "megarest_repo_last_modified_seconds",
        "Unix timestamp of last repository write or delete"
    );
    metrics::describe_gauge!(
        "megarest_repo_last_compaction_seconds",
        "Unix timestamp of last compaction"
    );
    metrics::describe_gauge!(
        "megarest_repo_compaction_running",
        "Whether compaction is currently running (1 or 0)"
    );

    metrics::describe_histogram!(
        "megarest_writer_batch_size",
        "Group-commit writer batch size in commands"
    );
    metrics::describe_histogram!(
        "megarest_writer_fdatasync_duration_seconds",
        "Pack and delete log fdatasync duration in seconds"
    );
    metrics::describe_counter!(
        "megarest_compaction_reclaimed_bytes_total",
        "Total physical bytes reclaimed by pack compaction"
    );
    metrics::describe_counter!(
        "megarest_punch_hole_reclaimed_bytes_total",
        "Total interior payload bytes punched via FALLOC_FL_PUNCH_HOLE"
    );
    metrics::describe_counter!("megarest_reindex_total", "Total repository reindex runs by trigger");
    metrics::describe_counter!(
        "megarest_cache_requests_total",
        "S3FifoCache lookups by tier (small, main, miss)"
    );
    metrics::describe_gauge!("megarest_cache_bytes", "S3FifoCache occupancy in bytes by queue");
    metrics::describe_counter!(
        "megarest_localfs_fd_cache_requests_total",
        "FdCache file descriptor lookups by result"
    );
    metrics::describe_counter!(
        "megarest_localfs_fd_cache_evictions_total",
        "Total FdCache file descriptor evictions"
    );
    metrics::describe_counter!(
        "megarest_s3_ops_total",
        "S3 object_store operations by group, op, and status"
    );
}

pub fn init_prometheus() -> &'static PrometheusHandle {
    PROM_HANDLE.get_or_init(|| {
        let handle = PrometheusBuilder::new()
            .install_recorder()
            .expect("install global Prometheus metrics recorder");
        describe_all_metrics();
        handle
    })
}

pub fn init_tracing(log_level: &str) {
    TRACING_INIT.get_or_init(|| {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new(if log_level.is_empty() {
                "info"
            } else {
                log_level
            })
        });
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_thread_ids(false)
            .compact();
        let _ = Registry::default().with(filter).with(fmt_layer).try_init();
    });
}

pub fn register_upkeep_hook(hook: &Arc<dyn Fn() + Send + Sync>) {
    let hooks = UPKEEP_HOOKS.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = hooks.lock();
    guard.retain(|w| w.strong_count() > 0);
    guard.push(Arc::downgrade(hook));
}

pub fn run_metrics_upkeep() {
    if let Some(hooks) = UPKEEP_HOOKS.get() {
        let live: Vec<Arc<dyn Fn() + Send + Sync>> = {
            let mut guard = hooks.lock();
            guard.retain(|w| w.strong_count() > 0);
            guard.iter().filter_map(Weak::upgrade).collect()
        };
        for cb in live {
            cb();
        }
    }
    if let Some(h) = PROM_HANDLE.get() {
        h.run_upkeep();
    }
}

pub fn render_metrics() -> String {
    let handle = init_prometheus();
    run_metrics_upkeep();
    handle.render()
}

/// Synchronizes memory-only storage, cache, FD cache, S3 counter, and auth-cache metrics.
///
/// Strictly reads cached `RepoStats` and atomic counters without touching disk or S3.
pub fn refresh_storage_metrics(storage: &StorageManager, auth: &AuthStore) {
    let _ = init_prometheus();
    let d = deltas();
    let mut group_logical: BTreeMap<String, u64> = BTreeMap::new();

    for (rk, st, _is_s3) in storage.all_repo_stats() {
        let g = rk.group;
        let r = rk.repo;
        if !r.starts_with('.') {
            let entry = group_logical.entry(g.clone()).or_insert(0);
            *entry = entry.saturating_add(st.logical_bytes);
        }
        metrics::gauge!("megarest_repo_disk_bytes", "group" => g.clone(), "repo" => r.clone())
            .set(st.allocated_bytes as f64);
        metrics::gauge!("megarest_repo_apparent_bytes", "group" => g.clone(), "repo" => r.clone())
            .set(st.apparent_bytes as f64);
        metrics::gauge!("megarest_repo_logical_bytes", "group" => g.clone(), "repo" => r.clone())
            .set(st.logical_bytes as f64);
        metrics::gauge!("megarest_repo_reclaimable_bytes", "group" => g.clone(), "repo" => r.clone())
            .set(st.reclaimable_bytes() as f64);
        metrics::gauge!("megarest_repo_snapshot_count", "group" => g.clone(), "repo" => r.clone())
            .set(st.snapshot_count as f64);
        metrics::gauge!(
            "megarest_repo_deletes_since_compaction",
            "group" => g.clone(),
            "repo" => r.clone()
        )
        .set(st.deletes_since_compaction as f64);
        metrics::gauge!(
            "megarest_repo_last_modified_seconds",
            "group" => g.clone(),
            "repo" => r.clone()
        )
        .set(st.last_modified_unix as f64);
        metrics::gauge!(
            "megarest_repo_last_compaction_seconds",
            "group" => g.clone(),
            "repo" => r.clone()
        )
        .set(st.last_compaction_unix as f64);
        metrics::gauge!(
            "megarest_repo_compaction_running",
            "group" => g,
            "repo" => r
        )
        .set(if st.compaction_in_progress { 1.0 } else { 0.0 });
    }

    let auth_snap = auth.snapshot();
    for (gname, gcfg) in &auth_snap.groups {
        let logical = group_logical.remove(gname).unwrap_or(0);
        metrics::gauge!("megarest_group_quota_bytes", "group" => gname.clone())
            .set(gcfg.quota_bytes.unwrap_or(0) as f64);
        metrics::gauge!("megarest_group_logical_bytes", "group" => gname.clone())
            .set(logical as f64);
    }
    for (gname, logical) in group_logical {
        metrics::gauge!("megarest_group_quota_bytes", "group" => gname.clone()).set(0.0);
        metrics::gauge!("megarest_group_logical_bytes", "group" => gname).set(logical as f64);
    }
    metrics::gauge!("megarest_fs_free_bytes").set(storage.cached_free_bytes() as f64);

    for m in storage.snapshots().metrics_snapshot() {
        metrics::gauge!("megarest_bcachefs_snapshots_count", "group" => m.group.clone())
            .set(m.snapshots_count as f64);
        metrics::gauge!(
            "megarest_bcachefs_snapshot_exclusive_bytes",
            "group" => m.group.clone()
        )
        .set(m.total_exclusive_bytes as f64);
        metrics::gauge!(
            "megarest_bcachefs_snapshot_last_success_seconds",
            "group" => m.group
        )
        .set(m.last_success_unix as f64);
    }

    let cstats = storage.cache().detailed_stats();
    metrics::gauge!("megarest_cache_bytes", "queue" => "small").set(cstats.small_bytes as f64);
    metrics::gauge!("megarest_cache_bytes", "queue" => "main").set(cstats.main_bytes as f64);
    let dh_small = bump_delta(&d.cache_small, cstats.hits_small);
    if dh_small > 0 {
        metrics::counter!("megarest_cache_requests_total", "tier" => "small").increment(dh_small);
    }
    let dh_main = bump_delta(&d.cache_main, cstats.hits_main);
    if dh_main > 0 {
        metrics::counter!("megarest_cache_requests_total", "tier" => "main").increment(dh_main);
    }
    let d_miss = bump_delta(&d.cache_miss, cstats.misses);
    if d_miss > 0 {
        metrics::counter!("megarest_cache_requests_total", "tier" => "miss").increment(d_miss);
    }

    let fd_stats = storage.fd_cache().stats();
    let d_fd_hit = bump_delta(&d.fd_hits, fd_stats.hits);
    if d_fd_hit > 0 {
        metrics::counter!("megarest_localfs_fd_cache_requests_total", "result" => "hit")
            .increment(d_fd_hit);
    }
    let d_fd_miss = bump_delta(&d.fd_misses, fd_stats.misses);
    if d_fd_miss > 0 {
        metrics::counter!("megarest_localfs_fd_cache_requests_total", "result" => "miss")
            .increment(d_fd_miss);
    }
    let d_fd_ev = bump_delta(&d.fd_evictions, fd_stats.evictions);
    if d_fd_ev > 0 {
        metrics::counter!("megarest_localfs_fd_cache_evictions_total").increment(d_fd_ev);
    }

    let (ah, am, ai) = auth.cache_stats();
    let d_ah = bump_delta(&d.auth_hits, ah);
    if d_ah > 0 {
        metrics::counter!("megarest_auth_cache_total", "result" => "hit").increment(d_ah);
    }
    let d_am = bump_delta(&d.auth_misses, am);
    if d_am > 0 {
        metrics::counter!("megarest_auth_cache_total", "result" => "miss").increment(d_am);
    }
    let d_ai = bump_delta(&d.auth_invalidated, ai);
    if d_ai > 0 {
        metrics::counter!("megarest_auth_cache_total", "result" => "invalidated").increment(d_ai);
    }

    let s3_snap = storage.s3_groups_snapshot();
    let mut prev_s3 = d.s3_ops.lock();
    for (grp, client) in s3_snap.iter() {
        for (op, status, count) in client.counters().snapshot() {
            let k = (grp.clone(), op, status);
            let old = prev_s3.get(&k).copied().unwrap_or(0);
            if count > old {
                metrics::counter!(
                    "megarest_s3_ops_total",
                    "group" => grp.clone(),
                    "op" => op,
                    "status" => status
                )
                .increment(count - old);
                prev_s3.insert(k, count);
            }
        }
    }
}

pub fn record_http_request(
    method: &str,
    status: u16,
    group_post_auth: &str,
    repo_post_auth: &str,
    elapsed_secs: f64,
    bytes_in: u64,
    bytes_out: u64,
) {
    let _ = init_prometheus();
    let status_s = status.to_string();
    metrics::counter!(
        "megarest_http_requests_total",
        "method" => method.to_string(),
        "status" => status_s.clone(),
        "group" => group_post_auth.to_string()
    )
    .increment(1);
    metrics::histogram!(
        "megarest_http_request_duration_seconds",
        "method" => method.to_string(),
        "status" => status_s,
        "group" => group_post_auth.to_string(),
        "repo" => repo_post_auth.to_string()
    )
    .record(elapsed_secs);
    if bytes_in > 0 {
        metrics::counter!(
            "megarest_http_bytes_total",
            "dir" => "in",
            "group" => group_post_auth.to_string()
        )
        .increment(bytes_in);
    }
    if bytes_out > 0 {
        metrics::counter!(
            "megarest_http_bytes_total",
            "dir" => "out",
            "group" => group_post_auth.to_string()
        )
        .increment(bytes_out);
    }
}

pub fn record_ui_login(result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_ui_logins_total", "result" => result).increment(1);
}

pub fn record_compaction_reclaimed(bytes: u64) {
    if bytes > 0 {
        let _ = init_prometheus();
        metrics::counter!("megarest_compaction_reclaimed_bytes_total").increment(bytes);
    }
}

pub fn record_reindex(trigger: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_reindex_total", "trigger" => trigger).increment(1);
}

pub fn record_auth_token_request(result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_auth_token_requests_total", "result" => result).increment(1);
}

pub fn record_quota_rejection(reason: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_quota_rejections_total", "reason" => reason).increment(1);
}

/// Synchronizes memory-only peer replication gauges from a cached [`crate::peer::PeerLinkStatus`].
pub fn refresh_peer_metrics(status: &crate::peer::PeerLinkStatus) {
    use crate::peer::PeerConnectionState;
    let _ = init_prometheus();
    let connected = if status.state == PeerConnectionState::Connected {
        1.0
    } else {
        0.0
    };
    let needs_rebootstrap = if status.state == PeerConnectionState::NeedsRebootstrap {
        1.0
    } else {
        0.0
    };
    metrics::gauge!("megarest_peer_connected").set(connected);
    metrics::gauge!("megarest_peer_rtt_seconds").set(status.rtt_ms.unwrap_or(0.0) / 1000.0);
    metrics::gauge!("megarest_peer_cluster_epoch").set(status.cluster_epoch as f64);
    metrics::gauge!("megarest_peer_standalone_mode")
        .set(if status.standalone_mode { 1.0 } else { 0.0 });
    metrics::gauge!("megarest_peer_needs_rebootstrap").set(needs_rebootstrap);
    metrics::gauge!("megarest_peer_config_version").set(status.config_version as f64);
    metrics::gauge!("megarest_peer_config_conflict").set(
        if status.config_conflict || status.ui_users_conflict {
            1.0
        } else {
            0.0
        },
    );
    let (quic_rtt_s, cwnd, mtu, lost, cong, tx_d, tx_ios, rx_d, rx_ios) = match status.quic_stats {
        Some(qs) => (
            qs.rtt_ms / 1000.0,
            qs.cwnd_bytes as f64,
            qs.current_mtu as f64,
            qs.lost_packets as f64,
            qs.congestion_events as f64,
            qs.udp_tx_datagrams as f64,
            qs.udp_tx_ios as f64,
            qs.udp_rx_datagrams as f64,
            qs.udp_rx_ios as f64,
        ),
        None => (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
    };
    metrics::gauge!("megarest_peer_quic_rtt_seconds").set(quic_rtt_s);
    metrics::gauge!("megarest_peer_quic_cwnd_bytes").set(cwnd);
    metrics::gauge!("megarest_peer_quic_mtu_bytes").set(mtu);
    metrics::gauge!("megarest_peer_quic_lost_packets").set(lost);
    metrics::gauge!("megarest_peer_quic_congestion_events").set(cong);
    metrics::gauge!("megarest_peer_quic_udp_tx_datagrams").set(tx_d);
    metrics::gauge!("megarest_peer_quic_udp_tx_ios").set(tx_ios);
    metrics::gauge!("megarest_peer_quic_udp_rx_datagrams").set(rx_d);
    metrics::gauge!("megarest_peer_quic_udp_rx_ios").set(rx_ios);
}

/// Synchronizes memory-only per-repo replication gauges from a cached [`crate::peer::ReplicationMetricsSnapshot`].
pub fn refresh_replication_metrics(snap: &crate::peer::ReplicationMetricsSnapshot) {
    let _ = init_prometheus();
    for r in &snap.repos {
        metrics::gauge!(
            "megarest_peer_repo_lag_seqs",
            "group" => r.group.clone(),
            "repo" => r.repo.clone()
        )
        .set(r.lag_seqs as f64);
        metrics::gauge!(
            "megarest_peer_repo_unsynced_bytes",
            "group" => r.group.clone(),
            "repo" => r.repo.clone()
        )
        .set(r.unsynced_bytes as f64);
    }
}

pub fn record_peer_replicated(dir: &'static str, blobs: u64, bytes: u64) {
    let _ = init_prometheus();
    if blobs > 0 {
        metrics::counter!("megarest_peer_replicated_blobs_total", "dir" => dir).increment(blobs);
    }
    if bytes > 0 {
        metrics::counter!("megarest_peer_replicated_bytes_total", "dir" => dir).increment(bytes);
    }
}

pub fn record_peer_healed_blob() {
    let _ = init_prometheus();
    metrics::counter!("megarest_peer_healed_blobs_total").increment(1);
}

pub fn record_peer_sync_op(op: &'static str, result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_peer_sync_ops_total", "op" => op, "result" => result).increment(1);
}

pub fn record_config_store_sync(backend: &'static str, result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!(
        "megarest_config_store_sync_total",
        "backend" => backend,
        "result" => result
    )
    .increment(1);
}

pub fn record_portal_login(method: &str, result: &str) {
    let _ = init_prometheus();
    metrics::counter!(
        "megarest_portal_logins_total",
        "method" => method.to_string(),
        "result" => result.to_string()
    )
    .increment(1);
}

pub fn record_portal_invite(result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_portal_invites_total", "result" => result).increment(1);
}

pub fn record_portal_action(action: &'static str, result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!(
        "megarest_portal_actions_total",
        "action" => action,
        "result" => result
    )
    .increment(1);
}
