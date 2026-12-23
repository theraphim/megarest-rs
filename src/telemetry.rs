//! Prometheus metrics registry, memory-only upkeep refresh, and `tracing` initialization.
//!
//! `render_metrics()` strictly reads atomic counters and cached in-memory `RepoStats`
//! snapshots — zero S3 network listings and zero filesystem walks ever execute on `/metrics`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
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
    proc_nvcsw: AtomicU64,
    proc_nivcsw: AtomicU64,
    peer_fetch_chunks: Mutex<HashMap<String, (u64, u64)>>,
    s3_ops: Mutex<HashMap<(String, &'static str, &'static str), u64>>,
}

static DELTAS: OnceLock<DeltaTracker> = OnceLock::new();

fn deltas() -> &'static DeltaTracker {
    DELTAS.get_or_init(DeltaTracker::default)
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct ProcessResourceStats {
    pub cpu_user_secs: f64,
    pub cpu_sys_secs: f64,
    pub cpu_user_pct: f64,
    pub cpu_sys_pct: f64,
    pub voluntary_ctx_switches: u64,
    pub involuntary_ctx_switches: u64,
    pub rss_bytes: u64,
}

struct ProcCpuTracker {
    prev_at: Instant,
    prev_user_secs: f64,
    prev_sys_secs: f64,
    last_user_pct: f64,
    last_sys_pct: f64,
}

static PROC_CPU_TRACKER: OnceLock<Mutex<Option<ProcCpuTracker>>> = OnceLock::new();

#[cfg(target_os = "linux")]
fn read_linux_rss_bytes() -> u64 {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let Some(pages) = statm.split_whitespace().nth(1).and_then(|s| s.parse::<u64>().ok()) else {
        return 0;
    };
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size > 0 {
        pages.saturating_mul(page_size as u64)
    } else {
        0
    }
}

#[cfg(not(target_os = "linux"))]
fn read_linux_rss_bytes() -> u64 {
    0
}

#[cfg(unix)]
fn raw_rusage_self() -> (f64, f64, u64, u64) {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    if rc != 0 {
        return (0.0, 0.0, 0, 0);
    }
    let user = (ru.ru_utime.tv_sec as f64) + (ru.ru_utime.tv_usec as f64) / 1_000_000.0;
    let sys = (ru.ru_stime.tv_sec as f64) + (ru.ru_stime.tv_usec as f64) / 1_000_000.0;
    let nvcsw = u64::try_from(ru.ru_nvcsw).unwrap_or(0);
    let nivcsw = u64::try_from(ru.ru_nivcsw).unwrap_or(0);
    (user, sys, nvcsw, nivcsw)
}

#[cfg(not(unix))]
fn raw_rusage_self() -> (f64, f64, u64, u64) {
    (0.0, 0.0, 0, 0)
}

/// Samples process user/system CPU time, rolling CPU percentage (2s minimum window),
/// context switches, and resident memory bytes without blocking or spawning subprocesses.
pub fn sample_process_resources() -> ProcessResourceStats {
    const MIN_SAMPLE_WINDOW: Duration = Duration::from_secs(2);
    let (cpu_user_secs, cpu_sys_secs, voluntary_ctx_switches, involuntary_ctx_switches) =
        raw_rusage_self();
    let rss_bytes = read_linux_rss_bytes();
    let now = Instant::now();

    let tracker_lock = PROC_CPU_TRACKER.get_or_init(|| Mutex::new(None));
    let (cpu_user_pct, cpu_sys_pct) = {
        let mut guard = tracker_lock.lock();
        match guard.as_mut() {
            Some(t) => {
                let elapsed = now.saturating_duration_since(t.prev_at);
                if elapsed >= MIN_SAMPLE_WINDOW {
                    let dt = elapsed.as_secs_f64();
                    if dt > 0.0 {
                        t.last_user_pct =
                            ((cpu_user_secs - t.prev_user_secs).max(0.0) / dt) * 100.0;
                        t.last_sys_pct = ((cpu_sys_secs - t.prev_sys_secs).max(0.0) / dt) * 100.0;
                    }
                    t.prev_at = now;
                    t.prev_user_secs = cpu_user_secs;
                    t.prev_sys_secs = cpu_sys_secs;
                }
                (t.last_user_pct, t.last_sys_pct)
            }
            None => {
                *guard = Some(ProcCpuTracker {
                    prev_at: now,
                    prev_user_secs: cpu_user_secs,
                    prev_sys_secs: cpu_sys_secs,
                    last_user_pct: 0.0,
                    last_sys_pct: 0.0,
                });
                (0.0, 0.0)
            }
        }
    };

    ProcessResourceStats {
        cpu_user_secs,
        cpu_sys_secs,
        cpu_user_pct,
        cpu_sys_pct,
        voluntary_ctx_switches,
        involuntary_ctx_switches,
        rss_bytes,
    }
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
        "Whether PQC QUIC peer transport is currently connected per peer (1 or 0)"
    );
    metrics::describe_gauge!(
        "megarest_peer_rtt_seconds",
        "Latest peer QUIC ping round-trip time in seconds per peer"
    );
    metrics::describe_gauge!(
        "megarest_group_epoch",
        "Current per-group fencing epoch from .peer-state.redb"
    );
    metrics::describe_gauge!(
        "megarest_group_needs_rebootstrap",
        "Whether a replicated group requires rebootstrap due to epoch mismatch (1 or 0)"
    );
    metrics::describe_gauge!(
        "megarest_group_replicas_total",
        "Configured non-fenced replica count per group and role (active, passive, archive)"
    );
    metrics::describe_gauge!(
        "megarest_group_replicas_healthy",
        "Healthy connected non-fenced replica count per group and role (active, passive, archive)"
    );
    metrics::describe_gauge!(
        "megarest_peer_repo_lag_seqs",
        "Per-peer, per-repository replication sequence lag relative to peer max_local_seq"
    );
    metrics::describe_gauge!(
        "megarest_peer_repo_unsynced_bytes",
        "Per-peer, per-repository queued unsynced payload bytes awaiting inbound pull"
    );
    metrics::describe_counter!(
        "megarest_peer_replicated_blobs_total",
        "Blobs transferred over peer replication transport by peer and direction"
    );
    metrics::describe_counter!(
        "megarest_peer_replicated_bytes_total",
        "Bytes transferred over peer replication transport by peer and direction"
    );
    metrics::describe_counter!(
        "megarest_peer_healed_blobs_total",
        "Corrupt local pack blobs transparently healed from peer"
    );
    metrics::describe_counter!(
        "megarest_peer_2pc_ops_total",
        "N-active 2PC coordination operations by op and result"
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
        "megarest_peer_quic_min_rtt_seconds",
        "Active peer QUIC transport path minimum observed RTT in seconds"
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
        "megarest_peer_quic_sent_packets",
        "Cumulative packets transmitted on active peer QUIC connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_lost_packets",
        "Cumulative peer QUIC packets detected lost on active connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_lost_bytes",
        "Cumulative peer QUIC payload/packet bytes detected lost on active connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_congestion_events",
        "Cumulative peer QUIC congestion events on active connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_black_holes_detected",
        "Cumulative peer QUIC PMTUD black holes detected on active connection"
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
        "megarest_peer_quic_udp_tx_bytes",
        "Cumulative UDP datagram bytes transmitted on active peer QUIC connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_udp_rx_datagrams",
        "Cumulative UDP datagrams received on active peer QUIC connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_udp_rx_ios",
        "Cumulative QUIC packets processed on active peer QUIC connection (Quinn udp_rx.ios)"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_udp_rx_bytes",
        "Cumulative UDP datagram bytes received on active peer QUIC connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_frames",
        "Cumulative peer QUIC frames by direction and frame type on active connection"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_tx_bytes_per_second",
        "Rolling peer QUIC UDP TX rate in bytes/sec over last >=2s sample window"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_rx_bytes_per_second",
        "Rolling peer QUIC UDP RX rate in bytes/sec over last >=2s sample window"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_loss_ratio",
        "Rolling peer QUIC packet loss percentage over last >=2s sample window"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_tx_dgrams_per_io",
        "Rolling peer QUIC UDP TX datagrams per sendmsg IO syscall (GSO batch size)"
    );
    metrics::describe_gauge!(
        "megarest_peer_quic_rx_dgrams_per_tx_ack",
        "Rolling peer QUIC RX datagrams acknowledged per outgoing ACK frame"
    );
    metrics::describe_gauge!(
        "megarest_peer_udp_socket_rcvbuf_bytes",
        "Kernel SO_RCVBUF size on active peer UDP socket(s)"
    );
    metrics::describe_gauge!(
        "megarest_peer_udp_socket_sndbuf_bytes",
        "Kernel SO_SNDBUF size on active peer UDP socket(s)"
    );
    metrics::describe_gauge!(
        "megarest_peer_udp_socket_rmem_alloc_bytes",
        "Kernel SO_MEMINFO queued receive bytes on peer UDP socket(s)"
    );
    metrics::describe_gauge!(
        "megarest_peer_udp_socket_wmem_alloc_bytes",
        "Kernel SO_MEMINFO queued transmit bytes on peer UDP socket(s)"
    );
    metrics::describe_gauge!(
        "megarest_peer_udp_socket_drops",
        "Kernel SO_MEMINFO cumulative UDP receive buffer drops on peer UDP socket(s)"
    );
    metrics::describe_gauge!(
        "megarest_peer_fetch_in_flight",
        "Currently active FetchBlob streams by replication direction"
    );
    metrics::describe_counter!(
        "megarest_peer_fetch_chunks_total",
        "Cumulative FetchBlob chunks read or written by replication direction"
    );
    metrics::describe_gauge!(
        "megarest_peer_fetch_stage_seconds",
        "Cumulative wall-clock seconds spent per FetchBlob pipeline stage by direction"
    );
    metrics::describe_gauge!(
        "megarest_process_cpu_user_seconds",
        "Total megarest process user-space CPU time in seconds (getrusage)"
    );
    metrics::describe_gauge!(
        "megarest_process_cpu_system_seconds",
        "Total megarest process kernel CPU time in seconds (getrusage)"
    );
    metrics::describe_gauge!(
        "megarest_process_cpu_user_percent",
        "Rolling megarest user-space CPU utilization percentage of one core"
    );
    metrics::describe_gauge!(
        "megarest_process_cpu_system_percent",
        "Rolling megarest kernel CPU utilization percentage of one core"
    );
    metrics::describe_gauge!(
        "megarest_process_resident_memory_bytes",
        "Megarest process resident set size (RSS) in bytes"
    );
    metrics::describe_counter!(
        "megarest_process_ctx_switches_total",
        "Cumulative megarest process context switches by kind"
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
    refresh_process_metrics();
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
        if !gcfg.is_hosted() {
            continue;
        }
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

pub fn record_writer_batch_size(count: usize) {
    let _ = init_prometheus();
    metrics::histogram!("megarest_writer_batch_size").record(count as f64);
}

pub fn record_writer_fdatasync(dur: Duration) {
    let _ = init_prometheus();
    metrics::histogram!("megarest_writer_fdatasync_duration_seconds").record(dur.as_secs_f64());
}

pub fn record_punch_hole_reclaimed(bytes: u64) {
    if bytes > 0 {
        let _ = init_prometheus();
        metrics::counter!("megarest_punch_hole_reclaimed_bytes_total").increment(bytes);
    }
}

pub fn record_auth_token_request(result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_auth_token_requests_total", "result" => result).increment(1);
}

pub fn record_quota_rejection(reason: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_quota_rejections_total", "reason" => reason).increment(1);
}

/// Refreshes process CPU time/utilization, context switches, and RSS gauges.
pub fn refresh_process_metrics() {
    let _ = init_prometheus();
    let r = sample_process_resources();
    metrics::gauge!("megarest_process_cpu_user_seconds").set(r.cpu_user_secs);
    metrics::gauge!("megarest_process_cpu_system_seconds").set(r.cpu_sys_secs);
    metrics::gauge!("megarest_process_cpu_user_percent").set(r.cpu_user_pct);
    metrics::gauge!("megarest_process_cpu_system_percent").set(r.cpu_sys_pct);
    metrics::gauge!("megarest_process_resident_memory_bytes").set(r.rss_bytes as f64);

    let d = deltas();
    let dnvcsw = bump_delta(&d.proc_nvcsw, r.voluntary_ctx_switches);
    metrics::counter!("megarest_process_ctx_switches_total", "kind" => "voluntary")
        .increment(dnvcsw);
    let dnivcsw = bump_delta(&d.proc_nivcsw, r.involuntary_ctx_switches);
    metrics::counter!("megarest_process_ctx_switches_total", "kind" => "involuntary")
        .increment(dnivcsw);
}

/// Synchronizes memory-only per-peer replication gauges from a cached [`crate::peer::PeerLinkStatus`].
pub fn refresh_peer_metrics(status: &crate::peer::PeerLinkStatus) {
    use crate::peer::PeerConnectionState;
    let _ = init_prometheus();
    let peer = status.peer_name.clone();
    let connected = if status.state == PeerConnectionState::Connected {
        1.0
    } else {
        0.0
    };
    metrics::gauge!("megarest_peer_connected", "peer" => peer.clone()).set(connected);
    metrics::gauge!("megarest_peer_rtt_seconds", "peer" => peer.clone())
        .set(status.rtt_ms.unwrap_or(0.0) / 1000.0);
    metrics::gauge!("megarest_peer_config_version", "peer" => peer.clone())
        .set(status.config_version as f64);
    metrics::gauge!("megarest_peer_config_conflict", "peer" => peer.clone()).set(
        if status.config_conflict || status.ui_users_conflict {
            1.0
        } else {
            0.0
        },
    );

    let qs = status.quic_stats.unwrap_or_default();
    metrics::gauge!("megarest_peer_quic_rtt_seconds", "peer" => peer.clone())
        .set(qs.rtt_ms / 1000.0);
    metrics::gauge!("megarest_peer_quic_min_rtt_seconds", "peer" => peer.clone())
        .set(qs.min_rtt_ms / 1000.0);
    metrics::gauge!("megarest_peer_quic_cwnd_bytes", "peer" => peer.clone())
        .set(qs.cwnd_bytes as f64);
    metrics::gauge!("megarest_peer_quic_mtu_bytes", "peer" => peer.clone())
        .set(qs.current_mtu as f64);
    metrics::gauge!("megarest_peer_quic_sent_packets", "peer" => peer.clone())
        .set(qs.sent_packets as f64);
    metrics::gauge!("megarest_peer_quic_lost_packets", "peer" => peer.clone())
        .set(qs.lost_packets as f64);
    metrics::gauge!("megarest_peer_quic_lost_bytes", "peer" => peer.clone())
        .set(qs.lost_bytes as f64);
    metrics::gauge!("megarest_peer_quic_congestion_events", "peer" => peer.clone())
        .set(qs.congestion_events as f64);
    metrics::gauge!("megarest_peer_quic_black_holes_detected", "peer" => peer.clone())
        .set(qs.black_holes_detected as f64);
    metrics::gauge!("megarest_peer_quic_udp_tx_datagrams", "peer" => peer.clone())
        .set(qs.udp_tx_datagrams as f64);
    metrics::gauge!("megarest_peer_quic_udp_tx_ios", "peer" => peer.clone())
        .set(qs.udp_tx_ios as f64);
    metrics::gauge!("megarest_peer_quic_udp_tx_bytes", "peer" => peer.clone())
        .set(qs.udp_tx_bytes as f64);
    metrics::gauge!("megarest_peer_quic_udp_rx_datagrams", "peer" => peer.clone())
        .set(qs.udp_rx_datagrams as f64);
    metrics::gauge!("megarest_peer_quic_udp_rx_ios", "peer" => peer.clone())
        .set(qs.udp_rx_ios as f64);
    metrics::gauge!("megarest_peer_quic_udp_rx_bytes", "peer" => peer.clone())
        .set(qs.udp_rx_bytes as f64);

    for (dir, frame, val) in [
        ("tx", "stream", qs.tx_stream_frames),
        ("rx", "stream", qs.rx_stream_frames),
        ("tx", "acks", qs.tx_acks),
        ("rx", "acks", qs.rx_acks),
        ("tx", "data_blocked", qs.tx_data_blocked),
        ("rx", "data_blocked", qs.rx_data_blocked),
        ("tx", "stream_data_blocked", qs.tx_stream_data_blocked),
        ("rx", "stream_data_blocked", qs.rx_stream_data_blocked),
        ("tx", "max_data", qs.tx_max_data),
        ("rx", "max_data", qs.rx_max_data),
        ("tx", "max_stream_data", qs.tx_max_stream_data),
        ("rx", "max_stream_data", qs.rx_max_stream_data),
        ("tx", "reset_stream", qs.tx_reset_stream),
        ("rx", "reset_stream", qs.rx_reset_stream),
    ] {
        metrics::gauge!(
            "megarest_peer_quic_frames",
            "peer" => peer.clone(),
            "dir" => dir,
            "frame" => frame
        )
        .set(val as f64);
    }

    let qr = status.quic_rates.unwrap_or_default();
    metrics::gauge!("megarest_peer_quic_tx_bytes_per_second", "peer" => peer.clone())
        .set(qr.tx_bytes_per_sec);
    metrics::gauge!("megarest_peer_quic_rx_bytes_per_second", "peer" => peer.clone())
        .set(qr.rx_bytes_per_sec);
    metrics::gauge!("megarest_peer_quic_loss_ratio", "peer" => peer.clone()).set(qr.loss_pct);
    metrics::gauge!("megarest_peer_quic_tx_dgrams_per_io", "peer" => peer.clone())
        .set(qr.tx_dgrams_per_io);
    metrics::gauge!("megarest_peer_quic_rx_dgrams_per_tx_ack", "peer" => peer.clone())
        .set(qr.rx_dgrams_per_tx_ack);

    let ss = status.socket_stats.unwrap_or_default();
    metrics::gauge!("megarest_peer_udp_socket_rcvbuf_bytes", "peer" => peer.clone())
        .set(ss.rcvbuf_bytes as f64);
    metrics::gauge!("megarest_peer_udp_socket_sndbuf_bytes", "peer" => peer.clone())
        .set(ss.sndbuf_bytes as f64);
    metrics::gauge!("megarest_peer_udp_socket_rmem_alloc_bytes", "peer" => peer.clone())
        .set(ss.rmem_alloc_bytes as f64);
    metrics::gauge!("megarest_peer_udp_socket_wmem_alloc_bytes", "peer" => peer.clone())
        .set(ss.wmem_alloc_bytes as f64);
    metrics::gauge!("megarest_peer_udp_socket_drops", "peer" => peer).set(ss.drops as f64);
}

/// Synchronizes memory-only per-peer gauges for all configured peer slots.
pub fn refresh_all_peer_metrics(statuses: &[crate::peer::PeerLinkStatus]) {
    let _ = init_prometheus();
    for status in statuses {
        refresh_peer_metrics(status);
    }
}

/// Zeroes live gauges and clears delta tracking for a peer removed via `peers.toml` reload.
pub fn zero_removed_peer_metrics(peer_name: &str) {
    let _ = init_prometheus();
    let peer = peer_name.to_owned();
    metrics::gauge!("megarest_peer_connected", "peer" => peer.clone()).set(0.0);
    metrics::gauge!(
        "megarest_peer_fetch_in_flight",
        "peer" => peer.clone(),
        "dir" => "in"
    )
    .set(0.0);
    metrics::gauge!(
        "megarest_peer_fetch_in_flight",
        "peer" => peer,
        "dir" => "out"
    )
    .set(0.0);
    deltas().peer_fetch_chunks.lock().remove(peer_name);
}

/// Synchronizes per-group epoch, rebootstrap, and replica health gauges for hosted local groups.
/// Updates per-group epoch, rebootstrap, and replica health gauges for one role.
pub fn refresh_group_metrics(
    group: &str,
    epoch: u64,
    needs_rebootstrap: bool,
    role: &'static str,
    total: u64,
    healthy: u64,
) {
    let _ = init_prometheus();
    metrics::gauge!("megarest_group_epoch", "group" => group.to_owned()).set(epoch as f64);
    metrics::gauge!("megarest_group_needs_rebootstrap", "group" => group.to_owned())
        .set(if needs_rebootstrap { 1.0 } else { 0.0 });
    metrics::gauge!(
        "megarest_group_replicas_total",
        "group" => group.to_owned(),
        "role" => role
    )
    .set(total as f64);
    metrics::gauge!(
        "megarest_group_replicas_healthy",
        "group" => group.to_owned(),
        "role" => role
    )
    .set(healthy as f64);
}

pub fn refresh_group_replication_metrics(
    auth: &crate::auth::CompiledAuth,
    repl: &crate::peer::PeerReplicationEngine,
    statuses: &[crate::peer::PeerLinkStatus],
) {
    use crate::auth::{EffectiveBackend, GroupLocalRole};
    use crate::peer::{PeerConnectionState, PeerGroupRole};

    let _ = init_prometheus();
    let status_by_peer: HashMap<&str, &crate::peer::PeerLinkStatus> = statuses
        .iter()
        .map(|s| (s.peer_name.as_str(), s))
        .collect();
    let peers_guard = repl.peers_config().load();
    let peers_ref = (**peers_guard).as_ref();

    for (gname, g) in &auth.groups {
        if !g.is_hosted() || !matches!(g.backend, EffectiveBackend::Local { .. }) {
            continue;
        }
        let epoch_state = repl.group_epoch_state(gname);
        metrics::gauge!("megarest_group_epoch", "group" => gname.clone())
            .set(epoch_state.group_epoch as f64);
        metrics::gauge!("megarest_group_needs_rebootstrap", "group" => gname.clone())
            .set(if epoch_state.needs_rebootstrap { 1.0 } else { 0.0 });

        let mut total = [0u64; 3]; // [active, passive, archive]
        let mut healthy = [0u64; 3];

        let local_idx = match g.local_role {
            GroupLocalRole::Active => Some(0usize),
            GroupLocalRole::Passive => Some(1usize),
            GroupLocalRole::Archive => Some(2usize),
            GroupLocalRole::NotHosted => None,
        };
        if let Some(idx) = local_idx {
            total[idx] += 1;
            if !epoch_state.needs_rebootstrap {
                healthy[idx] += 1;
            }
        }

        for assign in &g.peer_assignments {
            if epoch_state.fenced_peers.contains(&assign.peer_name) {
                continue;
            }
            let idx = match assign.role {
                PeerGroupRole::Active => 0usize,
                PeerGroupRole::PassiveTarget | PeerGroupRole::PassiveSource => {
                    let is_archive = g.archive_nodes.iter().any(|n| n == &assign.peer_name)
                        || peers_ref
                            .and_then(|c| c.peer(&assign.peer_name))
                            .and_then(|p| p.group_mapping_by_local(gname))
                            .is_some_and(|m| m.ignore_deletes);
                    if is_archive { 2usize } else { 1usize }
                }
            };
            total[idx] += 1;

            let is_healthy = status_by_peer
                .get(assign.peer_name.as_str())
                .is_some_and(|st| {
                    if st.state != PeerConnectionState::Connected {
                        return false;
                    }
                    match st
                        .peer_group_hellos
                        .iter()
                        .find(|gh| gh.group == *gname)
                        .or_else(|| {
                            st.peer_group_hellos
                                .iter()
                                .find(|gh| gh.group == assign.remote_group)
                        }) {
                        Some(gh) => !gh.fenced && gh.group_epoch <= epoch_state.group_epoch,
                        None => true,
                    }
                });
            if is_healthy {
                healthy[idx] += 1;
            }
        }

        for (idx, role) in ["active", "passive", "archive"].into_iter().enumerate() {
            refresh_group_metrics(
                gname,
                epoch_state.group_epoch,
                epoch_state.needs_rebootstrap,
                role,
                total[idx],
                healthy[idx],
            );
        }
    }
}

/// Synchronizes per-peer `FetchBlob` pipeline in-flight, chunk, and stage duration metrics.
pub fn refresh_peer_pipeline_metrics(snap: &crate::peer::PeerPipelineStageSnapshot) {
    let _ = init_prometheus();
    let mut prev_chunks = deltas().peer_fetch_chunks.lock();
    for (peer_name, stats) in &snap.by_peer {
        metrics::gauge!(
            "megarest_peer_fetch_in_flight",
            "peer" => peer_name.clone(),
            "dir" => "out"
        )
        .set(stats.out_in_flight as f64);
        metrics::gauge!(
            "megarest_peer_fetch_in_flight",
            "peer" => peer_name.clone(),
            "dir" => "in"
        )
        .set(stats.in_in_flight as f64);

        let entry = prev_chunks.entry(peer_name.clone()).or_insert((0, 0));
        let d_out = if stats.out_chunks > entry.0 {
            let delta = stats.out_chunks - entry.0;
            entry.0 = stats.out_chunks;
            delta
        } else {
            0
        };
        let d_in = if stats.in_read_chunks > entry.1 {
            let delta = stats.in_read_chunks - entry.1;
            entry.1 = stats.in_read_chunks;
            delta
        } else {
            0
        };
        metrics::counter!(
            "megarest_peer_fetch_chunks_total",
            "peer" => peer_name.clone(),
            "dir" => "out"
        )
        .increment(d_out);
        metrics::counter!(
            "megarest_peer_fetch_chunks_total",
            "peer" => peer_name.clone(),
            "dir" => "in"
        )
        .increment(d_in);

        for (dir, stage, us) in [
            ("out", "open_index", stats.out_open_index_us),
            ("out", "disk_read", stats.out_disk_read_us),
            ("out", "quic_write", stats.out_quic_write_us),
            ("out", "finish", stats.out_finish_us),
            ("in", "rpc_header", stats.in_rpc_header_us),
            ("in", "quic_read", stats.in_quic_read_us),
            ("in", "stage_write", stats.in_stage_write_us),
            ("in", "commit", stats.in_commit_us),
        ] {
            metrics::gauge!(
                "megarest_peer_fetch_stage_seconds",
                "peer" => peer_name.clone(),
                "dir" => dir,
                "stage" => stage
            )
            .set(us as f64 / 1_000_000.0);
        }
    }
}

/// Synchronizes memory-only per-peer, per-repo replication gauges from a cached [`crate::peer::ReplicationMetricsSnapshot`].
pub fn refresh_replication_metrics(snap: &crate::peer::ReplicationMetricsSnapshot) {
    let _ = init_prometheus();
    for r in &snap.repos {
        metrics::gauge!(
            "megarest_peer_repo_lag_seqs",
            "peer" => r.peer_name.clone(),
            "group" => r.group.clone(),
            "repo" => r.repo.clone()
        )
        .set(r.lag_seqs as f64);
        metrics::gauge!(
            "megarest_peer_repo_unsynced_bytes",
            "peer" => r.peer_name.clone(),
            "group" => r.group.clone(),
            "repo" => r.repo.clone()
        )
        .set(r.unsynced_bytes as f64);
    }
}

pub fn record_peer_replicated(peer_name: &str, dir: &'static str, blobs: u64, bytes: u64) {
    let _ = init_prometheus();
    if blobs > 0 {
        metrics::counter!(
            "megarest_peer_replicated_blobs_total",
            "peer" => peer_name.to_owned(),
            "dir" => dir
        )
        .increment(blobs);
    }
    if bytes > 0 {
        metrics::counter!(
            "megarest_peer_replicated_bytes_total",
            "peer" => peer_name.to_owned(),
            "dir" => dir
        )
        .increment(bytes);
    }
}

pub fn record_peer_healed_blob(peer_name: &str) {
    let _ = init_prometheus();
    metrics::counter!(
        "megarest_peer_healed_blobs_total",
        "peer" => peer_name.to_owned()
    )
    .increment(1);
}

pub fn record_peer_2pc_op(op: &'static str, result: &'static str) {
    let _ = init_prometheus();
    metrics::counter!("megarest_peer_2pc_ops_total", "op" => op, "result" => result).increment(1);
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
