//! HTTP listener policy, peer metadata, in-flight tracker, and query-redacted request telemetry.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::Notify;

use super::ranges::format_rfc3339_ns;

pub const RECENT_RING_CAPACITY: usize = 512;
pub const ERROR_RING_CAPACITY: usize = 256;
pub const SLOW_RING_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PeerInfo {
    pub is_unix: bool,
    pub remote_ip: Option<IpAddr>,
    pub is_tls: bool,
}

impl PeerInfo {
    pub fn client_ip_label(self) -> String {
        if self.is_unix {
            "unix-local".to_string()
        } else if let Some(ip) = self.remote_ip {
            ip.to_canonical().to_string()
        } else {
            "unknown".to_string()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerKind {
    Http,
    Https,
    Unix,
    UiHttp,
    UiUnix,
    PortalHttp,
    PortalUnix,
}

impl ListenerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Unix => "unix",
            Self::UiHttp => "ui_http",
            Self::UiUnix => "ui_unix",
            Self::PortalHttp => "portal_http",
            Self::PortalUnix => "portal_unix",
        }
    }

    pub const fn is_ui_listener(self) -> bool {
        matches!(self, Self::UiHttp | Self::UiUnix)
    }

    pub const fn is_portal_listener(self) -> bool {
        matches!(self, Self::PortalHttp | Self::PortalUnix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ListenerPolicy {
    pub listener_kind: ListenerKind,
    pub allow_ui: bool,
    pub ui_only: bool,
    pub allow_portal: bool,
    pub portal_only: bool,
}

impl Default for ListenerPolicy {
    fn default() -> Self {
        Self::main_storage(ListenerKind::Http, false)
    }
}

impl ListenerPolicy {
    pub const fn main_storage(listener_kind: ListenerKind, allow_ui: bool) -> Self {
        Self {
            listener_kind,
            allow_ui,
            ui_only: false,
            allow_portal: false,
            portal_only: false,
        }
    }

    pub const fn with_portal(mut self, allow_portal: bool) -> Self {
        self.allow_portal = allow_portal;
        self
    }

    pub const fn ui_only(listener_kind: ListenerKind) -> Self {
        Self {
            listener_kind,
            allow_ui: true,
            ui_only: true,
            allow_portal: false,
            portal_only: false,
        }
    }

    pub const fn portal_only(listener_kind: ListenerKind) -> Self {
        Self {
            listener_kind,
            allow_ui: false,
            ui_only: false,
            allow_portal: true,
            portal_only: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListenerDescription {
    pub address: String,
    pub kind: ListenerKind,
    pub policy: ListenerPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpOp {
    CreateRepo,
    DeleteRepo,
    ListBlobs,
    GetBlob,
    HeadBlob,
    PutBlob,
    DeleteBlob,
    Probe,
    Ui,
    Portal,
    Other,
}

impl HttpOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreateRepo => "create_repo",
            Self::DeleteRepo => "delete_repo",
            Self::ListBlobs => "list_blobs",
            Self::GetBlob => "get_blob",
            Self::HeadBlob => "head_blob",
            Self::PutBlob => "put_blob",
            Self::DeleteBlob => "delete_blob",
            Self::Probe => "probe",
            Self::Ui => "ui",
            Self::Portal => "portal",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestPhaseTimings {
    pub body_read: Option<Duration>,
    pub storage: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestLogEntry {
    pub id: u64,
    pub timestamp_ns: u64,
    pub timestamp_rfc3339: String,
    pub method: String,
    /// Strictly `req.uri().path()` ONLY — query strings are never stored.
    pub path: String,
    pub op: HttpOp,
    pub status: u16,
    pub duration_ms: u64,
    pub duration_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_read_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_read_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_us: Option<u64>,
    pub group: String,
    pub repo: String,
    pub listener_kind: ListenerKind,
    pub client_ip: String,
    pub request_id: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub error_detail: Option<String>,
}

impl RequestLogEntry {
    pub fn bytes_summary(&self) -> String {
        match (self.bytes_in, self.bytes_out) {
            (0, 0) => "-".to_string(),
            (bi, 0) => format!("in {}", crate::config::human_bytes(bi)),
            (0, bo) => format!("out {}", crate::config::human_bytes(bo)),
            (bi, bo) => format!(
                "in {} / out {}",
                crate::config::human_bytes(bi),
                crate::config::human_bytes(bo)
            ),
        }
    }

    pub fn phase_timing_summary(&self) -> Option<String> {
        match (self.body_read_ms, self.storage_ms) {
            (Some(r), Some(s)) => Some(format!("read {r} ms / store {s} ms")),
            (Some(r), None) => Some(format!("read {r} ms")),
            (None, Some(s)) => Some(format!("store {s} ms")),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InFlightRequest {
    pub id: u64,
    pub started_at_ns: u64,
    pub started_at_rfc3339: String,
    pub method: String,
    pub path: String,
    pub listener_kind: ListenerKind,
    pub client_ip: String,
    pub request_id: String,
    pub is_storage: bool,
    pub is_sse: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RequestFilter {
    pub group: Option<String>,
    pub repo: Option<String>,
    pub op: Option<String>,
    pub method: Option<String>,
    pub status_class: Option<String>,
    pub path_prefix: Option<String>,
    pub min_duration_ms: Option<u64>,
    pub limit: Option<usize>,
}

impl RequestFilter {
    pub fn matches(&self, e: &RequestLogEntry) -> bool {
        if let Some(ref g) = self.group
            && !g.is_empty()
            && e.group != *g
        {
            return false;
        }
        if let Some(ref r) = self.repo
            && !r.is_empty()
            && e.repo != *r
        {
            return false;
        }
        if let Some(ref op) = self.op
            && !op.is_empty()
            && !e.op.as_str().eq_ignore_ascii_case(op)
        {
            return false;
        }
        if let Some(ref m) = self.method
            && !m.is_empty()
            && !e.method.eq_ignore_ascii_case(m)
        {
            return false;
        }
        if let Some(ref sc) = self.status_class
            && !sc.is_empty()
        {
            let ok = match sc.as_str() {
                "2xx" => (200..300).contains(&e.status),
                "3xx" => (300..400).contains(&e.status),
                "4xx" => (400..500).contains(&e.status),
                "5xx" => (500..600).contains(&e.status),
                exact => exact.parse::<u16>().is_ok_and(|code| e.status == code),
            };
            if !ok {
                return false;
            }
        }
        if let Some(ref p) = self.path_prefix
            && !p.is_empty()
            && !e.path.starts_with(p)
            && !e.path.contains(p)
        {
            return false;
        }
        if let Some(min_ms) = self.min_duration_ms
            && e.duration_ms < min_ms
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HttpOpCountersSnapshot {
    pub create_repo: u64,
    pub delete_repo: u64,
    pub list_blobs: u64,
    pub get_blob: u64,
    pub head_blob: u64,
    pub put_blob: u64,
    pub delete_blob: u64,
    pub probe: u64,
    pub ui: u64,
    pub portal: u64,
    pub other: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HttpTelemetrySnapshot {
    pub total_requests: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub status_other: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub slow_request_threshold_ms: u64,
    pub active_total: usize,
    pub active_storage: usize,
    pub active_sse: usize,
    pub ops: HttpOpCountersSnapshot,
    pub error_status_counts: BTreeMap<u16, u64>,
    pub in_flight: Vec<InFlightRequest>,
    pub recent: Vec<RequestLogEntry>,
    pub recent_errors: Vec<RequestLogEntry>,
    pub recent_slow: Vec<RequestLogEntry>,
}

#[derive(Default)]
struct AtomicOpCounters {
    create_repo: AtomicU64,
    delete_repo: AtomicU64,
    list_blobs: AtomicU64,
    get_blob: AtomicU64,
    head_blob: AtomicU64,
    put_blob: AtomicU64,
    delete_blob: AtomicU64,
    probe: AtomicU64,
    ui: AtomicU64,
    portal: AtomicU64,
    other: AtomicU64,
}

impl AtomicOpCounters {
    fn inc(&self, op: HttpOp) {
        let ctr = match op {
            HttpOp::CreateRepo => &self.create_repo,
            HttpOp::DeleteRepo => &self.delete_repo,
            HttpOp::ListBlobs => &self.list_blobs,
            HttpOp::GetBlob => &self.get_blob,
            HttpOp::HeadBlob => &self.head_blob,
            HttpOp::PutBlob => &self.put_blob,
            HttpOp::DeleteBlob => &self.delete_blob,
            HttpOp::Probe => &self.probe,
            HttpOp::Ui => &self.ui,
            HttpOp::Portal => &self.portal,
            HttpOp::Other => &self.other,
        };
        ctr.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> HttpOpCountersSnapshot {
        HttpOpCountersSnapshot {
            create_repo: self.create_repo.load(Ordering::Relaxed),
            delete_repo: self.delete_repo.load(Ordering::Relaxed),
            list_blobs: self.list_blobs.load(Ordering::Relaxed),
            get_blob: self.get_blob.load(Ordering::Relaxed),
            head_blob: self.head_blob.load(Ordering::Relaxed),
            put_blob: self.put_blob.load(Ordering::Relaxed),
            delete_blob: self.delete_blob.load(Ordering::Relaxed),
            probe: self.probe.load(Ordering::Relaxed),
            ui: self.ui.load(Ordering::Relaxed),
            portal: self.portal.load(Ordering::Relaxed),
            other: self.other.load(Ordering::Relaxed),
        }
    }
}

pub struct HttpTelemetry {
    slow_request_threshold: Duration,
    next_id: AtomicU64,
    active_requests: AtomicUsize,
    active_storage_requests: AtomicUsize,
    active_sse_streams: AtomicUsize,
    total_requests: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    status_other: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    ops: AtomicOpCounters,
    error_status_counts: Mutex<BTreeMap<u16, u64>>,
    in_flight: Mutex<HashMap<u64, InFlightRequest>>,
    recent: Mutex<VecDeque<RequestLogEntry>>,
    recent_errors: Mutex<VecDeque<RequestLogEntry>>,
    recent_slow: Mutex<VecDeque<RequestLogEntry>>,
    notify: Arc<Notify>,
}

impl Default for HttpTelemetry {
    fn default() -> Self {
        Self::new(Duration::from_millis(500))
    }
}

impl HttpTelemetry {
    pub fn new(slow_request_threshold: Duration) -> Self {
        Self {
            slow_request_threshold,
            next_id: AtomicU64::new(1),
            active_requests: AtomicUsize::new(0),
            active_storage_requests: AtomicUsize::new(0),
            active_sse_streams: AtomicUsize::new(0),
            total_requests: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            status_other: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            ops: AtomicOpCounters::default(),
            error_status_counts: Mutex::new(BTreeMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            recent: Mutex::new(VecDeque::with_capacity(RECENT_RING_CAPACITY)),
            recent_errors: Mutex::new(VecDeque::with_capacity(ERROR_RING_CAPACITY)),
            recent_slow: Mutex::new(VecDeque::with_capacity(SLOW_RING_CAPACITY)),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    pub fn active_counts(&self) -> (usize, usize, usize) {
        (
            self.active_requests.load(Ordering::Relaxed),
            self.active_storage_requests.load(Ordering::Relaxed),
            self.active_sse_streams.load(Ordering::Relaxed),
        )
    }

    #[inline]
    fn sync_in_flight_gauges(&self) {
        metrics::gauge!("megarest_http_in_flight_requests")
            .set(self.active_requests.load(Ordering::Relaxed) as f64);
        metrics::gauge!("megarest_http_in_flight_sse_streams")
            .set(self.active_sse_streams.load(Ordering::Relaxed) as f64);
    }

    pub fn begin_request(
        &self,
        method: &str,
        raw_path: &str,
        peer: PeerInfo,
        policy: ListenerPolicy,
        request_id: &str,
    ) -> InFlightGuard<'_> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let path = sanitize_telemetry_path(raw_path);
        let is_storage = !policy.ui_only
            && (path == "/backup"
                || path.starts_with("/backup/")
                || path == "/t"
                || path.starts_with("/t/"));
        let client_ip = peer.client_ip_label();
        let started_at_ns = now_unix_ns();
        let entry = InFlightRequest {
            id,
            started_at_ns,
            started_at_rfc3339: format_rfc3339_ns(started_at_ns as i64),
            method: method.to_string(),
            path: path.clone(),
            listener_kind: policy.listener_kind,
            client_ip: client_ip.clone(),
            request_id: request_id.to_string(),
            is_storage,
            is_sse: false,
        };

        self.active_requests.fetch_add(1, Ordering::Relaxed);
        if is_storage {
            self.active_storage_requests.fetch_add(1, Ordering::Relaxed);
        }
        self.sync_in_flight_gauges();
        self.in_flight.lock().insert(id, entry);
        self.notify.notify_waiters();

        InFlightGuard {
            telemetry: self,
            id,
            started: Instant::now(),
            method: method.to_string(),
            path,
            listener_kind: policy.listener_kind,
            client_ip,
            request_id: request_id.to_string(),
            is_storage,
            finished: false,
        }
    }

    pub fn begin_sse_stream(
        self: &Arc<Self>,
        raw_path: &str,
        peer: PeerInfo,
        policy: ListenerPolicy,
        request_id: &str,
    ) -> SseStreamGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let path = sanitize_telemetry_path(raw_path);
        let started_at_ns = now_unix_ns();
        let entry = InFlightRequest {
            id,
            started_at_ns,
            started_at_rfc3339: format_rfc3339_ns(started_at_ns as i64),
            method: "GET".to_string(),
            path,
            listener_kind: policy.listener_kind,
            client_ip: peer.client_ip_label(),
            request_id: request_id.to_string(),
            is_storage: false,
            is_sse: true,
        };

        self.active_requests.fetch_add(1, Ordering::Relaxed);
        self.active_sse_streams.fetch_add(1, Ordering::Relaxed);
        self.sync_in_flight_gauges();
        self.in_flight.lock().insert(id, entry);
        self.notify.notify_waiters();

        SseStreamGuard {
            telemetry: Arc::clone(self),
            id,
        }
    }

    fn record_completed(&self, entry: RequestLogEntry, elapsed: Duration) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        match entry.status {
            200..=299 => self.status_2xx.fetch_add(1, Ordering::Relaxed),
            300..=399 => self.status_3xx.fetch_add(1, Ordering::Relaxed),
            400..=499 => self.status_4xx.fetch_add(1, Ordering::Relaxed),
            500..=599 => self.status_5xx.fetch_add(1, Ordering::Relaxed),
            _ => self.status_other.fetch_add(1, Ordering::Relaxed),
        };
        if entry.bytes_in > 0 {
            self.bytes_in.fetch_add(entry.bytes_in, Ordering::Relaxed);
        }
        if entry.bytes_out > 0 {
            self.bytes_out.fetch_add(entry.bytes_out, Ordering::Relaxed);
        }
        self.ops.inc(entry.op);

        if entry.status >= 400 {
            {
                let mut counts = self.error_status_counts.lock();
                *counts.entry(entry.status).or_insert(0) += 1;
            }
            push_bounded(&self.recent_errors, ERROR_RING_CAPACITY, entry.clone());
        }
        if elapsed >= self.slow_request_threshold {
            push_bounded(&self.recent_slow, SLOW_RING_CAPACITY, entry.clone());
        }
        push_bounded(&self.recent, RECENT_RING_CAPACITY, entry);
        self.notify.notify_waiters();
    }

    pub fn in_flight_requests(&self) -> Vec<InFlightRequest> {
        let mut items: Vec<InFlightRequest> = self.in_flight.lock().values().cloned().collect();
        items.sort_by_key(|r| r.id);
        items
    }

    pub fn recent_requests(&self, filter: &RequestFilter) -> Vec<RequestLogEntry> {
        let g = self.recent.lock();
        let limit = filter.limit.unwrap_or(RECENT_RING_CAPACITY);
        g.iter()
            .rev()
            .filter(|e| filter.matches(e))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn recent_errors(&self, limit: usize) -> Vec<RequestLogEntry> {
        self.recent_errors
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn recent_slow(&self, limit: usize) -> Vec<RequestLogEntry> {
        self.recent_slow
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn snapshot(&self, filter: Option<&RequestFilter>) -> HttpTelemetrySnapshot {
        let default_filter = RequestFilter::default();
        let f = filter.unwrap_or(&default_filter);
        let (active_total, active_storage, active_sse) = self.active_counts();
        HttpTelemetrySnapshot {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            status_2xx: self.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.status_5xx.load(Ordering::Relaxed),
            status_other: self.status_other.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            slow_request_threshold_ms: self.slow_request_threshold.as_millis() as u64,
            active_total,
            active_storage,
            active_sse,
            ops: self.ops.snapshot(),
            error_status_counts: self.error_status_counts.lock().clone(),
            in_flight: self.in_flight_requests(),
            recent: self.recent_requests(f),
            recent_errors: self.recent_errors(ERROR_RING_CAPACITY),
            recent_slow: self.recent_slow(SLOW_RING_CAPACITY),
        }
    }
}

pub struct InFlightGuard<'a> {
    telemetry: &'a HttpTelemetry,
    id: u64,
    started: Instant,
    method: String,
    path: String,
    listener_kind: ListenerKind,
    client_ip: String,
    request_id: String,
    is_storage: bool,
    finished: bool,
}

impl<'a> InFlightGuard<'a> {
    pub fn elapsed_secs(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish(
        self,
        status: u16,
        op: HttpOp,
        group: &str,
        repo: &str,
        bytes_in: u64,
        bytes_out: u64,
        error_detail: Option<String>,
    ) {
        self.finish_with_timings(
            status,
            op,
            group,
            repo,
            bytes_in,
            bytes_out,
            error_detail,
            RequestPhaseTimings::default(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_with_timings(
        mut self,
        status: u16,
        op: HttpOp,
        group: &str,
        repo: &str,
        bytes_in: u64,
        bytes_out: u64,
        error_detail: Option<String>,
        timings: RequestPhaseTimings,
    ) {
        self.finished = true;
        let elapsed = self.started.elapsed();
        self.release_active();

        let ts_ns = now_unix_ns();
        let entry = RequestLogEntry {
            id: self.id,
            timestamp_ns: ts_ns,
            timestamp_rfc3339: format_rfc3339_ns(ts_ns as i64),
            method: std::mem::take(&mut self.method),
            path: std::mem::take(&mut self.path),
            op,
            status,
            duration_ms: elapsed.as_millis() as u64,
            duration_us: elapsed.as_micros() as u64,
            body_read_ms: timings.body_read.map(|d| d.as_millis() as u64),
            body_read_us: timings.body_read.map(|d| d.as_micros() as u64),
            storage_ms: timings.storage.map(|d| d.as_millis() as u64),
            storage_us: timings.storage.map(|d| d.as_micros() as u64),
            group: group.to_string(),
            repo: repo.to_string(),
            listener_kind: self.listener_kind,
            client_ip: std::mem::take(&mut self.client_ip),
            request_id: std::mem::take(&mut self.request_id),
            bytes_in,
            bytes_out,
            error_detail,
        };
        self.telemetry.record_completed(entry, elapsed);
    }

    fn release_active(&self) {
        self.telemetry.in_flight.lock().remove(&self.id);
        self.telemetry.active_requests.fetch_sub(1, Ordering::Relaxed);
        if self.is_storage {
            self.telemetry
                .active_storage_requests
                .fetch_sub(1, Ordering::Relaxed);
        }
        self.telemetry.sync_in_flight_gauges();
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.release_active();
            self.telemetry.notify.notify_waiters();
        }
    }
}

pub struct SseStreamGuard {
    telemetry: Arc<HttpTelemetry>,
    id: u64,
}

impl Drop for SseStreamGuard {
    fn drop(&mut self) {
        self.telemetry.in_flight.lock().remove(&self.id);
        self.telemetry.active_requests.fetch_sub(1, Ordering::Relaxed);
        self.telemetry
            .active_sse_streams
            .fetch_sub(1, Ordering::Relaxed);
        self.telemetry.sync_in_flight_gauges();
        self.telemetry.notify.notify_waiters();
    }
}

fn scrub_token_after_prefix(path: &str, prefix: &str) -> Option<String> {
    let rest = path.strip_prefix(prefix)?;
    if rest.is_empty() {
        return Some(path.to_string());
    }
    match rest.split_once('/') {
        Some((_tok, tail)) => Some(format!("{prefix}[redacted]/{tail}")),
        None => Some(format!("{prefix}[redacted]")),
    }
}

#[inline]
pub fn sanitize_telemetry_path(raw: &str) -> String {
    let stripped = raw.split(['?', '#']).next().unwrap_or("");
    if let Some(redacted) = scrub_token_after_prefix(stripped, "/t/") {
        return redacted;
    }
    if let Some(redacted) = scrub_token_after_prefix(stripped, "/portal/invite/") {
        return redacted;
    }
    stripped.to_string()
}

fn push_bounded<T>(q: &Mutex<VecDeque<T>>, cap: usize, item: T) {
    let mut g = q.lock();
    if g.len() >= cap {
        g.pop_front();
    }
    g.push_back(item);
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_strips_queries_tracks_in_flight_errors_and_slow_requests() {
        let tel = Arc::new(HttpTelemetry::new(Duration::from_millis(5)));
        let peer = PeerInfo {
            is_unix: false,
            remote_ip: Some("::ffff:10.1.2.3".parse().unwrap()),
            is_tls: true,
        };
        let policy = ListenerPolicy::main_storage(ListenerKind::Https, false);

        let g1 = tel.begin_request(
            "POST",
            "/backup/hosts/web01/?create=true",
            peer,
            policy,
            "req_1",
        );
        assert_eq!(tel.active_counts(), (1, 1, 0));
        let active = tel.in_flight_requests();
        assert_eq!(active[0].path, "/backup/hosts/web01/");
        assert!(!active[0].path.contains("create=true"));
        assert_eq!(active[0].client_ip, "10.1.2.3");

        drop(g1);
        assert_eq!(tel.active_counts(), (0, 0, 0));

        let sse_g = tel.begin_sse_stream(
            "/status/events",
            peer,
            ListenerPolicy::ui_only(ListenerKind::UiHttp),
            "req_sse",
        );
        assert_eq!(tel.active_counts(), (1, 0, 1));

        let g2 = tel.begin_request(
            "POST",
            "/backup/hosts/web01/data/abcd?secret=1",
            peer,
            policy,
            "req_2",
        );
        assert_eq!(tel.active_counts(), (2, 1, 1));
        std::thread::sleep(Duration::from_millis(10));
        g2.finish(
            403,
            HttpOp::PutBlob,
            "hosts",
            "web01",
            128,
            0,
            Some("forbidden".to_string()),
        );
        drop(sse_g);
        assert_eq!(tel.active_counts(), (0, 0, 0));

        let snap = tel.snapshot(None);
        assert_eq!(snap.total_requests, 1);
        assert_eq!(snap.status_4xx, 1);
        assert_eq!(snap.bytes_in, 128);
        assert_eq!(snap.ops.put_blob, 1);
        assert_eq!(snap.error_status_counts.get(&403).copied(), Some(1));
        assert_eq!(snap.recent[0].path, "/backup/hosts/web01/data/abcd");
        assert_eq!(snap.recent_errors.len(), 1);
        assert_eq!(snap.recent_slow.len(), 1);
    }

    #[test]
    fn telemetry_redacts_capability_tokens_and_portal_invites() {
        assert_eq!(
            sanitize_telemetry_path("/t/mr1_secret_token/laptop/data/abcd?create=true"),
            "/t/[redacted]/laptop/data/abcd"
        );
        assert_eq!(
            sanitize_telemetry_path("/t/mr1_secret_token"),
            "/t/[redacted]"
        );
        assert_eq!(
            sanitize_telemetry_path("/t/mr1_secret_token/"),
            "/t/[redacted]/"
        );
        assert_eq!(sanitize_telemetry_path("/t/"), "/t/");
        assert_eq!(
            sanitize_telemetry_path("/portal/invite/mri1_super_secret?foo=bar"),
            "/portal/invite/[redacted]"
        );
        assert_eq!(
            sanitize_telemetry_path("/portal/invite/mri1_super_secret/accept#frag"),
            "/portal/invite/[redacted]/accept"
        );

        let tel = Arc::new(HttpTelemetry::new(Duration::from_millis(5)));
        let peer = PeerInfo::default();
        let policy = ListenerPolicy::main_storage(ListenerKind::Https, false);
        let g = tel.begin_request(
            "POST",
            "/t/mr1_never_leak_this_token/laptop/snapshots/1234",
            peer,
            policy,
            "req_tok",
        );
        assert_eq!(tel.active_counts(), (1, 1, 0));
        let in_flight = tel.in_flight_requests();
        assert_eq!(in_flight[0].path, "/t/[redacted]/laptop/snapshots/1234");
        assert!(!in_flight[0].path.contains("mr1_never_leak_this_token"));
        g.finish(
            403,
            HttpOp::PutBlob,
            "alice",
            "laptop",
            0,
            0,
            Some("forbidden".into()),
        );
        let snap = tel.snapshot(None);
        let json = serde_json::to_string(&snap).unwrap();
        assert!(!json.contains("mr1_never_leak_this_token"));
    }

    #[test]
    fn telemetry_records_optional_phase_timings_and_summaries() {
        let tel = Arc::new(HttpTelemetry::new(Duration::from_millis(500)));
        let peer = PeerInfo::default();
        let policy = ListenerPolicy::main_storage(ListenerKind::Unix, false);

        let g_timed = tel.begin_request("POST", "/backup/g/r/data/abcd", peer, policy, "req_timed");
        g_timed.finish_with_timings(
            200,
            HttpOp::PutBlob,
            "g",
            "r",
            2 * 1024 * 1024,
            0,
            None,
            RequestPhaseTimings {
                body_read: Some(Duration::from_micros(42_500)),
                storage: Some(Duration::from_micros(7_250)),
            },
        );

        let g_untimed = tel.begin_request("GET", "/backup/g/r/config", peer, policy, "req_plain");
        g_untimed.finish(200, HttpOp::GetBlob, "g", "r", 0, 512, None);

        let snap = tel.snapshot(None);
        let timed = &snap.recent[1];
        assert_eq!(timed.body_read_ms, Some(42));
        assert_eq!(timed.body_read_us, Some(42_500));
        assert_eq!(timed.storage_ms, Some(7));
        assert_eq!(timed.storage_us, Some(7_250));
        assert_eq!(timed.bytes_summary(), "in 2.00 MiB");
        assert_eq!(
            timed.phase_timing_summary().as_deref(),
            Some("read 42 ms / store 7 ms")
        );

        let plain = &snap.recent[0];
        assert_eq!(plain.body_read_ms, None);
        assert_eq!(plain.storage_ms, None);
        assert_eq!(plain.bytes_summary(), "out 512 B");
        assert_eq!(plain.phase_timing_summary(), None);

        let plain_json = serde_json::to_string(plain).unwrap();
        assert!(!plain_json.contains("body_read_ms"));
        assert!(!plain_json.contains("storage_ms"));

        let timed_json = serde_json::to_string(timed).unwrap();
        assert!(timed_json.contains("\"body_read_ms\":42"));
        assert!(timed_json.contains("\"storage_us\":7250"));
    }
}
