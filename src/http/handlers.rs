//! Pure restic REST v2 API handler, unauthenticated `/healthz` + `/metrics`, and `UiRouter` hook.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, RANGE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::auth::{
    AuthError, AuthStore, EffectiveBackend, GroupLocalRole, RequiredPerm, TokenAuthError,
};
use crate::config::{PortalConfig, RedactedConfigSummary, UiConfig};
use crate::config_store::ConfigStore;
use crate::peer::{PeerReplicationEngine, SyncOpError};
use crate::reload::Reloader;
use crate::storage::fd_cache::statvfs;
use crate::storage::multi_repo::{RepoGuard, StorageManager};
use crate::storage::{
    BlobEntry, ObjectId, ObjectKind, ObjectRepo, StorageError, parse_hex_sha256,
    validate_repo_or_group_name,
};
use crate::telemetry;

use super::ranges::{RangeError, RangeOutcome, parse_single_byte_range};
use super::telemetry::{
    HttpOp, HttpTelemetry, ListenerDescription, ListenerKind, ListenerPolicy, PeerInfo,
    RequestPhaseTimings,
};

const MAX_UI_BODY_BYTES: usize = 16 * 1024 * 1024;
const RESTIC_V1_MIME: &str = "application/vnd.x.restic.rest.v1";
const RESTIC_V2_MIME: &str = "application/vnd.x.restic.rest.v2";

pub type UiBoxFuture<'a> =
    Pin<Box<dyn std::future::Future<Output = Response<MegaBody>> + Send + 'a>>;

pub trait UiRouter: Send + Sync + 'static {
    fn handle(
        &self,
        state: Arc<AppState>,
        req: Request<Bytes>,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: String,
    ) -> UiBoxFuture<'static>;
}

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<StorageManager>,
    pub auth: Arc<AuthStore>,
    pub reloader: Arc<Reloader>,
    pub http_telemetry: Arc<HttpTelemetry>,
    pub ui_config: Arc<UiConfig>,
    pub portal_config: Arc<PortalConfig>,
    pub listeners: Vec<ListenerDescription>,
    pub shutdown_rx: watch::Receiver<bool>,
    pub ui_router: Option<Arc<dyn UiRouter>>,
    pub portal_router: Option<Arc<dyn UiRouter>>,
    pub redacted_config: Option<Arc<RedactedConfigSummary>>,
    pub peer_replicator: Option<Arc<PeerReplicationEngine>>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        storage: Arc<StorageManager>,
        auth: Arc<AuthStore>,
        reloader: Arc<Reloader>,
        http_telemetry: Arc<HttpTelemetry>,
        ui_config: Arc<UiConfig>,
        listeners: Vec<ListenerDescription>,
        shutdown_rx: watch::Receiver<bool>,
        redacted_config: Option<Arc<RedactedConfigSummary>>,
    ) -> Self {
        Self {
            storage,
            auth,
            reloader,
            http_telemetry,
            ui_config,
            portal_config: Arc::new(PortalConfig::default()),
            listeners,
            shutdown_rx,
            ui_router: None,
            portal_router: None,
            redacted_config,
            peer_replicator: None,
        }
    }

    pub fn with_ui_router(mut self, router: Arc<dyn UiRouter>) -> Self {
        self.ui_router = Some(router);
        self
    }

    pub fn with_portal_router(mut self, router: Arc<dyn UiRouter>) -> Self {
        self.portal_router = Some(router);
        self
    }

    pub fn with_portal_config(mut self, portal_config: Arc<PortalConfig>) -> Self {
        self.portal_config = portal_config;
        self
    }

    pub fn with_peer_replicator(mut self, replicator: Arc<PeerReplicationEngine>) -> Self {
        self.peer_replicator = Some(replicator);
        self
    }

    #[inline]
    pub fn config_store(&self) -> &Arc<ConfigStore> {
        self.reloader.config_store()
    }
}

/// Streaming HTTP response body keeping optional [`RepoGuard`] alive until EOS/drop.
pub enum MegaBody {
    Empty,
    Full(Option<Bytes>),
    Stream {
        rx: mpsc::Receiver<Result<Bytes, StorageError>>,
        len_hint: Option<u64>,
        _repo_guard: Option<RepoGuard>,
    },
    Channel(mpsc::Receiver<Bytes>),
}

impl MegaBody {
    pub fn empty() -> Self {
        Self::Empty
    }

    pub fn full(b: impl Into<Bytes>) -> Self {
        let bytes = b.into();
        if bytes.is_empty() {
            Self::Empty
        } else {
            Self::Full(Some(bytes))
        }
    }
}

impl Body for MegaBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Full(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            Self::Stream { rx, .. } => match rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok(Frame::data(b)))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(std::io::Error::other(e)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Self::Channel(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(Frame::data(b)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(opt) => opt.is_none(),
            Self::Stream { .. } | Self::Channel(_) => false,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Empty | Self::Full(None) => http_body::SizeHint::with_exact(0),
            Self::Full(Some(b)) => http_body::SizeHint::with_exact(b.len() as u64),
            Self::Stream {
                len_hint: Some(n), ..
            } => http_body::SizeHint::with_exact(*n),
            Self::Stream { len_hint: None, .. } | Self::Channel(_) => {
                http_body::SizeHint::default()
            }
        }
    }
}

/// Adapts a `hyper::body::Incoming` request body directly into a `tokio::io::AsyncRead`
/// without intermediate full-request buffering.
struct IncomingBodyReader {
    body: hyper::body::Incoming,
    buf: VecDeque<Bytes>,
    bytes_read: Arc<AtomicU64>,
    eof: bool,
}

impl IncomingBodyReader {
    fn new(body: hyper::body::Incoming, bytes_read: Arc<AtomicU64>) -> Self {
        Self {
            body,
            buf: VecDeque::new(),
            bytes_read,
            eof: false,
        }
    }
}

impl AsyncRead for IncomingBodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            let take_done = if let Some(front) = self.buf.front_mut() {
                if front.is_empty() {
                    self.buf.pop_front();
                    false
                } else {
                    let take = front.len().min(out.remaining());
                    out.put_slice(&front[..take]);
                    let _ = front.split_to(take);
                    if front.is_empty() {
                        self.buf.pop_front();
                    }
                    self.bytes_read.fetch_add(take as u64, Ordering::Relaxed);
                    return Poll::Ready(Ok(()));
                }
            } else {
                true
            };
            if !take_done {
                continue;
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        self.buf.push_back(data);
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(format!(
                        "request body read error: {e}"
                    ))));
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

struct HandlerOutcome {
    resp: Response<MegaBody>,
    op: HttpOp,
    post_auth_group: String,
    post_auth_repo: String,
    bytes_in: u64,
    bytes_out: u64,
    error_detail: Option<String>,
    timings: RequestPhaseTimings,
}

impl HandlerOutcome {
    fn simple(op: HttpOp, resp: Response<MegaBody>) -> Self {
        let error_detail = if resp.status().as_u16() >= 400 {
            Some(format!("HTTP {}", resp.status().as_u16()))
        } else {
            None
        };
        Self {
            resp,
            op,
            post_auth_group: String::new(),
            post_auth_repo: String::new(),
            bytes_in: 0,
            bytes_out: 0,
            error_detail,
            timings: RequestPhaseTimings::default(),
        }
    }
}

pub async fn handle_request(state: Arc<AppState>, req: Request<hyper::body::Incoming>) -> Response<MegaBody> {
    handle_request_with_meta(
        state,
        req,
        PeerInfo::default(),
        ListenerPolicy::main_storage(ListenerKind::Http, false),
    )
    .await
}

pub async fn handle_request_with_meta(
    state: Arc<AppState>,
    req: Request<hyper::body::Incoming>,
    peer: PeerInfo,
    policy: ListenerPolicy,
) -> Response<MegaBody> {
    let req_id = request_id_from_headers(req.headers());
    let method_str = req.method().as_str().to_string();
    let raw_path = req.uri().path().to_string();
    let guard = state
        .http_telemetry
        .begin_request(&method_str, &raw_path, peer, policy, &req_id);

    let mut outcome = dispatch_request(&state, req, peer, policy, &req_id).await;

    if let Ok(val) = HeaderValue::from_str(&req_id) {
        outcome
            .resp
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), val);
    }

    let status_u16 = outcome.resp.status().as_u16();
    let elapsed_secs = guard.elapsed_secs();
    if status_u16 >= 500 {
        tracing::error!(
            status = status_u16,
            method = %method_str,
            path = %crate::http::telemetry::sanitize_telemetry_path(&raw_path),
            op = outcome.op.as_str(),
            group = %outcome.post_auth_group,
            repo = %outcome.post_auth_repo,
            request_id = %req_id,
            error = outcome.error_detail.as_deref().unwrap_or(""),
            "HTTP 5xx error response"
        );
    }
    telemetry::record_http_request(
        &method_str,
        status_u16,
        &outcome.post_auth_group,
        &outcome.post_auth_repo,
        elapsed_secs,
        outcome.bytes_in,
        outcome.bytes_out,
    );

    guard.finish_with_timings(
        status_u16,
        outcome.op,
        &outcome.post_auth_group,
        &outcome.post_auth_repo,
        outcome.bytes_in,
        outcome.bytes_out,
        outcome.error_detail,
        outcome.timings,
    );

    outcome.resp
}

#[inline]
fn is_storage_path(path: &str) -> bool {
    path == "/backup" || path.starts_with("/backup/") || path == "/t" || path.starts_with("/t/")
}

#[inline]
fn is_portal_path(path: &str) -> bool {
    path == "/portal" || path.starts_with("/portal/")
}

#[inline]
fn is_static_path(path: &str) -> bool {
    path.starts_with("/static/")
}

async fn forward_to_ui_router(
    state: &Arc<AppState>,
    router: &Arc<dyn UiRouter>,
    op: HttpOp,
    req: Request<hyper::body::Incoming>,
    peer: PeerInfo,
    policy: ListenerPolicy,
    req_id: &str,
) -> HandlerOutcome {
    let (parts, body) = req.into_parts();
    if let Some(cl) = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && cl > MAX_UI_BODY_BYTES
    {
        return HandlerOutcome::simple(
            op,
            status_text(StatusCode::PAYLOAD_TOO_LARGE, "UI request body too large"),
        );
    }
    let limited = http_body_util::Limited::new(body, MAX_UI_BODY_BYTES);
    let collected = match limited.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return HandlerOutcome::simple(
                op,
                status_text(StatusCode::PAYLOAD_TOO_LARGE, "UI request body too large"),
            );
        }
    };
    let bytes_in = collected.len() as u64;
    let ui_req = Request::from_parts(parts, collected);
    let resp = router
        .handle(
            Arc::clone(state),
            ui_req,
            peer,
            policy,
            req_id.to_string(),
        )
        .await;
    let bytes_out = match resp.body() {
        MegaBody::Full(Some(b)) => b.len() as u64,
        _ => 0,
    };
    HandlerOutcome {
        error_detail: if resp.status().as_u16() >= 400 {
            Some(format!("{} HTTP {}", op.as_str(), resp.status().as_u16()))
        } else {
            None
        },
        resp,
        op,
        post_auth_group: String::new(),
        post_auth_repo: String::new(),
        bytes_in,
        bytes_out,
        timings: RequestPhaseTimings::default(),
    }
}

async fn dispatch_request(
    state: &Arc<AppState>,
    req: Request<hyper::body::Incoming>,
    peer: PeerInfo,
    policy: ListenerPolicy,
    req_id: &str,
) -> HandlerOutcome {
    let raw_path = req.uri().path();
    let method = req.method().clone();

    // 1. Unauthenticated probes on ALL listeners (before ui_only / portal_only gating).
    if raw_path == "/healthz" {
        return handle_healthz(state, &method).await;
    }
    if raw_path == "/metrics" {
        return handle_metrics(state, &method);
    }

    // 2. Strict dedicated listener isolation (checked before any authentication).
    if policy.ui_only {
        if is_storage_path(raw_path) || is_portal_path(raw_path) {
            return HandlerOutcome::simple(
                HttpOp::Other,
                status_text(StatusCode::NOT_FOUND, "not found"),
            );
        }
        if let Some(ui) = state.ui_router.as_ref() {
            return forward_to_ui_router(state, ui, HttpOp::Ui, req, peer, policy, req_id).await;
        }
        return HandlerOutcome::simple(
            HttpOp::Other,
            status_text(StatusCode::NOT_FOUND, "not found"),
        );
    }

    if policy.portal_only {
        if is_storage_path(raw_path) {
            return HandlerOutcome::simple(
                HttpOp::Other,
                status_text(StatusCode::NOT_FOUND, "not found"),
            );
        }
        if (is_portal_path(raw_path) || is_static_path(raw_path) || raw_path == "/")
            && let Some(portal) = state.portal_router.as_ref()
        {
            return forward_to_ui_router(state, portal, HttpOp::Portal, req, peer, policy, req_id)
                .await;
        }
        return HandlerOutcome::simple(
            HttpOp::Other,
            status_text(StatusCode::NOT_FOUND, "not found"),
        );
    }

    // 3. Restic `/backup/{group}/{repo}/...` and `/t/<token>/{repo}/...` wire boundaries.
    if raw_path == "/backup" || raw_path.starts_with("/backup/") {
        return handle_backup_request(state, req).await;
    }
    if raw_path == "/t" || raw_path.starts_with("/t/") {
        return handle_token_request(state, req).await;
    }

    // 4. Tenant Self-Service Portal (`/portal`, `/portal/*`) when allowed on main listener.
    if is_portal_path(raw_path) {
        if policy.allow_portal
            && let Some(portal) = state.portal_router.as_ref()
        {
            return forward_to_ui_router(state, portal, HttpOp::Portal, req, peer, policy, req_id)
                .await;
        }
        return HandlerOutcome::simple(
            HttpOp::Other,
            status_text(StatusCode::NOT_FOUND, "not found"),
        );
    }

    // 5. Root (`/`) and shared embedded static assets (`/static/*`).
    if raw_path == "/" || is_static_path(raw_path) {
        if policy.allow_ui
            && let Some(ui) = state.ui_router.as_ref()
        {
            return forward_to_ui_router(state, ui, HttpOp::Ui, req, peer, policy, req_id).await;
        }
        if policy.allow_portal
            && let Some(portal) = state.portal_router.as_ref()
        {
            return forward_to_ui_router(state, portal, HttpOp::Portal, req, peer, policy, req_id)
                .await;
        }
        return HandlerOutcome::simple(
            HttpOp::Other,
            status_text(StatusCode::NOT_FOUND, "not found"),
        );
    }

    // 6. Embedded Admin UI routes on main listener when allowed.
    if policy.allow_ui
        && let Some(ui) = state.ui_router.as_ref()
    {
        return forward_to_ui_router(state, ui, HttpOp::Ui, req, peer, policy, req_id).await;
    }

    // All legacy `/api/*`, `/compact/*`, `/verify/*` and disabled-UI paths return 404.
    HandlerOutcome::simple(
        HttpOp::Other,
        status_text(StatusCode::NOT_FOUND, "not found"),
    )
}

async fn handle_healthz(state: &Arc<AppState>, method: &Method) -> HandlerOutcome {
    if method != Method::GET && method != Method::HEAD {
        return HandlerOutcome::simple(
            HttpOp::Probe,
            status_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        );
    }

    if *state.shutdown_rx.borrow() {
        return HandlerOutcome::simple(
            HttpOp::Probe,
            health_response(method == Method::HEAD, StatusCode::SERVICE_UNAVAILABLE, "shutting down\n"),
        );
    }

    if state.storage.is_stateless_s3() {
        let probe = tokio::time::timeout(
            Duration::from_secs(2),
            state.config_store().health_probe(),
        )
        .await;
        return match probe {
            Ok(Ok(())) => HandlerOutcome::simple(
                HttpOp::Probe,
                health_response(method == Method::HEAD, StatusCode::OK, "ok\n"),
            ),
            _ => HandlerOutcome::simple(
                HttpOp::Probe,
                health_response(
                    method == Method::HEAD,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "S3 config store probe failed\n",
                ),
            ),
        };
    }

    let base_path = state.storage.local().base_path().to_path_buf();
    let probe = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || statvfs(&base_path)),
    )
    .await;

    match probe {
        Ok(Ok(Ok(_))) => HandlerOutcome::simple(
            HttpOp::Probe,
            health_response(method == Method::HEAD, StatusCode::OK, "ok\n"),
        ),
        _ => HandlerOutcome::simple(
            HttpOp::Probe,
            health_response(
                method == Method::HEAD,
                StatusCode::SERVICE_UNAVAILABLE,
                "storage probe failed\n",
            ),
        ),
    }
}

fn health_response(is_head: bool, status: StatusCode, body_str: &'static str) -> Response<MegaBody> {
    let body = if is_head {
        MegaBody::empty()
    } else {
        MegaBody::full(Bytes::from_static(body_str.as_bytes()))
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, body_str.len().to_string())
        .header(CACHE_CONTROL, "no-store")
        .body(body)
        .unwrap()
}

fn handle_metrics(state: &Arc<AppState>, method: &Method) -> HandlerOutcome {
    if method != Method::GET && method != Method::HEAD {
        return HandlerOutcome::simple(
            HttpOp::Probe,
            status_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        );
    }
    telemetry::refresh_storage_metrics(&state.storage, &state.auth);
    let text = telemetry::render_metrics();
    let len = text.len();
    let body = if method == Method::HEAD {
        MegaBody::empty()
    } else {
        MegaBody::full(Bytes::from(text))
    };
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
        .header(CONTENT_LENGTH, len.to_string())
        .header(CACHE_CONTROL, "no-store")
        .body(body)
        .unwrap();
    HandlerOutcome {
        resp,
        op: HttpOp::Probe,
        post_auth_group: String::new(),
        post_auth_repo: String::new(),
        bytes_in: 0,
        bytes_out: if method == Method::HEAD { 0 } else { len as u64 },
        error_detail: None,
        timings: RequestPhaseTimings::default(),
    }
}

#[derive(Debug, Clone, Copy)]
enum BackupTarget {
    RepoRoot,
    ConfigSingleton,
    KindList(ObjectKind),
    BlobObject(ObjectId),
}

struct ParsedBackupRoute {
    group: String,
    repo: String,
    target: BackupTarget,
    op: HttpOp,
    perm: RequiredPerm,
}

fn has_create_true(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    q.split('&')
        .any(|kv| kv.split_once('=') == Some(("create", "true")))
}

fn parse_repo_tail(
    tail: Option<&str>,
    method: &Method,
    query: Option<&str>,
) -> Result<(BackupTarget, HttpOp, RequiredPerm), (StatusCode, &'static str)> {
    match tail {
        None | Some("") => match *method {
            Method::POST => {
                if !has_create_true(query) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "repository creation requires ?create=true",
                    ));
                }
                Ok((
                    BackupTarget::RepoRoot,
                    HttpOp::CreateRepo,
                    RequiredPerm::ReadWrite,
                ))
            }
            Method::DELETE => Ok((
                BackupTarget::RepoRoot,
                HttpOp::DeleteRepo,
                RequiredPerm::DeleteRepo,
            )),
            _ => Err((
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed on repository root",
            )),
        },
        Some(subpath) => {
            let (kind_str, sub) = match subpath.split_once('/') {
                Some((k, s)) => (k, Some(s)),
                None => (subpath, None),
            };
            let kind = ObjectKind::from_str_name(kind_str)
                .ok_or((StatusCode::BAD_REQUEST, "unknown object kind"))?;

            if kind == ObjectKind::Config {
                if sub.is_some() {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "config endpoint must not have trailing slash or object ID",
                    ));
                }
                let (op, perm) = match *method {
                    Method::HEAD => (HttpOp::HeadBlob, RequiredPerm::ReadWrite),
                    Method::GET => (HttpOp::GetBlob, RequiredPerm::ReadWrite),
                    Method::POST => (HttpOp::PutBlob, RequiredPerm::ReadWrite),
                    Method::DELETE => (HttpOp::DeleteBlob, RequiredPerm::DeleteBlob),
                    _ => {
                        return Err((StatusCode::METHOD_NOT_ALLOWED, "method not allowed on config"));
                    }
                };
                Ok((BackupTarget::ConfigSingleton, op, perm))
            } else {
                let Some(id_part) = sub else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "kind listing requires trailing slash or /{id}",
                    ));
                };
                if id_part.is_empty() {
                    if method != Method::GET {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "non-GET requests on object kind require an object ID",
                        ));
                    }
                    Ok((
                        BackupTarget::KindList(kind),
                        HttpOp::ListBlobs,
                        RequiredPerm::ReadWrite,
                    ))
                } else {
                    if id_part.contains('/') {
                        return Err((StatusCode::BAD_REQUEST, "unexpected nested path under object ID"));
                    }
                    let digest = parse_hex_sha256(id_part)
                        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid 64-hex SHA-256 object ID"))?;
                    let obj_id = ObjectId::with_digest(kind, digest)
                        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid object ID"))?;
                    let (op, perm) = match *method {
                        Method::HEAD => (HttpOp::HeadBlob, RequiredPerm::ReadWrite),
                        Method::GET => (HttpOp::GetBlob, RequiredPerm::ReadWrite),
                        Method::POST => (HttpOp::PutBlob, RequiredPerm::ReadWrite),
                        Method::DELETE => (
                            HttpOp::DeleteBlob,
                            if kind == ObjectKind::Locks {
                                RequiredPerm::ReadWrite
                            } else {
                                RequiredPerm::DeleteBlob
                            },
                        ),
                        _ => {
                            return Err((StatusCode::METHOD_NOT_ALLOWED, "method not allowed on object"));
                        }
                    };
                    Ok((BackupTarget::BlobObject(obj_id), op, perm))
                }
            }
        }
    }
}

fn parse_backup_route(
    raw_path: &str,
    method: &Method,
    query: Option<&str>,
) -> Result<ParsedBackupRoute, (StatusCode, &'static str)> {
    let rest = raw_path
        .strip_prefix("/backup/")
        .ok_or((StatusCode::BAD_REQUEST, "missing group and repository path"))?;

    let (group, after_group) = rest
        .split_once('/')
        .ok_or((StatusCode::BAD_REQUEST, "missing repository path segment"))?;
    validate_repo_or_group_name(group)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid group name"))?;

    let (repo, tail) = match after_group.split_once('/') {
        Some((r, t)) => (r, Some(t)),
        None => (after_group, None),
    };
    validate_repo_or_group_name(repo)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid repository name"))?;

    let (target, op, perm) = parse_repo_tail(tail, method, query)?;

    Ok(ParsedBackupRoute {
        group: group.to_string(),
        repo: repo.to_string(),
        target,
        op,
        perm,
    })
}

struct ParsedTokenRoute<'a> {
    token: &'a str,
    repo: String,
    target: BackupTarget,
    op: HttpOp,
    perm: RequiredPerm,
}

fn parse_token_route<'a>(
    raw_path: &'a str,
    method: &Method,
    query: Option<&str>,
) -> Result<ParsedTokenRoute<'a>, (StatusCode, &'static str)> {
    let Some(rest) = raw_path.strip_prefix("/t/") else {
        return Err((StatusCode::NOT_FOUND, "not found"));
    };
    let Some((token, after_token)) = rest.split_once('/') else {
        return Err((StatusCode::NOT_FOUND, "not found"));
    };
    if token.is_empty() {
        return Err((StatusCode::NOT_FOUND, "not found"));
    }
    let (repo, tail) = match after_token.split_once('/') {
        Some((r, t)) => (r, Some(t)),
        None => (after_token, None),
    };
    if repo.is_empty() {
        return Err((StatusCode::NOT_FOUND, "not found"));
    }
    validate_repo_or_group_name(repo)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid repository name"))?;

    let (target, op, perm) = parse_repo_tail(tail, method, query)?;
    Ok(ParsedTokenRoute {
        token,
        repo: repo.to_string(),
        target,
        op,
        perm,
    })
}

fn extract_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let val = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let trimmed = val.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("basic ") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed[6..].trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

async fn handle_backup_request(
    state: &Arc<AppState>,
    req: Request<hyper::body::Incoming>,
) -> HandlerOutcome {
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let query = req.uri().query().map(ToOwned::to_owned);

    // 1. Validate path/query syntax FIRST (400 / 405).
    let route = match parse_backup_route(&raw_path, &method, query.as_deref()) {
        Ok(r) => r,
        Err((status, msg)) => {
            return HandlerOutcome::simple(HttpOp::Other, status_text(status, msg));
        }
    };

    // 2. Require HTTP Basic Auth header (401 + WWW-Authenticate).
    let Some((username, password)) = extract_basic_auth(req.headers()) else {
        let resp = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(WWW_AUTHENTICATE, "Basic realm=\"megarest\"")
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(MegaBody::full("unauthorized\n"))
            .unwrap();
        return HandlerOutcome::simple(route.op, resp);
    };

    // 3. Authenticate against compiled AuthStore (404 unknown group, 403 invalid/forbidden).
    if let Err(err) = state
        .auth
        .verify_request(&route.group, &username, &password, route.perm)
        .await
    {
        let (status, msg) = match err {
            AuthError::GroupNotFound(_) => (StatusCode::NOT_FOUND, "group not found"),
            AuthError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            AuthError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "auth error"),
        };
        return HandlerOutcome::simple(route.op, status_text(status, msg));
    }

    // Post-auth: group & repo are authenticated, safe to attach as low-cardinality telemetry labels.
    execute_authenticated_repo_request(
        state,
        route.group,
        route.repo,
        route.target,
        route.op,
        &method,
        req,
    )
    .await
}

async fn handle_token_request(
    state: &Arc<AppState>,
    req: Request<hyper::body::Incoming>,
) -> HandlerOutcome {
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let query = req.uri().query().map(ToOwned::to_owned);

    // Parse `/t/<token>/{repo}/...` structure; missing token or repo yields 404 without WWW-Authenticate.
    let parsed = match parse_token_route(&raw_path, &method, query.as_deref()) {
        Ok(parsed) => parsed,
        Err((status, msg)) => {
            return HandlerOutcome::simple(HttpOp::Other, status_text(status, msg));
        }
    };

    let principal = match state
        .auth
        .verify_token_request(parsed.token, &parsed.repo, parsed.perm)
    {
        Ok(p) => p,
        Err(TokenAuthError::NotFound) => {
            return HandlerOutcome::simple(parsed.op, status_text(StatusCode::NOT_FOUND, "not found"));
        }
        Err(TokenAuthError::Forbidden) => {
            return HandlerOutcome::simple(parsed.op, status_text(StatusCode::FORBIDDEN, "forbidden"));
        }
    };

    execute_authenticated_repo_request(
        state,
        principal.group,
        parsed.repo,
        parsed.target,
        parsed.op,
        &method,
        req,
    )
    .await
}

fn is_allowed_on_readonly_group(target: BackupTarget, method: &Method) -> bool {
    match target {
        BackupTarget::KindList(_) => *method == Method::GET,
        BackupTarget::ConfigSingleton => matches!(*method, Method::HEAD | Method::GET),
        BackupTarget::BlobObject(id) => {
            matches!(*method, Method::HEAD | Method::GET)
                || (id.kind == ObjectKind::Locks
                    && matches!(*method, Method::POST | Method::DELETE))
        }
        BackupTarget::RepoRoot => false,
    }
}

async fn execute_authenticated_repo_request(
    state: &Arc<AppState>,
    group: String,
    repo: String,
    target: BackupTarget,
    op: HttpOp,
    method: &Method,
    req: Request<hyper::body::Incoming>,
) -> HandlerOutcome {
    let auth_snap = state.auth.snapshot();
    let Some(group_cfg) = auth_snap.groups.get(&group) else {
        return HandlerOutcome::simple(op, status_text(StatusCode::NOT_FOUND, "group not found"));
    };

    if group_cfg.local_role == GroupLocalRole::NotHosted
        || matches!(group_cfg.backend, EffectiveBackend::NotHosted { .. })
    {
        return HandlerOutcome::simple(op, status_text(StatusCode::NOT_FOUND, "group not found"));
    }

    if matches!(
        group_cfg.local_role,
        GroupLocalRole::Passive | GroupLocalRole::Archive
    ) && !is_allowed_on_readonly_group(target, method)
    {
        let msg = "group is read-only on this node";
        return HandlerOutcome {
            resp: status_text(StatusCode::FORBIDDEN, msg),
            op,
            post_auth_group: group,
            post_auth_repo: repo,
            bytes_in: 0,
            bytes_out: msg.len() as u64,
            error_detail: Some(msg.to_string()),
            timings: RequestPhaseTimings::default(),
        };
    }

    let repo_key = ObjectRepo {
        group: group.clone(),
        repo: repo.clone(),
    };

    let mut timings = RequestPhaseTimings::default();
    let (resp, bytes_in, bytes_out, err_detail) = match &group_cfg.backend {
        EffectiveBackend::NotHosted { .. } => {
            return HandlerOutcome::simple(
                op,
                status_text(StatusCode::NOT_FOUND, "group not found"),
            );
        }
        EffectiveBackend::Local { pack_target_size } => {
            dispatch_local(
                state,
                &repo_key,
                *pack_target_size,
                group_cfg.local_role,
                group_cfg.has_active_replication(),
                group_cfg.has_any_replication(),
                group_cfg.quota_bytes,
                method,
                target,
                req,
                &mut timings,
            )
            .await
        }
        EffectiveBackend::S3(_) => {
            let Some(s3) = state.storage.s3_group(&group) else {
                return HandlerOutcome {
                    resp: status_text(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "S3 group backend not initialized",
                    ),
                    op,
                    post_auth_group: group,
                    post_auth_repo: repo,
                    bytes_in: 0,
                    bytes_out: 0,
                    error_detail: Some("S3 client missing".to_string()),
                    timings,
                };
            };
            dispatch_s3(
                state,
                &group,
                &s3,
                &repo,
                group_cfg.quota_bytes,
                method,
                target,
                req,
                &mut timings,
            )
            .await
        }
    };

    HandlerOutcome {
        resp,
        op,
        post_auth_group: group,
        post_auth_repo: repo,
        bytes_in,
        bytes_out,
        error_detail: err_detail,
        timings,
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_local(
    state: &Arc<AppState>,
    repo_key: &ObjectRepo,
    pack_target_size: u64,
    local_role: GroupLocalRole,
    has_active_replication: bool,
    has_any_replication: bool,
    quota_bytes: Option<u64>,
    method: &Method,
    target: BackupTarget,
    req: Request<hyper::body::Incoming>,
    timings: &mut RequestPhaseTimings,
) -> (Response<MegaBody>, u64, u64, Option<String>) {
    let local = state.storage.local();
    // Phase 14 transition: Active+active keeps sync/lock RPCs on `write_repl`, Active with any
    // peer (including passive/archive targets) still emits `notify_local_write`, and all hosted
    // roles with any peer keep read-time `heal_blob_from_peer`. Passive/Archive skip lock RPCs.
    let write_repl = if local_role == GroupLocalRole::Active && has_active_replication {
        state.peer_replicator.as_deref()
    } else {
        None
    };
    let notify_repl = if local_role == GroupLocalRole::Active && has_any_replication {
        state.peer_replicator.as_deref()
    } else {
        None
    };
    let heal_repl = if has_any_replication {
        state.peer_replicator.as_deref()
    } else {
        None
    };

    match target {
        BackupTarget::RepoRoot => match *method {
            Method::POST => {
                let res = if let Some(r) = write_repl {
                    r.sync_create_repo(repo_key, pack_target_size).await
                } else {
                    local
                        .create_repo(repo_key, pack_target_size)
                        .await
                        .map_err(SyncOpError::from)
                };
                match res {
                    Ok(()) => (
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_LENGTH, "0")
                            .body(MegaBody::empty())
                            .unwrap(),
                        0,
                        0,
                        None,
                    ),
                    Err(e) => map_sync_op_error(&e),
                }
            }
            Method::DELETE => {
                let res = if let Some(r) = write_repl {
                    r.sync_soft_delete_repo(repo_key).await
                } else {
                    local
                        .delete_repo(repo_key)
                        .await
                        .map(|_| ())
                        .map_err(SyncOpError::from)
                };
                match res {
                    Ok(()) => {
                        state.storage.invalidate_free_bytes_cache();
                        (
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, "0")
                                .body(MegaBody::empty())
                                .unwrap(),
                            0,
                            0,
                            None,
                        )
                    }
                    Err(e) => map_sync_op_error(&e),
                }
            }
            _ => (
                status_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
                0,
                0,
                Some("method not allowed".to_string()),
            ),
        },
        BackupTarget::KindList(kind) => {
            let guard = match local.open_repo(repo_key, pack_target_size).await {
                Ok(g) => g,
                Err(e) => return map_storage_error(&e, false),
            };
            let entries = match guard.list_blobs(kind) {
                Ok(v) => v,
                Err(e) => return map_storage_error(&e, false),
            };
            drop(guard);
            let entries = if kind == ObjectKind::Locks
                && let Some(r) = write_repl
            {
                r.union_lock_list(repo_key, entries).await
            } else {
                entries
            };
            respond_list_json(req.headers(), entries)
        }
        BackupTarget::ConfigSingleton | BackupTarget::BlobObject(_) => {
            let obj_id = match target {
                BackupTarget::ConfigSingleton => ObjectId::config(),
                BackupTarget::BlobObject(id) => id,
                _ => unreachable!(),
            };
            let guard = match local.open_repo(repo_key, pack_target_size).await {
                Ok(g) => g,
                Err(e) => return map_storage_error(&e, false),
            };
            match *method {
                Method::HEAD => match guard.head_blob(&obj_id) {
                    Ok(size) => (
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .header(ACCEPT_RANGES, "bytes")
                            .header(CONTENT_LENGTH, size.to_string())
                            .body(MegaBody::empty())
                            .unwrap(),
                        0,
                        0,
                        None,
                    ),
                    Err(e @ StorageError::NotFound(_))
                        if obj_id.kind == ObjectKind::Locks =>
                    {
                        if let Some(r) = write_repl
                            && let Some(digest) = obj_id.id
                            && let Some(bytes) = r.fallback_lock_get(repo_key, digest).await
                        {
                            return (
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/octet-stream")
                                    .header(ACCEPT_RANGES, "bytes")
                                    .header(CONTENT_LENGTH, bytes.len().to_string())
                                    .body(MegaBody::empty())
                                    .unwrap(),
                                0,
                                0,
                                None,
                            );
                        }
                        map_storage_error(&e, false)
                    }
                    Err(e) => map_storage_error(&e, false),
                },
                Method::GET => {
                    let (size, peer_lock_bytes) = match guard.head_blob(&obj_id) {
                        Ok(s) => (s, None),
                        Err(e @ StorageError::NotFound(_))
                            if obj_id.kind == ObjectKind::Locks =>
                        {
                            if let Some(r) = write_repl
                                && let Some(digest) = obj_id.id
                                && let Some(bytes) = r.fallback_lock_get(repo_key, digest).await
                            {
                                (bytes.len() as u64, Some(bytes))
                            } else {
                                return map_storage_error(&e, false);
                            }
                        }
                        Err(e) => return map_storage_error(&e, false),
                    };

                    let range_hdr = req
                        .headers()
                        .get(RANGE)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    let range_plan = match range_hdr.as_deref() {
                        Some(h) => match parse_single_byte_range(h, size) {
                            Ok(o) => o,
                            Err(RangeError::BadRequest(msg)) => {
                                return (
                                    status_text(StatusCode::BAD_REQUEST, msg),
                                    0,
                                    0,
                                    Some(msg.to_string()),
                                );
                            }
                            Err(RangeError::NotSatisfiable { size }) => {
                                return range_not_satisfiable_resp(size);
                            }
                        },
                        None => RangeOutcome::IgnoreServeFull,
                    };

                    if let Some(bytes) = peer_lock_bytes {
                        return serve_full_or_partial_bytes(bytes, size, range_plan);
                    }

                    serve_local_blob_get(
                        repo_key,
                        pack_target_size,
                        heal_repl,
                        guard,
                        obj_id,
                        size,
                        range_plan,
                        timings,
                    )
                    .await
                }
                Method::POST => {
                    let expected_len = match parse_content_length(req.headers()) {
                        Ok(v) => v,
                        Err((status, msg)) => {
                            return (status_text(status, msg), 0, 0, Some(msg.to_string()));
                        }
                    };
                    if let Err(e) = state
                        .storage
                        .check_upload_quota(
                            &repo_key.group,
                            quota_bytes,
                            false,
                            obj_id.kind,
                            expected_len.unwrap_or(1),
                        )
                        .await
                    {
                        return map_storage_error(&e, false);
                    }
                    let bytes_counter = Arc::new(AtomicU64::new(0));

                    if let Some(r) = write_repl
                        && matches!(obj_id.kind, ObjectKind::Config | ObjectKind::Locks)
                    {
                        drop(guard);
                        let max_bytes = if obj_id.kind == ObjectKind::Locks {
                            state.storage.storage_cfg().max_upload_size.min(16 * 1024 * 1024)
                        } else {
                            state.storage.storage_cfg().max_upload_size
                        };
                        let t_read = Instant::now();
                        let read_res = read_incoming_body_limited(
                            req.into_body(),
                            expected_len,
                            max_bytes,
                            &bytes_counter,
                        )
                        .await;
                        timings.body_read = Some(t_read.elapsed());
                        let data = match read_res {
                            Ok(b) => b,
                            Err(e) => {
                                let bytes_in = bytes_counter.load(Ordering::Relaxed);
                                let (resp, _, _, msg) = map_storage_error(&e, false);
                                return (resp, bytes_in, 0, msg);
                            }
                        };
                        let bytes_in = bytes_counter.load(Ordering::Relaxed);

                        if obj_id.kind == ObjectKind::Config {
                            let t_store = Instant::now();
                            let sync_res = r.sync_put_config(repo_key, pack_target_size, &data).await;
                            timings.storage = Some(t_store.elapsed());
                            match sync_res {
                                Ok(()) => {
                                    return (
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(CONTENT_LENGTH, "0")
                                            .body(MegaBody::empty())
                                            .unwrap(),
                                        bytes_in,
                                        0,
                                        None,
                                    );
                                }
                                Err(e) => {
                                    let (resp, _, _, msg) = map_sync_op_error(&e);
                                    return (resp, bytes_in, 0, msg);
                                }
                            }
                        }

                        // `Locks` on replicated repo: commit locally, then best-effort 2s peer mirror.
                        let t_store = Instant::now();
                        let guard2 = match local.open_repo(repo_key, pack_target_size).await {
                            Ok(g) => g,
                            Err(e) => {
                                timings.storage = Some(t_store.elapsed());
                                let (resp, _, _, msg) = map_storage_error(&e, false);
                                return (resp, bytes_in, 0, msg);
                            }
                        };
                        let put_res = guard2.put_blob_bytes(obj_id, &data).await;
                        match put_res {
                            Ok(()) => {
                                drop(guard2);
                                state.storage.note_local_bytes_written(bytes_in);
                                if let Some(digest) = obj_id.id {
                                    r.mirror_lock_put(repo_key, digest, &data).await;
                                }
                                timings.storage = Some(t_store.elapsed());
                                return (
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_LENGTH, "0")
                                        .body(MegaBody::empty())
                                        .unwrap(),
                                    bytes_in,
                                    0,
                                    None,
                                );
                            }
                            Err(e) => {
                                timings.storage = Some(t_store.elapsed());
                                let (resp, _, _, msg) = map_storage_error(&e, false);
                                return (resp, bytes_in, 0, msg);
                            }
                        }
                    }

                    let reader =
                        IncomingBodyReader::new(req.into_body(), Arc::clone(&bytes_counter));
                    let (res, up_timings) = guard
                        .put_blob_from_reader_timed(obj_id, expected_len, reader)
                        .await;
                    timings.body_read = Some(up_timings.body_read);
                    timings.storage = Some(up_timings.storage);
                    let bytes_in = bytes_counter.load(Ordering::Relaxed);
                    match res {
                        Ok(()) => {
                            state.storage.note_local_bytes_written(bytes_in);
                            if obj_id.kind != ObjectKind::Locks
                                && let Some(r) = notify_repl
                            {
                                let max_local = guard.max_local_seq().unwrap_or(0);
                                r.notify_local_write(repo_key.clone(), max_local);
                            }
                            (
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_LENGTH, "0")
                                    .body(MegaBody::empty())
                                    .unwrap(),
                                bytes_in,
                                0,
                                None,
                            )
                        }
                        Err(e) => {
                            let (r, _, _, msg) = map_storage_error(&e, false);
                            (r, bytes_in, 0, msg)
                        }
                    }
                }
                Method::DELETE => {
                    if let Some(r) = write_repl {
                        if obj_id.kind == ObjectKind::Locks {
                            let t_store = Instant::now();
                            let local_res = guard.delete_blob(&obj_id).await;
                            drop(guard);
                            let peer_deleted = if let Some(digest) = obj_id.id {
                                r.mirror_lock_delete(repo_key, digest).await
                            } else {
                                false
                            };
                            timings.storage = Some(t_store.elapsed());
                            match local_res {
                                Ok(_) => {
                                    state.storage.invalidate_free_bytes_cache();
                                    return (
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(CONTENT_LENGTH, "0")
                                            .body(MegaBody::empty())
                                            .unwrap(),
                                        0,
                                        0,
                                        None,
                                    );
                                }
                                Err(StorageError::NotFound(_)) if peer_deleted => {
                                    state.storage.invalidate_free_bytes_cache();
                                    return (
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(CONTENT_LENGTH, "0")
                                            .body(MegaBody::empty())
                                            .unwrap(),
                                        0,
                                        0,
                                        None,
                                    );
                                }
                                Err(e) => return map_storage_error(&e, false),
                            }
                        } else {
                            drop(guard);
                            let t_store = Instant::now();
                            let del_res = r.sync_delete_blob(repo_key, pack_target_size, &obj_id).await;
                            timings.storage = Some(t_store.elapsed());
                            return match del_res {
                                Ok(_) => (
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_LENGTH, "0")
                                        .body(MegaBody::empty())
                                        .unwrap(),
                                    0,
                                    0,
                                    None,
                                ),
                                Err(e) => map_sync_op_error(&e),
                            };
                        }
                    }

                    let t_store = Instant::now();
                    let del_res = guard.delete_blob(&obj_id).await;
                    timings.storage = Some(t_store.elapsed());
                    match del_res {
                        Ok(_) => {
                            state.storage.invalidate_free_bytes_cache();
                            (
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_LENGTH, "0")
                                    .body(MegaBody::empty())
                                    .unwrap(),
                                0,
                                0,
                                None,
                            )
                        }
                        Err(e) => map_storage_error(&e, false),
                    }
                }
                _ => (
                    status_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
                    0,
                    0,
                    Some("method not allowed".to_string()),
                ),
            }
        }
    }
}

fn serve_full_or_partial_bytes(
    bytes: Bytes,
    size: u64,
    range_plan: RangeOutcome,
) -> (Response<MegaBody>, u64, u64, Option<String>) {
    match range_plan {
        RangeOutcome::IgnoreServeFull => {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(ACCEPT_RANGES, "bytes")
                .header(CONTENT_LENGTH, size.to_string())
                .body(MegaBody::full(bytes))
                .unwrap();
            (resp, 0, size, None)
        }
        RangeOutcome::Partial {
            start,
            end_inclusive,
        } => {
            let len = end_inclusive - start + 1;
            let slice = bytes.slice(start as usize..=end_inclusive as usize);
            let resp = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(ACCEPT_RANGES, "bytes")
                .header(CONTENT_LENGTH, len.to_string())
                .header(
                    CONTENT_RANGE,
                    format!("bytes {start}-{end_inclusive}/{size}"),
                )
                .body(MegaBody::full(slice))
                .unwrap();
            (resp, 0, len, None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_local_blob_get(
    repo_key: &ObjectRepo,
    pack_target_size: u64,
    repl: Option<&PeerReplicationEngine>,
    guard: RepoGuard,
    obj_id: ObjectId,
    mut size: u64,
    mut range_plan: RangeOutcome,
    timings: &mut RequestPhaseTimings,
) -> (Response<MegaBody>, u64, u64, Option<String>) {
    let (start, mut len, partial_end) = match range_plan {
        RangeOutcome::IgnoreServeFull => (0u64, size, None),
        RangeOutcome::Partial {
            start,
            end_inclusive,
        } => (start, end_inclusive - start + 1, Some(end_inclusive)),
    };

    let t_store = Instant::now();
    let rx = match guard.stream_blob_range(&obj_id, start, len).await {
        Ok(rx) => rx,
        Err(
            e @ (StorageError::Io(_) | StorageError::Corrupt(_) | StorageError::Format(_)),
        ) if obj_id.kind != ObjectKind::Locks => {
            if let Some(r) = repl
                && r.heal_blob_from_peer(repo_key, pack_target_size, &obj_id)
                    .await
                    .is_ok()
            {
                if let Ok(new_size) = guard.head_blob(&obj_id)
                    && new_size != size
                {
                    size = new_size;
                    if partial_end.is_none() {
                        len = new_size;
                        range_plan = RangeOutcome::IgnoreServeFull;
                    }
                }
                match guard.stream_blob_range(&obj_id, start, len).await {
                    Ok(rx2) => rx2,
                    Err(e2) => {
                        timings.storage = Some(t_store.elapsed());
                        return map_storage_error(&e2, false);
                    }
                }
            } else {
                timings.storage = Some(t_store.elapsed());
                return map_storage_error(&e, false);
            }
        }
        Err(e) => {
            timings.storage = Some(t_store.elapsed());
            return map_storage_error(&e, false);
        }
    };
    timings.storage = Some(t_store.elapsed());

    match range_plan {
        RangeOutcome::IgnoreServeFull => {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(ACCEPT_RANGES, "bytes")
                .header(CONTENT_LENGTH, size.to_string())
                .body(MegaBody::Stream {
                    rx,
                    len_hint: Some(size),
                    _repo_guard: Some(guard),
                })
                .unwrap();
            (resp, 0, size, None)
        }
        RangeOutcome::Partial {
            start,
            end_inclusive,
        } => {
            let resp = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(ACCEPT_RANGES, "bytes")
                .header(CONTENT_LENGTH, len.to_string())
                .header(
                    CONTENT_RANGE,
                    format!("bytes {start}-{end_inclusive}/{size}"),
                )
                .body(MegaBody::Stream {
                    rx,
                    len_hint: Some(len),
                    _repo_guard: Some(guard),
                })
                .unwrap();
            (resp, 0, len, None)
        }
    }
}

async fn read_incoming_body_limited(
    body: hyper::body::Incoming,
    expected_len: Option<u64>,
    max_len: u64,
    bytes_counter: &Arc<AtomicU64>,
) -> Result<Vec<u8>, StorageError> {
    if let Some(exp) = expected_len
        && exp > max_len
    {
        return Err(StorageError::PayloadTooLarge(exp));
    }
    let mut reader = IncomingBodyReader::new(body, Arc::clone(bytes_counter));
    let cap = expected_len.unwrap_or(0).min(1024 * 1024) as usize;
    let mut out = Vec::with_capacity(cap);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let next = (out.len() as u64).saturating_add(n as u64);
        if next > max_len {
            return Err(StorageError::PayloadTooLarge(next));
        }
        out.extend_from_slice(&buf[..n]);
    }
    if let Some(exp) = expected_len
        && out.len() as u64 != exp
    {
        return Err(StorageError::InvalidInput(format!(
            "Content-Length {exp} does not match read body length {}",
            out.len()
        )));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_s3(
    state: &Arc<AppState>,
    group: &str,
    s3: &Arc<crate::storage::s3_repo::S3GroupClient>,
    repo: &str,
    quota_bytes: Option<u64>,
    method: &Method,
    target: BackupTarget,
    req: Request<hyper::body::Incoming>,
    timings: &mut RequestPhaseTimings,
) -> (Response<MegaBody>, u64, u64, Option<String>) {
    match target {
        BackupTarget::RepoRoot => match *method {
            Method::POST => match s3.create_repo(repo) {
                Ok(()) => (
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_LENGTH, "0")
                        .body(MegaBody::empty())
                        .unwrap(),
                    0,
                    0,
                    None,
                ),
                Err(e) => map_storage_error(&e, true),
            },
            Method::DELETE => (
                status_text(
                    StatusCode::NOT_IMPLEMENTED,
                    "soft-delete not supported on S3 backend",
                ),
                0,
                0,
                Some("soft-delete unsupported on S3".to_string()),
            ),
            _ => (
                status_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
                0,
                0,
                Some("method not allowed".to_string()),
            ),
        },
        BackupTarget::KindList(kind) => match s3.list_blobs(repo, kind).await {
            Ok(entries) => respond_list_json(req.headers(), entries),
            Err(e) => map_storage_error(&e, true),
        },
        BackupTarget::ConfigSingleton | BackupTarget::BlobObject(_) => {
            let obj_id = match target {
                BackupTarget::ConfigSingleton => ObjectId::config(),
                BackupTarget::BlobObject(id) => id,
                _ => unreachable!(),
            };
            match *method {
                Method::HEAD => match s3.head_blob(repo, &obj_id).await {
                    Ok(size) => (
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .header(ACCEPT_RANGES, "bytes")
                            .header(CONTENT_LENGTH, size.to_string())
                            .body(MegaBody::empty())
                            .unwrap(),
                        0,
                        0,
                        None,
                    ),
                    Err(e) => map_storage_error(&e, true),
                },
                Method::GET => {
                    let range_hdr = req
                        .headers()
                        .get(RANGE)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    if let Some(h) = range_hdr {
                        let t_store = Instant::now();
                        let head_res = s3.head_blob(repo, &obj_id).await;
                        let size = match head_res {
                            Ok(s) => s,
                            Err(e) => {
                                timings.storage = Some(t_store.elapsed());
                                return map_storage_error(&e, true);
                            }
                        };
                        match parse_single_byte_range(&h, size) {
                            Ok(RangeOutcome::Partial {
                                start,
                                end_inclusive,
                            }) => {
                                let len = end_inclusive - start + 1;
                                let get_res =
                                    s3.open_get(repo, &obj_id, Some(start..end_inclusive + 1)).await;
                                timings.storage = Some(t_store.elapsed());
                                match get_res {
                                    Ok(s) => {
                                        let resp = Response::builder()
                                            .status(StatusCode::PARTIAL_CONTENT)
                                            .header(CONTENT_TYPE, "application/octet-stream")
                                            .header(ACCEPT_RANGES, "bytes")
                                            .header(CONTENT_LENGTH, len.to_string())
                                            .header(
                                                CONTENT_RANGE,
                                                format!("bytes {start}-{end_inclusive}/{size}"),
                                            )
                                            .body(MegaBody::Stream {
                                                rx: s.rx,
                                                len_hint: Some(len),
                                                _repo_guard: None,
                                            })
                                            .unwrap();
                                        (resp, 0, len, None)
                                    }
                                    Err(e) => map_storage_error(&e, true),
                                }
                            }
                            Ok(RangeOutcome::IgnoreServeFull) => {
                                let get_res = s3.open_get(repo, &obj_id, None).await;
                                timings.storage = Some(t_store.elapsed());
                                match get_res {
                                    Ok(s) => {
                                        let total = s.total_size;
                                        let resp = Response::builder()
                                            .status(StatusCode::OK)
                                            .header(CONTENT_TYPE, "application/octet-stream")
                                            .header(ACCEPT_RANGES, "bytes")
                                            .header(CONTENT_LENGTH, total.to_string())
                                            .body(MegaBody::Stream {
                                                rx: s.rx,
                                                len_hint: Some(total),
                                                _repo_guard: None,
                                            })
                                            .unwrap();
                                        (resp, 0, total, None)
                                    }
                                    Err(e) => map_storage_error(&e, true),
                                }
                            }
                            Err(RangeError::BadRequest(msg)) => {
                                timings.storage = Some(t_store.elapsed());
                                (
                                    status_text(StatusCode::BAD_REQUEST, msg),
                                    0,
                                    0,
                                    Some(msg.to_string()),
                                )
                            }
                            Err(RangeError::NotSatisfiable { size }) => {
                                timings.storage = Some(t_store.elapsed());
                                range_not_satisfiable_resp(size)
                            }
                        }
                    } else {
                        let t_store = Instant::now();
                        let get_res = s3.open_get(repo, &obj_id, None).await;
                        timings.storage = Some(t_store.elapsed());
                        match get_res {
                            Ok(s) => {
                                let total = s.total_size;
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/octet-stream")
                                    .header(ACCEPT_RANGES, "bytes")
                                    .header(CONTENT_LENGTH, total.to_string())
                                    .body(MegaBody::Stream {
                                        rx: s.rx,
                                        len_hint: Some(total),
                                        _repo_guard: None,
                                    })
                                    .unwrap();
                                (resp, 0, total, None)
                            }
                            Err(e) => map_storage_error(&e, true),
                        }
                    }
                }
                Method::POST => {
                    let expected_len = match parse_content_length(req.headers()) {
                        Ok(v) => v,
                        Err((status, msg)) => {
                            return (status_text(status, msg), 0, 0, Some(msg.to_string()));
                        }
                    };
                    if let Err(e) = state
                        .storage
                        .check_upload_quota(
                            group,
                            quota_bytes,
                            true,
                            obj_id.kind,
                            expected_len.unwrap_or(1),
                        )
                        .await
                    {
                        return map_storage_error(&e, true);
                    }
                    let bytes_counter = Arc::new(AtomicU64::new(0));
                    let reader =
                        IncomingBodyReader::new(req.into_body(), Arc::clone(&bytes_counter));
                    let (res, up_timings) = s3
                        .put_blob_from_reader_timed(repo, obj_id, expected_len, reader)
                        .await;
                    timings.body_read = Some(up_timings.body_read);
                    timings.storage = Some(up_timings.storage);
                    let bytes_in = bytes_counter.load(Ordering::Relaxed);
                    match res {
                        Ok(()) => (
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, "0")
                                .body(MegaBody::empty())
                                .unwrap(),
                            bytes_in,
                            0,
                            None,
                        ),
                        Err(e) => {
                            let (r, _, _, msg) = map_storage_error(&e, true);
                            (r, bytes_in, 0, msg)
                        }
                    }
                }
                Method::DELETE => {
                    let t_store = Instant::now();
                    let del_res = s3.delete_blob(repo, &obj_id).await;
                    timings.storage = Some(t_store.elapsed());
                    match del_res {
                        Ok(_) => (
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, "0")
                                .body(MegaBody::empty())
                                .unwrap(),
                            0,
                            0,
                            None,
                        ),
                        Err(e) => map_storage_error(&e, true),
                    }
                }
                _ => (
                    status_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
                    0,
                    0,
                    Some("method not allowed".to_string()),
                ),
            }
        }
    }
}

fn respond_list_json(
    headers: &HeaderMap,
    entries: Vec<BlobEntry>,
) -> (Response<MegaBody>, u64, u64, Option<String>) {
    let is_v2 = headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.split(',').any(|p| p.trim().split(';').next().unwrap_or("").trim() == RESTIC_V2_MIME));

    let (mime, json_bytes) = if is_v2 {
        (
            RESTIC_V2_MIME,
            serde_json::to_vec(&entries).unwrap_or_else(|_| b"[]".to_vec()),
        )
    } else {
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        (
            RESTIC_V1_MIME,
            serde_json::to_vec(&names).unwrap_or_else(|_| b"[]".to_vec()),
        )
    };

    let len = json_bytes.len();
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime)
        .header(CONTENT_LENGTH, len.to_string())
        .body(MegaBody::full(Bytes::from(json_bytes)))
        .unwrap();
    (resp, 0, len as u64, None)
}

fn parse_content_length(headers: &HeaderMap) -> Result<Option<u64>, (StatusCode, &'static str)> {
    let Some(v) = headers.get(CONTENT_LENGTH) else {
        return Ok(None);
    };
    let s = v
        .to_str()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid Content-Length header"))?;
    let n = s
        .trim()
        .parse::<u64>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid Content-Length integer"))?;
    Ok(Some(n))
}

fn range_not_satisfiable_resp(size: u64) -> (Response<MegaBody>, u64, u64, Option<String>) {
    let resp = Response::builder()
        .status(StatusCode::RANGE_NOT_SATISFIABLE)
        .header(CONTENT_RANGE, format!("bytes */{size}"))
        .header(CONTENT_LENGTH, "0")
        .body(MegaBody::empty())
        .unwrap();
    (
        resp,
        0,
        0,
        Some("416 Range Not Satisfiable".to_string()),
    )
}

fn map_storage_error(
    err: &StorageError,
    is_s3: bool,
) -> (Response<MegaBody>, u64, u64, Option<String>) {
    let (status, msg) = match err {
        StorageError::NotFound(_) => (StatusCode::NOT_FOUND, err.to_string()),
        StorageError::AlreadyExists(_) => (StatusCode::FORBIDDEN, err.to_string()),
        StorageError::RepoAlreadyExists(_)
        | StorageError::Conflict(_)
        | StorageError::RepoBusy(_) => (StatusCode::CONFLICT, err.to_string()),
        StorageError::ChecksumMismatch | StorageError::InvalidInput(_) => {
            (StatusCode::BAD_REQUEST, err.to_string())
        }
        StorageError::PayloadTooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, err.to_string()),
        StorageError::InsufficientStorage(_) => {
            (StatusCode::INSUFFICIENT_STORAGE, err.to_string())
        }
        StorageError::Unsupported(_) => (StatusCode::NOT_IMPLEMENTED, err.to_string()),
        StorageError::Cancelled => (StatusCode::SERVICE_UNAVAILABLE, err.to_string()),
        StorageError::Other(_) if is_s3 => (StatusCode::BAD_GATEWAY, err.to_string()),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let resp = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, msg.len().to_string())
        .body(MegaBody::full(Bytes::from(msg.clone())))
        .unwrap();
    (resp, 0, msg.len() as u64, Some(msg))
}

fn service_unavailable_retry_after(msg: String) -> (Response<MegaBody>, u64, u64, Option<String>) {
    let resp = Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(RETRY_AFTER, "30")
        .header(CONTENT_LENGTH, msg.len().to_string())
        .body(MegaBody::full(Bytes::from(msg.clone())))
        .unwrap();
    (resp, 0, msg.len() as u64, Some(msg))
}

fn map_sync_op_error(err: &SyncOpError) -> (Response<MegaBody>, u64, u64, Option<String>) {
    match err {
        SyncOpError::Offline503(m) | SyncOpError::Timeout503(m) => {
            service_unavailable_retry_after(m.clone())
        }
        SyncOpError::Conflict409(m) => (
            status_text(StatusCode::CONFLICT, m),
            0,
            m.len() as u64,
            Some(m.clone()),
        ),
        SyncOpError::Storage(e) => map_storage_error(e, false),
    }
}

fn status_text(status: StatusCode, msg: &str) -> Response<MegaBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, msg.len().to_string())
        .body(MegaBody::full(Bytes::from(msg.to_string())))
        .unwrap()
}

pub fn request_id_from_headers(headers: &HeaderMap) -> String {
    if let Some(val) = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic()))
    {
        return val.to_string();
    }
    Uuid::new_v4().simple().to_string()
}
