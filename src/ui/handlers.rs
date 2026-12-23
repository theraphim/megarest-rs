//! `UiRouter` implementation and 5-tab HTTP/HTMX/SSE/JSON Admin UI handlers.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use askama::Template;
use bytes::Bytes;
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use parking_lot::Mutex;
use percent_encoding::percent_decode_str;
use serde::Serialize;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::auth::{BackendKind, EffectiveBackend, GroupLocalRole};
use crate::cache::CacheDetailedStats;
use crate::config::RedactedConfigSummary;
use crate::http::handlers::{AppState, MegaBody, UiBoxFuture, UiRouter};
use crate::http::ranges::format_rfc3339_ns;
use crate::http::telemetry::{
    HttpTelemetrySnapshot, ListenerDescription, ListenerPolicy, PeerInfo, RequestFilter,
};
use crate::peer::SyncOpError;
use crate::reload::{ReloadState, ReloadTrigger};
use crate::storage::fd_cache::statvfs;
use crate::storage::redb_index::Watermark;
use crate::storage::{
    CompactOptions, ObjectRepo, PackSummary, RepoStats, StorageError, validate_repo_or_group_name,
};
use crate::telemetry;

use super::assets::{serve_static, static_url};
use super::auth::{
    LoginOutcome, SessionCheck, SessionUser, UiAuthManager, encode_query_value, now_unix_secs,
    sanitize_next_path,
};
use super::csrf::CrossOriginProtection;
use super::flash::{FlashMessage, FlashStore};
use super::proxy::{ProxyMeta, prefixed_path};
use super::sse::{SseRender, SseTimings, stream_html_sse, stream_sse};
use super::users::UiUsersStore;

const PACK_ENTRIES_PAGE_SIZE: usize = 100;

#[derive(Clone)]
struct JobProgressState {
    notify: Arc<Notify>,
    running: bool,
    percent: u64,
    state_label: String,
    detail: String,
    error: Option<String>,
}

pub struct UiHandler {
    users: Arc<UiUsersStore>,
    auth: Arc<UiAuthManager>,
    ui_notify: Arc<Notify>,
    sse_timings: SseTimings,
    compact_jobs: Arc<Mutex<HashMap<ObjectRepo, JobProgressState>>>,
    verify_jobs: Arc<Mutex<HashMap<ObjectRepo, JobProgressState>>>,
}

impl UiHandler {
    pub fn new(users: Arc<UiUsersStore>, session_secret: Option<&[u8]>, session_ttl: Duration) -> Self {
        Self {
            users,
            auth: Arc::new(UiAuthManager::new(session_secret, session_ttl)),
            ui_notify: Arc::new(Notify::new()),
            sse_timings: SseTimings::default(),
            compact_jobs: Arc::new(Mutex::new(HashMap::new())),
            verify_jobs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_sse_timings(mut self, sse_timings: SseTimings) -> Self {
        self.sse_timings = sse_timings;
        self
    }

    pub fn auth_manager(&self) -> &Arc<UiAuthManager> {
        &self.auth
    }

    pub fn users_store(&self) -> &Arc<UiUsersStore> {
        &self.users
    }
}

impl UiRouter for UiHandler {
    fn handle(
        &self,
        state: Arc<AppState>,
        req: Request<Bytes>,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: String,
    ) -> UiBoxFuture<'static> {
        let handler = Arc::new(UiHandlerRef {
            users: Arc::clone(&self.users),
            auth: Arc::clone(&self.auth),
            ui_notify: Arc::clone(&self.ui_notify),
            sse_timings: self.sse_timings,
            compact_jobs: Arc::clone(&self.compact_jobs),
            verify_jobs: Arc::clone(&self.verify_jobs),
        });
        Box::pin(async move { handler.dispatch(state, req, peer, policy, req_id).await })
    }
}

#[derive(Clone)]
pub(super) struct UiHandlerRef {
    pub(super) users: Arc<UiUsersStore>,
    pub(super) auth: Arc<UiAuthManager>,
    pub(super) ui_notify: Arc<Notify>,
    pub(super) sse_timings: SseTimings,
    compact_jobs: Arc<Mutex<HashMap<ObjectRepo, JobProgressState>>>,
    verify_jobs: Arc<Mutex<HashMap<ObjectRepo, JobProgressState>>>,
}

impl UiHandlerRef {
    pub(super) fn notify_ui(&self) {
        self.ui_notify.notify_waiters();
    }

    async fn dispatch(
        &self,
        state: Arc<AppState>,
        req: Request<Bytes>,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: String,
    ) -> Response<MegaBody> {
        let path = req.uri().path().to_string();
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| path.clone());
        let method = req.method().clone();
        let query = parse_query(req.uri().query());
        let is_json = query_first(&query, "format") == Some("json");
        let proxy = ProxyMeta::from_request(req.headers(), peer, &state.ui_config.trusted_proxies);

        if path.starts_with("/static/") {
            return serve_static(&method, &path);
        }

        if let Err(msg) = CrossOriginProtection::check(&method, req.headers(), &proxy) {
            return error_response(&method, StatusCode::FORBIDDEN, is_json, msg);
        }

        if path == "/login" {
            return match method {
                Method::GET | Method::HEAD => {
                    self.handle_login_get(&state, &req, &query, &proxy).await
                }
                Method::POST => self.handle_login_post(&state, &req, &proxy).await,
                _ => method_not_allowed("GET, HEAD, POST"),
            };
        }

        if path == "/logout" {
            return match method {
                Method::POST => self.handle_logout_post(&proxy),
                _ => method_not_allowed("POST"),
            };
        }

        let users_table = self.users.snapshot();
        let session = match self
            .auth
            .verify_session_cookie(req.headers(), now_unix_secs(), &users_table)
        {
            SessionCheck::Authenticated(s) => s,
            SessionCheck::Unauthenticated { clear_cookie } => {
                return self.auth.unauthorized_response(
                    &method,
                    &path_and_query,
                    &path,
                    req.headers(),
                    is_json,
                    &proxy,
                    clear_cookie,
                );
            }
        };

        let mut resp = self
            .dispatch_authed(
                &state, &req, &method, &path, &query, is_json, &proxy, &session, peer, policy,
                &req_id,
            )
            .await;

        let h = resp.headers_mut();
        if !h.contains_key(CACHE_CONTROL) {
            h.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
        }
        if !h.contains_key(X_CONTENT_TYPE_OPTIONS) {
            h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        }
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_authed(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        path: &str,
        query: &HashMap<String, Vec<String>>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        if path == "/" {
            if *method != Method::GET && *method != Method::HEAD {
                return method_not_allowed("GET, HEAD");
            }
            return redirect_see_other(&proxy.prefixed("/status"));
        }

        // Tab 1: Status
        if path == "/status" {
            return self
                .handle_status(state, method, req.headers(), is_json, proxy, session)
                .await;
        }
        if path == "/status/events" {
            return self
                .handle_status_events(state, method, proxy, peer, policy, req_id)
                .await;
        }

        // Tab 2: Groups & Repos
        if path == "/groups" {
            return self
                .handle_groups(state, method, req.headers(), is_json, proxy, session)
                .await;
        }
        if path == "/groups/create" {
            return self
                .handle_group_create(state, req, method, is_json, proxy, session)
                .await;
        }
        if let Some(rest) = path.strip_prefix("/groups/") {
            return self
                .dispatch_groups(
                    state, req, method, rest, query, is_json, proxy, session, peer, policy, req_id,
                )
                .await;
        }

        // Tab 3: Trash
        if path == "/trash" {
            return self
                .handle_trash(state, method, req.headers(), is_json, proxy, session)
                .await;
        }
        if let Some(rest) = path.strip_prefix("/trash/") {
            return self
                .dispatch_trash(state, req, method, rest, is_json, proxy, session)
                .await;
        }

        // Tab 4: Requests
        if path == "/requests" {
            return self
                .handle_requests(state, method, req.headers(), query, is_json, proxy, session)
                .await;
        }
        if path == "/requests/events" {
            return self
                .handle_requests_events(state, method, query, proxy, peer, policy, req_id)
                .await;
        }

        // Tab 5: Tools
        if path == "/tools" {
            return self
                .handle_tools(state, method, req.headers(), is_json, proxy, session)
                .await;
        }
        if path == "/tools/reload" {
            return self
                .handle_tools_reload(state, method, proxy, session)
                .await;
        }
        if path == "/tools/cache/clear" {
            return self
                .handle_tools_cache_clear(state, method, proxy, session);
        }
        if path == "/tools/s3/rescan" {
            return self
                .handle_tools_s3_rescan(state, method, proxy, session)
                .await;
        }
        if path == "/tools/users/add" {
            return self
                .handle_tools_user_add(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/users/passwd" {
            return self
                .handle_tools_user_passwd(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/users/remove" {
            return self
                .handle_tools_user_remove(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/portal/users/add" {
            return self
                .handle_tools_portal_user_add(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/portal/users/update" {
            return self
                .handle_tools_portal_user_update(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/portal/users/remove" {
            return self
                .handle_tools_portal_user_remove(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/portal/invites/add" {
            return self
                .handle_tools_portal_invite_add(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/portal/invites/revoke" {
            return self
                .handle_tools_portal_invite_revoke(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/portal/providers/add" {
            return self
                .handle_tools_portal_provider_add(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/portal/providers/remove" {
            return self
                .handle_tools_portal_provider_remove(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/ui-users/add" {
            return self
                .handle_tools_ui_user_add(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/ui-users/passwd" {
            return self
                .handle_tools_ui_user_passwd(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/tools/ui-users/remove" {
            return self
                .handle_tools_ui_user_remove(state, req, method, is_json, proxy, session)
                .await;
        }

        // Tab 6: Peer Replication
        if path == "/peer" {
            return self
                .handle_peer(state, method, req.headers(), is_json, proxy, session)
                .await;
        }
        if path == "/peer/events" {
            return self
                .handle_peer_events(state, method, proxy, peer, policy, req_id)
                .await;
        }
        if path == "/peer/resync" {
            return self
                .handle_peer_resync(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/peer/break-glass" {
            return self
                .handle_peer_break_glass(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/peer/rebootstrap" {
            return self
                .handle_peer_rebootstrap(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/peer/unfence" {
            return self
                .handle_peer_unfence(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/peer/exit-standalone" {
            return self
                .handle_peer_exit_standalone(state, req, method, is_json, proxy, session)
                .await;
        }
        if path == "/peer/conflicts/clear" {
            return self
                .handle_peer_conflicts_clear(state, req, method, is_json, proxy, session)
                .await;
        }

        error_response(method, StatusCode::NOT_FOUND, is_json, "page not found")
    }

    async fn handle_login_get(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        query: &HashMap<String, Vec<String>>,
        proxy: &ProxyMeta,
    ) -> Response<MegaBody> {
        let users = self.users.snapshot();
        if let SessionCheck::Authenticated(_) =
            self.auth
                .verify_session_cookie(req.headers(), now_unix_secs(), &users)
        {
            return redirect_see_other(&proxy.prefixed("/status"));
        }

        let next = query_first(query, "next")
            .map(|n| sanitize_next_path(n, &proxy.base_path))
            .unwrap_or_default();

        render_login_page(
            req.method(),
            StatusCode::OK,
            LoginTemplate {
                bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                bootstrap_js_url: static_url(&proxy.base_path, "vendor/bootstrap.bundle.min.js"),
                app_css_url: static_url(&proxy.base_path, "app.css"),
                app_js_url: static_url(&proxy.base_path, "app.js"),
                login_action: proxy.prefixed("/login"),
                next,
                username: String::new(),
                users_file: state.ui_config.users_file.display().to_string(),
                users_unconfigured: users.is_empty(),
                error: None,
            },
        )
    }

    async fn handle_login_post(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        proxy: &ProxyMeta,
    ) -> Response<MegaBody> {
        let form = parse_form_urlencoded(req.body());
        let username = form_first(&form, "username").unwrap_or("").to_string();
        let password = form_first(&form, "password").unwrap_or("");
        let next_raw = form_first(&form, "next").unwrap_or("");
        let safe_next = sanitize_next_path(next_raw, &proxy.base_path);

        let outcome = self
            .auth
            .verify_login(
                Instant::now(),
                &proxy.client_ip,
                &username,
                password,
                &self.users,
            )
            .await;

        let users = self.users.snapshot();
        match outcome {
            LoginOutcome::Authenticated(user) => {
                let token = self.auth.sign_session(&user.username, now_unix_secs());
                let dest = if safe_next.is_empty() {
                    proxy.prefixed("/status")
                } else {
                    proxy.prefixed(&safe_next)
                };
                let mut resp = redirect_see_other(&dest);
                self.auth.set_session_cookie(resp.headers_mut(), proxy, &token);
                resp
            }
            LoginOutcome::RateLimited => render_login_page(
                req.method(),
                StatusCode::TOO_MANY_REQUESTS,
                LoginTemplate {
                    bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                    bootstrap_js_url: static_url(
                        &proxy.base_path,
                        "vendor/bootstrap.bundle.min.js",
                    ),
                    app_css_url: static_url(&proxy.base_path, "app.css"),
                    app_js_url: static_url(&proxy.base_path, "app.js"),
                    login_action: proxy.prefixed("/login"),
                    next: safe_next,
                    username,
                    users_file: state.ui_config.users_file.display().to_string(),
                    users_unconfigured: users.is_empty(),
                    error: Some(
                        "Too many failed sign-in attempts. Wait before trying again.".to_string(),
                    ),
                },
            ),
            LoginOutcome::Unconfigured => render_login_page(
                req.method(),
                StatusCode::FORBIDDEN,
                LoginTemplate {
                    bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                    bootstrap_js_url: static_url(
                        &proxy.base_path,
                        "vendor/bootstrap.bundle.min.js",
                    ),
                    app_css_url: static_url(&proxy.base_path, "app.css"),
                    app_js_url: static_url(&proxy.base_path, "app.js"),
                    login_action: proxy.prefixed("/login"),
                    next: safe_next,
                    username,
                    users_file: state.ui_config.users_file.display().to_string(),
                    users_unconfigured: true,
                    error: Some("No UI operators are configured in ui-users.toml.".to_string()),
                },
            ),
            LoginOutcome::Invalid => render_login_page(
                req.method(),
                StatusCode::UNAUTHORIZED,
                LoginTemplate {
                    bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                    bootstrap_js_url: static_url(
                        &proxy.base_path,
                        "vendor/bootstrap.bundle.min.js",
                    ),
                    app_css_url: static_url(&proxy.base_path, "app.css"),
                    app_js_url: static_url(&proxy.base_path, "app.js"),
                    login_action: proxy.prefixed("/login"),
                    next: safe_next,
                    username,
                    users_file: state.ui_config.users_file.display().to_string(),
                    users_unconfigured: false,
                    error: Some("Invalid username or password.".to_string()),
                },
            ),
        }
    }

    fn handle_logout_post(&self, proxy: &ProxyMeta) -> Response<MegaBody> {
        let mut resp = redirect_see_other(&proxy.prefixed("/login"));
        self.auth.clear_session_cookie(resp.headers_mut(), proxy);
        resp
    }

    // -------------------------------------------------------------------------
    // Tab 1: Status
    // -------------------------------------------------------------------------

    async fn build_status_view(&self, state: &Arc<AppState>) -> StatusView {
        let shutdown = *state.shutdown_rx.borrow();
        let (healthy, health_detail, free_bytes, total_bytes) = if shutdown {
            (false, "Daemon is shutting down".to_string(), 0, 0)
        } else if state.storage.is_stateless_s3() {
            let s3_res = tokio::time::timeout(
                Duration::from_secs(2),
                state.config_store().health_probe(),
            )
            .await;
            match s3_res {
                Ok(Ok(())) => (true, "Stateless S3 ConfigStore reachable".to_string(), 0, 0),
                _ => (false, "S3 ConfigStore probe failed".to_string(), 0, 0),
            }
        } else {
            let bp = state.storage.local().base_path().to_path_buf();
            let disk_res = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::task::spawn_blocking(move || statvfs(&bp)),
            )
            .await;
            match disk_res {
                Ok(Ok(Ok(ds))) => (
                    true,
                    "Storage reachable and healthy".to_string(),
                    ds.available_bytes,
                    ds.total_bytes,
                ),
                _ => (false, "Storage statvfs probe failed".to_string(), 0, 0),
            }
        };

        let all_repos = state.storage.all_repo_stats();
        let mut total_logical = 0u64;
        let mut total_apparent = 0u64;
        let mut total_allocated = 0u64;
        let mut total_reclaimable = 0u64;
        let mut total_snapshots = 0u64;
        for (_, st, _) in &all_repos {
            total_logical = total_logical.saturating_add(st.logical_bytes);
            total_apparent = total_apparent.saturating_add(st.apparent_bytes);
            total_allocated = total_allocated.saturating_add(st.allocated_bytes);
            total_reclaimable = total_reclaimable.saturating_add(st.reclaimable_bytes());
            total_snapshots = total_snapshots.saturating_add(st.snapshot_count);
        }

        let auth_snap = state.auth.snapshot();
        let cstats = state.storage.cache().detailed_stats();
        let total_cache_reqs = cstats.hits_small + cstats.hits_main + cstats.misses;
        let hit_ratio = if total_cache_reqs > 0 {
            format!(
                "{:.1}%",
                ((cstats.hits_small + cstats.hits_main) as f64 / total_cache_reqs as f64) * 100.0
            )
        } else {
            "n/a".to_string()
        };
        let fd_stats = state.storage.fd_cache().stats();

        StatusView {
            healthy,
            health_detail,
            base_path_disk_free_bytes: free_bytes,
            base_path_disk_total_bytes: total_bytes,
            base_path_disk_free_human: human_bytes(free_bytes),
            base_path_disk_total_human: human_bytes(total_bytes),
            groups_count: auth_snap.groups.len(),
            total_repos: all_repos.len(),
            open_local_repos: state.storage.local().open_count_sync(),
            s3_groups_count: state.storage.s3_groups_snapshot().len(),
            total_logical_bytes: total_logical,
            total_apparent_bytes: total_apparent,
            total_allocated_bytes: total_allocated,
            total_reclaimable_bytes: total_reclaimable,
            total_snapshots,
            total_logical_human: human_bytes(total_logical),
            total_apparent_human: human_bytes(total_apparent),
            total_allocated_human: human_bytes(total_allocated),
            total_reclaimable_human: human_bytes(total_reclaimable),
            cache: cstats,
            cache_hit_ratio: hit_ratio,
            cache_usage_human: format!(
                "{} / {}",
                human_bytes((cstats.small_bytes + cstats.main_bytes) as u64),
                human_bytes(cstats.max_bytes as u64)
            ),
            fd_cache_hits: fd_stats.hits,
            fd_cache_misses: fd_stats.misses,
            fd_cache_evictions: fd_stats.evictions,
            fd_cache_open: fd_stats.open_fds,
            listeners: state.listeners.clone(),
            http: state.http_telemetry.snapshot(None),
            reload: state.reloader.state_snapshot(),
        }
    }

    async fn handle_status(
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
        let data = self.build_status_view(state).await;
        if is_json {
            return json_response(method, StatusCode::OK, &data);
        }
        let mut resp = if super::auth::is_htmx_request(req_headers) {
            render_template(method, StatusCode::OK, StatusBodyTemplate { data })
        } else {
            let mut layout = build_layout(
                proxy,
                session,
                "Status",
                "status",
                Some(proxy.prefixed("/status")),
                "#status-live-body",
                true,
            );
            let tmp = render_template(method, StatusCode::OK, StatusTemplate { layout: layout.clone(), data });
            let _ = &mut layout;
            tmp
        };
        if !super::auth::is_htmx_request(req_headers)
            && let Some(fl) = FlashStore::pop(req_headers, resp.headers_mut(), proxy)
        {
            let mut layout = build_layout(
                proxy,
                session,
                "Status",
                "status",
                Some(proxy.prefixed("/status")),
                "#status-live-body",
                true,
            );
            layout.flash = Some(fl);
            let data = self.build_status_view(state).await;
            let mut rebuilt = render_template(method, StatusCode::OK, StatusTemplate { layout, data });
            rebuilt.headers_mut().extend(resp.headers().clone());
            return rebuilt;
        }
        resp
    }

    async fn handle_status_events(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        _proxy: &ProxyMeta,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let guard = state
            .http_telemetry
            .begin_sse_stream("/status/events", peer, policy, req_id);
        let me = self.clone();
        let st = Arc::clone(state);
        stream_html_sse(
            method,
            self.sse_timings,
            vec![Arc::clone(&self.ui_notify), state.http_telemetry.notify_handle()],
            state.shutdown_rx.clone(),
            Some(guard),
            move || {
                let me = me.clone();
                let st = Arc::clone(&st);
                async move {
                    let data = me.build_status_view(&st).await;
                    StatusBodyTemplate { data }
                        .render()
                        .map_err(|e| format!("render status body: {e}"))
                }
            },
        )
    }

    // -------------------------------------------------------------------------
    // Tab 2: Groups & Repositories
    // -------------------------------------------------------------------------

    async fn discover_local_group_repos(&self, state: &Arc<AppState>, group: &str) -> Vec<String> {
        let gdir = state.storage.local().base_path().join(group);
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let Ok(entries) = std::fs::read_dir(&gdir) else {
                return out;
            };
            for e in entries.flatten() {
                let p = e.path();
                if !p.is_dir() || !p.join("packs").is_dir() {
                    continue;
                }
                if let Some(name) = e.file_name().to_str()
                    && validate_repo_or_group_name(name).is_ok()
                {
                    out.push(name.to_string());
                }
            }
            out.sort();
            out
        })
        .await
        .unwrap_or_default()
    }

    async fn discover_orphaned_local_groups(&self, state: &Arc<AppState>) -> Vec<String> {
        let base = state.storage.local().base_path().to_path_buf();
        let auth_snap = state.auth.snapshot();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let Ok(entries) = std::fs::read_dir(&base) else {
                return out;
            };
            for e in entries.flatten() {
                let p = e.path();
                if !p.is_dir() {
                    continue;
                }
                let fname = e.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if name.starts_with('.') || validate_repo_or_group_name(name).is_err() {
                    continue;
                }
                if !auth_snap.groups.contains_key(name) {
                    out.push(name.to_string());
                }
            }
            out.sort();
            out
        })
        .await
        .unwrap_or_default()
    }

    async fn build_groups_list(&self, state: &Arc<AppState>, proxy: &ProxyMeta) -> Vec<GroupSummaryView> {
        let auth_snap = state.auth.snapshot();
        let all_stats = state.storage.all_repo_stats();
        let mut by_group: BTreeMap<String, Vec<(String, RepoStats)>> = BTreeMap::new();
        for (rk, st, _) in all_stats {
            by_group.entry(rk.group).or_default().push((rk.repo, st));
        }

        let mut rows = Vec::new();
        for (name, g) in &auth_snap.groups {
            let (backend_str, pack_target_bytes, s3_bucket, s3_prefix) = match &g.backend {
                EffectiveBackend::Local { pack_target_size } => {
                    ("local", *pack_target_size, None, None)
                }
                EffectiveBackend::S3(s3) => (
                    "s3",
                    0,
                    Some(s3.bucket.clone()),
                    Some(s3.prefix.clone()),
                ),
                EffectiveBackend::NotHosted { configured } => {
                    let label = match configured {
                        BackendKind::Local => "not-hosted (local)",
                        BackendKind::S3 => "not-hosted (s3)",
                    };
                    (label, 0, None, None)
                }
            };
            let is_hosted = g.is_hosted();
            let mut repo_count = 0usize;
            let mut logical = 0u64;
            let mut allocated = 0u64;
            let mut reclaimable = 0u64;
            let mut snaps = 0u64;
            if is_hosted {
                if let Some(repos) = by_group.get(name) {
                    repo_count = repos.len();
                    for (_, st) in repos {
                        logical = logical.saturating_add(st.logical_bytes);
                        allocated = allocated.saturating_add(st.allocated_bytes);
                        reclaimable = reclaimable.saturating_add(st.reclaimable_bytes());
                        snaps = snaps.saturating_add(st.snapshot_count);
                    }
                }
                if matches!(g.backend, EffectiveBackend::Local { .. }) {
                    let on_disk = self.discover_local_group_repos(state, name).await;
                    repo_count = repo_count.max(on_disk.len());
                }
            }
            rows.push(GroupSummaryView {
                name: name.clone(),
                detail_url: proxy.prefixed(&format!("/groups/{name}")),
                backend: backend_str.to_string(),
                pack_target_bytes,
                pack_target_human: if !is_hosted {
                    "N/A (not hosted)".to_string()
                } else if pack_target_bytes > 0 {
                    human_bytes(pack_target_bytes)
                } else {
                    "N/A (S3)".to_string()
                },
                user_count: g.users.len(),
                repo_count,
                logical_bytes: logical,
                logical_human: human_bytes(logical),
                allocated_bytes: allocated,
                allocated_human: human_bytes(allocated),
                reclaimable_bytes: reclaimable,
                reclaimable_human: human_bytes(reclaimable),
                snapshot_count: snaps,
                orphaned: false,
                s3_bucket,
                s3_prefix,
            });
        }

        for orphan in self.discover_orphaned_local_groups(state).await {
            let on_disk = self.discover_local_group_repos(state, &orphan).await;
            rows.push(GroupSummaryView {
                name: orphan.clone(),
                detail_url: proxy.prefixed(&format!("/groups/{orphan}")),
                backend: "local".to_string(),
                pack_target_bytes: 0,
                pack_target_human: "-".to_string(),
                user_count: 0,
                repo_count: on_disk.len(),
                logical_bytes: 0,
                logical_human: human_bytes(0),
                allocated_bytes: 0,
                allocated_human: human_bytes(0),
                reclaimable_bytes: 0,
                reclaimable_human: human_bytes(0),
                snapshot_count: 0,
                orphaned: true,
                s3_bucket: None,
                s3_prefix: None,
            });
        }

        rows
    }

    async fn handle_groups(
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
        let groups = self.build_groups_list(state, proxy).await;
        if is_json {
            return json_response(method, StatusCode::OK, &groups);
        }
        let policies = super::manage::build_groups_policy_view(state, proxy);
        let available_profiles = super::manage::load_available_profiles(state).await;
        let config_read_only = state.config_store().is_read_only();
        let mut layout = build_layout(proxy, session, "Groups", "groups", None, "", false);
        let mut temp_resp = Response::new(MegaBody::empty());
        layout.flash = FlashStore::pop(req_headers, temp_resp.headers_mut(), proxy);
        let mut resp = render_template(
            method,
            StatusCode::OK,
            GroupsTemplate {
                layout,
                groups,
                policies,
                available_profiles,
                config_read_only,
            },
        );
        resp.headers_mut().extend(temp_resp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_groups(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        rest: &str,
        query: &HashMap<String, Vec<String>>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let mut segs = rest.split('/');
        let Some(group) = segs.next().filter(|s| !s.is_empty()) else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
        if validate_repo_or_group_name(group).is_err() {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, "invalid group name");
        }
        let second = segs.next();
        if second.is_none() || second == Some("") {
            return self
                .handle_group_detail(state, method, req.headers(), group, is_json, proxy, session)
                .await;
        }
        if second == Some("events") && segs.next().is_none() {
            return self
                .handle_group_events(state, method, group, proxy, peer, policy, req_id)
                .await;
        }
        if second == Some("settings") && segs.next().is_none() {
            return self
                .handle_group_settings(state, req, method, group, is_json, proxy, session)
                .await;
        }
        if second == Some("delete") && segs.next().is_none() {
            return self
                .handle_group_delete(state, req, method, group, is_json, proxy, session)
                .await;
        }
        if second == Some("users") {
            let third = segs.next();
            if segs.next().is_none() {
                match third {
                    Some("add") => {
                        return self
                            .handle_group_user_add(state, req, method, group, is_json, proxy, session)
                            .await;
                    }
                    Some("passwd") => {
                        return self
                            .handle_group_user_passwd(
                                state, req, method, group, is_json, proxy, session,
                            )
                            .await;
                    }
                    Some("remove") => {
                        return self
                            .handle_group_user_remove(
                                state, req, method, group, is_json, proxy, session,
                            )
                            .await;
                    }
                    _ => {}
                }
            }
        }
        if second == Some("tokens") {
            let third = segs.next();
            if segs.next().is_none() {
                match third {
                    Some("add") => {
                        return self
                            .handle_group_token_add(
                                state, req, method, group, is_json, proxy, session,
                            )
                            .await;
                    }
                    Some("revoke") => {
                        return self
                            .handle_group_token_revoke(
                                state, req, method, group, is_json, proxy, session,
                            )
                            .await;
                    }
                    _ => {}
                }
            }
        }
        if second == Some("snapshots") {
            let third = segs.next();
            if (third.is_none() || third == Some("")) && segs.next().is_none() {
                return self
                    .handle_group_snapshots(state, method, group, is_json, proxy)
                    .await;
            }
            if segs.next().is_none() {
                match third {
                    Some("init") => {
                        return self
                            .handle_group_snapshot_init(state, method, group, is_json, proxy, session)
                            .await;
                    }
                    Some("create") => {
                        return self
                            .handle_group_snapshot_create(
                                state, method, group, is_json, proxy, session,
                            )
                            .await;
                    }
                    Some("restore") => {
                        return self
                            .handle_group_snapshot_restore(
                                state, req, method, group, is_json, proxy, session,
                            )
                            .await;
                    }
                    Some("delete") => {
                        return self
                            .handle_group_snapshot_delete(
                                state, req, method, group, is_json, proxy, session,
                            )
                            .await;
                    }
                    _ => {}
                }
            }
        }
        if second == Some("repos") {
            let Some(repo) = segs.next().filter(|s| !s.is_empty()) else {
                return error_response(method, StatusCode::NOT_FOUND, is_json, "repo not found");
            };
            if validate_repo_or_group_name(repo).is_err() {
                return error_response(method, StatusCode::BAD_REQUEST, is_json, "invalid repo name");
            }
            let third = segs.next();
            if third.is_none() || third == Some("") {
                return self
                    .handle_repo_detail(
                        state, method, req.headers(), group, repo, query, is_json, proxy, session,
                    )
                    .await;
            }
            match third {
                Some("packs") => {
                    let Some(vol_str) = segs.next().filter(|s| !s.is_empty()) else {
                        return error_response(method, StatusCode::NOT_FOUND, is_json, "pack not found");
                    };
                    if segs.next().is_some() {
                        return error_response(method, StatusCode::NOT_FOUND, is_json, "not found");
                    }
                    return self
                        .handle_pack_detail(
                            state, method, group, repo, vol_str, query, is_json, proxy, session,
                        )
                        .await;
                }
                Some("compact") => {
                    let fourth = segs.next();
                    if fourth == Some("events") && segs.next().is_none() {
                        return self
                            .handle_compact_events(
                                state, method, group, repo, proxy, peer, policy, req_id,
                            )
                            .await;
                    }
                    if fourth.is_none() || fourth == Some("") {
                        return self
                            .handle_repo_compact(state, req, method, group, repo, is_json, proxy, session)
                            .await;
                    }
                }
                Some("verify") => {
                    let fourth = segs.next();
                    if fourth == Some("events") && segs.next().is_none() {
                        return self
                            .handle_verify_events(
                                state, method, group, repo, proxy, peer, policy, req_id,
                            )
                            .await;
                    }
                    if fourth.is_none() || fourth == Some("") {
                        return self
                            .handle_repo_verify(state, method, group, repo, is_json, proxy, session)
                            .await;
                    }
                }
                Some("reindex") if segs.next().is_none() => {
                    return self
                        .handle_repo_reindex(state, req, method, group, repo, is_json, proxy, session)
                        .await;
                }
                Some("delete") if segs.next().is_none() => {
                    return self
                        .handle_repo_delete(state, req, method, group, repo, is_json, proxy, session)
                        .await;
                }
                _ => {}
            }
        }
        error_response(method, StatusCode::NOT_FOUND, is_json, "not found")
    }

    pub(super) async fn resolve_group_kind(&self, state: &Arc<AppState>, group: &str) -> Option<(bool, u64)> {
        let auth_snap = state.auth.snapshot();
        if let Some(g) = auth_snap.groups.get(group) {
            return match &g.backend {
                EffectiveBackend::Local { pack_target_size } => Some((false, *pack_target_size)),
                EffectiveBackend::S3(_) => Some((true, 0)),
                EffectiveBackend::NotHosted { .. } => None,
            };
        }
        let gdir = state.storage.local().base_path().join(group);
        if gdir.is_dir() {
            return Some((false, state.storage.storage_cfg().pack_target_size));
        }
        None
    }

    async fn build_group_body(
        &self,
        state: &Arc<AppState>,
        group: &str,
        is_s3: bool,
        proxy: &ProxyMeta,
    ) -> Vec<RepoRowView> {
        let mut by_repo: BTreeMap<String, RepoStats> = BTreeMap::new();
        for (rk, st, s3_flag) in state.storage.all_repo_stats() {
            if rk.group == group && s3_flag == is_s3 {
                by_repo.insert(rk.repo, st);
            }
        }
        if !is_s3 {
            for rname in self.discover_local_group_repos(state, group).await {
                by_repo.entry(rname).or_default();
            }
        }

        let ver_jobs = self.verify_jobs.lock();
        let cmp_jobs = self.compact_jobs.lock();
        by_repo
            .into_iter()
            .map(|(repo, st)| {
                let rk = ObjectRepo {
                    group: group.to_string(),
                    repo: repo.clone(),
                };
                let verify_running = ver_jobs.get(&rk).is_some_and(|j| j.running);
                let compact_running =
                    st.compaction_in_progress || cmp_jobs.get(&rk).is_some_and(|j| j.running);
                RepoRowView {
                    detail_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}")),
                    repo,
                    initialized: st.initialized,
                    logical_bytes: st.logical_bytes,
                    apparent_bytes: st.apparent_bytes,
                    allocated_bytes: st.allocated_bytes,
                    reclaimable_bytes: st.reclaimable_bytes(),
                    logical_human: human_bytes(st.logical_bytes),
                    apparent_human: human_bytes(st.apparent_bytes),
                    allocated_human: human_bytes(st.allocated_bytes),
                    reclaimable_human: human_bytes(st.reclaimable_bytes()),
                    snapshot_count: st.snapshot_count,
                    deletes_since_compaction: st.deletes_since_compaction,
                    pack_count: st.pack_count,
                    last_modified_unix: st.last_modified_unix,
                    last_compaction_unix: st.last_compaction_unix,
                    last_modified_rfc3339: fmt_unix_or_dash(st.last_modified_unix),
                    last_compaction_rfc3339: fmt_unix_or_dash(st.last_compaction_unix),
                    compaction_in_progress: compact_running,
                    verify_in_progress: verify_running,
                }
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_group_detail(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        req_headers: &HeaderMap,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let (is_s3, pack_target, is_hosted) = match self.resolve_group_kind(state, group).await {
            Some((is_s3, pt)) => (is_s3, pt, true),
            None => {
                let auth_snap = state.auth.snapshot();
                match auth_snap.groups.get(group).map(|g| &g.backend) {
                    Some(EffectiveBackend::NotHosted { configured }) => {
                        (matches!(configured, BackendKind::S3), 0, false)
                    }
                    _ => {
                        return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
                    }
                }
            }
        };
        let repos = if is_hosted {
            self.build_group_body(state, group, is_s3, proxy).await
        } else {
            Vec::new()
        };
        if is_json {
            return json_response(method, StatusCode::OK, &repos);
        }

        let mut layout = build_layout(
            proxy,
            session,
            &format!("Group: {group}"),
            "groups",
            Some(proxy.prefixed(&format!("/groups/{group}"))),
            "#group-live-body",
            true,
        );
        let mut temp_resp = Response::new(MegaBody::empty());
        layout.flash = FlashStore::pop(req_headers, temp_resp.headers_mut(), proxy);
        let mut resp = if super::auth::is_htmx_request(req_headers) {
            render_template(method, StatusCode::OK, GroupBodyTemplate { repos })
        } else {
            let repo_names: Vec<String> = repos.iter().map(|r| r.repo.clone()).collect();
            let manage = super::manage::build_group_manage_view(
                state,
                group,
                is_s3,
                pack_target,
                &repo_names,
            )
            .await;
            render_template(
                method,
                StatusCode::OK,
                GroupDetailTemplate {
                    layout,
                    group: group.to_string(),
                    is_s3,
                    json_url: proxy.prefixed(&format!("/groups/{group}?format=json")),
                    events_url: proxy.prefixed(&format!("/groups/{group}/events")),
                    repos,
                    manage,
                },
            )
        };
        resp.headers_mut().extend(temp_resp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_group_events(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        proxy: &ProxyMeta,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let Some((is_s3, _)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, false, "group not found");
        };
        let guard = state.http_telemetry.begin_sse_stream(
            &format!("/groups/{group}/events"),
            peer,
            policy,
            req_id,
        );
        let me = self.clone();
        let st = Arc::clone(state);
        let g = group.to_string();
        let p = proxy.clone();
        stream_html_sse(
            method,
            self.sse_timings,
            vec![Arc::clone(&self.ui_notify)],
            state.shutdown_rx.clone(),
            Some(guard),
            move || {
                let me = me.clone();
                let st = Arc::clone(&st);
                let g = g.clone();
                let p = p.clone();
                async move {
                    let repos = me.build_group_body(&st, &g, is_s3, &p).await;
                    GroupBodyTemplate { repos }
                        .render()
                        .map_err(|e| format!("render group body: {e}"))
                }
            },
        )
    }

    async fn build_repo_view(
        &self,
        state: &Arc<AppState>,
        group: &str,
        repo: &str,
        pack_filter: &str,
        proxy: &ProxyMeta,
    ) -> Result<RepoDetailView, (StatusCode, String)> {
        let Some((is_s3, pack_target)) = self.resolve_group_kind(state, group).await else {
            return Err((StatusCode::NOT_FOUND, "group not found".to_string()));
        };
        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };

        let (stats, watermark, deletes_log_bytes, lock_count, packs_raw) = if is_s3 {
            let Some(s3) = state.storage.s3_group(group) else {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, "S3 group unavailable".to_string()));
            };
            let st = match s3.get_cached_stats(repo) {
                Some(s) => s,
                None => s3
                    .rescan_repo_stats(repo, CancellationToken::new())
                    .await
                    .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?,
            };
            let lc = s3
                .lock_count(repo)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if !st.initialized && lc == 0 {
                return Err((StatusCode::NOT_FOUND, "S3 repository not found".to_string()));
            }
            (st, Watermark::default(), 0, lc, Vec::new())
        } else {
            let guard = state
                .storage
                .local()
                .open_repo(&rk, pack_target)
                .await
                .map_err(|e| match e {
                    StorageError::NotFound(m) => (StatusCode::NOT_FOUND, m),
                    other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
                })?;
            let st = guard.stats_snapshot();
            let wm = guard.read_watermark().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let dlb = guard.deletes_log_bytes();
            let lc = guard.lock_count().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let packs = guard.list_packs().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            (st, wm, dlb, lc, packs)
        };

        let packs: Vec<PackRowView> = packs_raw
            .into_iter()
            .filter(|p| match pack_filter {
                "compactable" => p.sealed && p.reclaimable_bytes > 0,
                "dead" => p.sealed && p.live_blobs == 0,
                "active" => !p.sealed,
                _ => true,
            })
            .map(|p| {
                let vol_hex = format!("{:016x}", p.vol_id);
                PackRowView {
                    vol_id: p.vol_id,
                    vol_id_hex: vol_hex.clone(),
                    detail_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}/packs/{vol_hex}")),
                    sealed: p.sealed,
                    live_blobs: p.live_blobs,
                    total_blobs: p.total_blobs,
                    live_human: human_bytes(p.live_bytes),
                    reclaimable_bytes: p.reclaimable_bytes,
                    reclaimable_human: human_bytes(p.reclaimable_bytes),
                    apparent_human: human_bytes(p.apparent_bytes),
                    allocated_human: human_bytes(p.allocated_bytes),
                }
            })
            .collect();

        let compact_job = self.compact_jobs.lock().get(&rk).map(|j| {
            job_to_view(
                j,
                "Compaction Progress",
                "compact-status-box",
                "compact-sse-badge",
                proxy.prefixed(&format!("/groups/{group}/repos/{repo}/compact/events")),
            )
        });
        let verify_job = self.verify_jobs.lock().get(&rk).map(|j| {
            job_to_view(
                j,
                "Verification Progress",
                "verify-status-box",
                "verify-sse-badge",
                proxy.prefixed(&format!("/groups/{group}/repos/{repo}/verify/events")),
            )
        });

        let (group_read_only, config_read_only) = (
            matches!(
                state.auth.snapshot().groups.get(group).map(|g| g.local_role),
                Some(GroupLocalRole::Passive | GroupLocalRole::Archive)
            ),
            state.config_store().is_read_only(),
        );

        Ok(RepoDetailView {
            group: group.to_string(),
            repo: repo.to_string(),
            is_s3,
            group_read_only,
            config_read_only,
            group_url: proxy.prefixed(&format!("/groups/{group}")),
            json_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}?format=json")),
            compact_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}/compact")),
            verify_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}/verify")),
            reindex_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}/reindex")),
            delete_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}/delete")),
            filter_all_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}?filter=all")),
            filter_compactable_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}?filter=compactable")),
            filter_dead_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}?filter=dead")),
            filter_active_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}?filter=active")),
            pack_filter: pack_filter.to_string(),
            logical_human: human_bytes(stats.logical_bytes),
            apparent_human: human_bytes(stats.apparent_bytes),
            allocated_human: human_bytes(stats.allocated_bytes),
            reclaimable_human: human_bytes(stats.reclaimable_bytes()),
            deletes_log_human: human_bytes(deletes_log_bytes),
            last_modified_rfc3339: fmt_unix_or_dash(stats.last_modified_unix),
            last_compaction_rfc3339: fmt_unix_or_dash(stats.last_compaction_unix),
            active_vol_hex: if watermark.active_vol_id == 0 {
                "-".to_string()
            } else {
                format!("{:016x}", watermark.active_vol_id)
            },
            stats,
            watermark,
            deletes_log_bytes,
            lock_count,
            packs,
            compact_job,
            verify_job,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_repo_detail(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        req_headers: &HeaderMap,
        group: &str,
        repo: &str,
        query: &HashMap<String, Vec<String>>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let filter = query_first(query, "filter").unwrap_or("all");
        let data = match self.build_repo_view(state, group, repo, filter, proxy).await {
            Ok(d) => d,
            Err((st, msg)) => return error_response(method, st, is_json, &msg),
        };
        if is_json {
            return json_response(method, StatusCode::OK, &data);
        }
        let mut layout = build_layout(
            proxy,
            session,
            &format!("Repo: {group}/{repo}"),
            "groups",
            None,
            "",
            false,
        );
        let mut temp_resp = Response::new(MegaBody::empty());
        layout.flash = FlashStore::pop(req_headers, temp_resp.headers_mut(), proxy);
        let mut resp = render_template(method, StatusCode::OK, RepoDetailTemplate { layout, data });
        resp.headers_mut().extend(temp_resp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_pack_detail(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        repo: &str,
        vol_str: &str,
        query: &HashMap<String, Vec<String>>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let Some((is_s3, pack_target)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "pack segments do not exist on S3 backend",
            );
        }
        let vol_id = parse_vol_id(vol_str);
        let Some(vol_id) = vol_id else {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, "invalid pack volume ID");
        };

        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };
        let guard = match state.storage.local().open_repo(&rk, pack_target).await {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                return error_response(method, StatusCode::NOT_FOUND, is_json, &m);
            }
            Err(e) => return error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
        };
        let Some(pack) = (match guard.get_pack(vol_id) {
            Ok(p) => p,
            Err(e) => return error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
        }) else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "pack not found");
        };
        let all_entries = match guard.list_blobs_in_pack(vol_id) {
            Ok(v) => v,
            Err(e) => return error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
        };

        let total_entries = all_entries.len();
        let total_pages = total_entries.div_ceil(PACK_ENTRIES_PAGE_SIZE).max(1);
        let page = query_first(query, "page")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1)
            .clamp(1, total_pages);
        let start = (page - 1) * PACK_ENTRIES_PAGE_SIZE;
        let entries: Vec<PackEntryView> = all_entries
            .into_iter()
            .skip(start)
            .take(PACK_ENTRIES_PAGE_SIZE)
            .map(|(kind, dig_opt, loc)| PackEntryView {
                kind: kind.as_str().to_string(),
                id_hex: match dig_opt {
                    Some(d) => hex::encode(d),
                    None => "config".to_string(),
                },
                needle_offset: loc.needle_offset,
                payload_len: loc.payload_len,
                payload_human: human_bytes(loc.payload_len),
                seq: loc.seq,
            })
            .collect();

        let vol_id_hex = format!("{vol_id:016x}");
        let view = PackDetailTemplate {
            layout: build_layout(
                proxy,
                session,
                &format!("Pack {vol_id_hex}"),
                "groups",
                None,
                "",
                false,
            ),
            group: group.to_string(),
            repo: repo.to_string(),
            vol_id_hex: vol_id_hex.clone(),
            group_url: proxy.prefixed(&format!("/groups/{group}")),
            repo_url: proxy.prefixed(&format!("/groups/{group}/repos/{repo}")),
            json_url: proxy.prefixed(&format!(
                "/groups/{group}/repos/{repo}/packs/{vol_id_hex}?format=json&page={page}"
            )),
            apparent_human: human_bytes(pack.apparent_bytes),
            allocated_human: human_bytes(pack.allocated_bytes),
            reclaimable_human: human_bytes(pack.reclaimable_bytes),
            punched_human: human_bytes(pack.punched_bytes),
            pack,
            page,
            total_pages,
            total_entries,
            entries,
            prev_url: (page > 1).then(|| {
                proxy.prefixed(&format!(
                    "/groups/{group}/repos/{repo}/packs/{vol_id_hex}?page={}",
                    page - 1
                ))
            }),
            next_url: (page < total_pages).then(|| {
                proxy.prefixed(&format!(
                    "/groups/{group}/repos/{repo}/packs/{vol_id_hex}?page={}",
                    page + 1
                ))
            }),
        };
        if is_json {
            let payload = serde_json::json!({
                "group": view.group,
                "repo": view.repo,
                "vol_id_hex": view.vol_id_hex,
                "pack": view.pack,
                "page": view.page,
                "total_pages": view.total_pages,
                "total_entries": view.total_entries,
                "entries": view.entries,
            });
            return json_response(method, StatusCode::OK, &payload);
        }
        render_template(method, StatusCode::OK, view)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_repo_compact(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        repo: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some((is_s3, pack_target)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "compaction is not applicable to S3-backed groups",
            );
        }

        let form = parse_form_urlencoded(req.body());
        let target_vol_id = form_first(&form, "vol_id").and_then(parse_vol_id);
        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };

        let guard = match state.storage.local().open_repo(&rk, pack_target).await {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                return error_response(method, StatusCode::NOT_FOUND, is_json, &m);
            }
            Err(e) => {
                return error_response(
                    method,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    is_json,
                    &e.to_string(),
                );
            }
        };

        let notify = {
            let mut jobs = self.compact_jobs.lock();
            if let Some(existing) = jobs.get(&rk)
                && existing.running
            {
                let prog = job_to_view(
                    existing,
                    "Compaction Progress",
                    "compact-status-box",
                    "compact-sse-badge",
                    proxy.prefixed(&format!("/groups/{group}/repos/{repo}/compact/events")),
                );
                if is_json {
                    return json_response(method, StatusCode::ACCEPTED, &prog);
                }
                return render_template(method, StatusCode::ACCEPTED, ProgressFragmentTemplate { prog });
            }
            let n = Arc::new(Notify::new());
            jobs.insert(
                rk.clone(),
                JobProgressState {
                    notify: Arc::clone(&n),
                    running: true,
                    percent: 0,
                    state_label: "running".to_string(),
                    detail: "Starting compaction...".to_string(),
                    error: None,
                },
            );
            n
        };

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "repo_compact",
            target = %rk,
            target_vol_id = ?target_vol_id,
            "Admin UI triggered repository compaction"
        );

        let jobs = Arc::clone(&self.compact_jobs);
        let ui_notify = Arc::clone(&self.ui_notify);
        let rk_job = rk.clone();
        let cancel = state.storage.local().cancel_token();
        tokio::spawn(async move {
            let _repo_guard = guard;
            let n_prog = Arc::clone(&notify);
            let jobs_prog = Arc::clone(&jobs);
            let rk_prog = rk_job.clone();
            let cb = Box::new(move |p: crate::storage::CompactProgress| {
                let pct = if p.bytes_total > 0 {
                    ((p.bytes_done as f64 / p.bytes_total as f64) * 100.0).round() as u64
                } else {
                    100
                }
                .min(100);
                if let Some(st) = jobs_prog.lock().get_mut(&rk_prog) {
                    st.percent = pct;
                    st.detail = format!(
                        "Packs {}/{}: {} / {} copied ({} needles), reclaimed {}",
                        p.packs_done,
                        p.packs_total,
                        human_bytes(p.bytes_done),
                        human_bytes(p.bytes_total),
                        p.needles_done,
                        human_bytes(p.reclaimed_bytes)
                    );
                }
                n_prog.notify_waiters();
            });
            let opts = CompactOptions {
                target_vol_id,
                dead_ratio_threshold: 0.0,
                min_reclaimable_bytes: 1,
                seal_active_if_dirty: false,
            };
            let res = _repo_guard.compact(opts, cancel, Some(cb)).await;
            {
                let mut g = jobs.lock();
                if let Some(st) = g.get_mut(&rk_job) {
                    st.running = false;
                    match res {
                        Ok(rep) => {
                            telemetry::record_compaction_reclaimed(rep.reclaimed_bytes);
                            st.percent = 100;
                            st.state_label = "completed".to_string();
                            st.detail = format!(
                                "Compacted {} packs, unlinked {} dead packs, reclaimed {}",
                                rep.packs_compacted,
                                rep.packs_unlinked,
                                human_bytes(rep.reclaimed_bytes)
                            );
                            st.error = None;
                        }
                        Err(e) => {
                            st.state_label = "failed".to_string();
                            st.detail = "Compaction stopped with error".to_string();
                            st.error = Some(e.to_string());
                        }
                    }
                }
            }
            notify.notify_waiters();
            ui_notify.notify_waiters();
        });

        let prog = job_to_view(
            &self.compact_jobs.lock()[&rk],
            "Compaction Progress",
            "compact-status-box",
            "compact-sse-badge",
            proxy.prefixed(&format!("/groups/{group}/repos/{repo}/compact/events")),
        );
        if is_json {
            return json_response(method, StatusCode::ACCEPTED, &prog);
        }
        if super::auth::is_htmx_request(req.headers()) {
            return render_template(method, StatusCode::ACCEPTED, ProgressFragmentTemplate { prog });
        }
        redirect_see_other(&proxy.prefixed(&format!("/groups/{group}/repos/{repo}")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_compact_events(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        repo: &str,
        proxy: &ProxyMeta,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };
        let notify_opt = self.compact_jobs.lock().get(&rk).map(|j| Arc::clone(&j.notify));
        let notifiers = notify_opt.into_iter().collect();
        let guard = state.http_telemetry.begin_sse_stream(
            &format!("/groups/{group}/repos/{repo}/compact/events"),
            peer,
            policy,
            req_id,
        );
        let jobs = Arc::clone(&self.compact_jobs);
        let events_url = proxy.prefixed(&format!("/groups/{group}/repos/{repo}/compact/events"));
        stream_sse(
            method,
            self.sse_timings,
            notifiers,
            state.shutdown_rx.clone(),
            Some(guard),
            move || {
                let jobs = Arc::clone(&jobs);
                let rk = rk.clone();
                let events_url = events_url.clone();
                async move {
                    let (prog, running) = if let Some(j) = jobs.lock().get(&rk) {
                        (
                            job_to_view(
                                j,
                                "Compaction Progress",
                                "compact-status-box",
                                "compact-sse-badge",
                                events_url,
                            ),
                            j.running,
                        )
                    } else {
                        (
                            JobStatusView {
                                title: "Compaction Progress".to_string(),
                                container_id: "compact-status-box".to_string(),
                                badge_id: "compact-sse-badge".to_string(),
                                events_url,
                                running: false,
                                percent: 0,
                                state_label: "idle".to_string(),
                                detail: "No compaction active".to_string(),
                                error: None,
                            },
                            false,
                        )
                    };
                    let html = ProgressFragmentTemplate { prog }
                        .render()
                        .map_err(|e| format!("render compact progress: {e}"))?;
                    Ok(if running {
                        SseRender::Live(html)
                    } else {
                        SseRender::Done(html)
                    })
                }
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_repo_verify(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        repo: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some((is_s3, pack_target)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };

        let local_guard_opt = if !is_s3 {
            match state.storage.local().open_repo(&rk, pack_target).await {
                Ok(g) => Some(g),
                Err(StorageError::NotFound(m)) => {
                    return error_response(method, StatusCode::NOT_FOUND, is_json, &m);
                }
                Err(e) => {
                    return error_response(
                        method,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        is_json,
                        &e.to_string(),
                    );
                }
            }
        } else {
            None
        };

        let notify = {
            let mut jobs = self.verify_jobs.lock();
            if let Some(existing) = jobs.get(&rk)
                && existing.running
            {
                let prog = job_to_view(
                    existing,
                    "Verification Progress",
                    "verify-status-box",
                    "verify-sse-badge",
                    proxy.prefixed(&format!("/groups/{group}/repos/{repo}/verify/events")),
                );
                if is_json {
                    return json_response(method, StatusCode::ACCEPTED, &prog);
                }
                return render_template(method, StatusCode::ACCEPTED, ProgressFragmentTemplate { prog });
            }
            let n = Arc::new(Notify::new());
            jobs.insert(
                rk.clone(),
                JobProgressState {
                    notify: Arc::clone(&n),
                    running: true,
                    percent: 0,
                    state_label: "running".to_string(),
                    detail: "Starting SHA-256 verification (cache bypassed)...".to_string(),
                    error: None,
                },
            );
            n
        };

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "repo_verify",
            target = %rk,
            "Admin UI triggered repository verification"
        );

        let jobs = Arc::clone(&self.verify_jobs);
        let ui_notify = Arc::clone(&self.ui_notify);
        let rk_job = rk.clone();
        let st_clone = Arc::clone(state);
        let cancel = state.storage.local().cancel_token();
        tokio::spawn(async move {
            let n_prog = Arc::clone(&notify);
            let jobs_prog = Arc::clone(&jobs);
            let rk_prog = rk_job.clone();
            let cb = Box::new(move |p: crate::storage::VerifyProgress| {
                let pct = if p.objects_total > 0 {
                    ((p.objects_done as f64 / p.objects_total as f64) * 100.0).round() as u64
                } else {
                    100
                }
                .min(100);
                if let Some(st) = jobs_prog.lock().get_mut(&rk_prog) {
                    st.percent = pct;
                    st.detail = format!(
                        "Verified {}/{} objects ({}), {} corrupt",
                        p.objects_done,
                        p.objects_total,
                        human_bytes(p.bytes_verified),
                        p.corrupt_count
                    );
                }
                n_prog.notify_waiters();
            });
            let res = if let Some(guard) = local_guard_opt {
                guard.verify(cancel, Some(cb)).await
            } else if let Some(s3) = st_clone.storage.s3_group(&rk_job.group) {
                s3.verify_repo(&rk_job.repo, cancel, Some(cb)).await
            } else {
                Err(StorageError::NotFound("S3 group unavailable".to_string()))
            };

            {
                let mut g = jobs.lock();
                if let Some(st) = g.get_mut(&rk_job) {
                    st.running = false;
                    match res {
                        Ok(rep) => {
                            st.percent = 100;
                            if rep.corrupt_items.is_empty() {
                                st.state_label = "verified".to_string();
                                st.detail = format!(
                                    "Verified {} blobs + {} locks ({}), 0 corrupt",
                                    rep.blobs_verified,
                                    rep.locks_verified,
                                    human_bytes(rep.bytes_verified)
                                );
                                st.error = None;
                            } else {
                                st.state_label = "corrupt".to_string();
                                st.detail = format!(
                                    "Verified {} blobs ({}), {} CORRUPT items",
                                    rep.blobs_verified,
                                    human_bytes(rep.bytes_verified),
                                    rep.corrupt_items.len()
                                );
                                st.error = Some(rep.corrupt_items.join("; "));
                            }
                        }
                        Err(e) => {
                            st.state_label = "failed".to_string();
                            st.detail = "Verification failed".to_string();
                            st.error = Some(e.to_string());
                        }
                    }
                }
            }
            notify.notify_waiters();
            ui_notify.notify_waiters();
        });

        let prog = job_to_view(
            &self.verify_jobs.lock()[&rk],
            "Verification Progress",
            "verify-status-box",
            "verify-sse-badge",
            proxy.prefixed(&format!("/groups/{group}/repos/{repo}/verify/events")),
        );
        if is_json {
            return json_response(method, StatusCode::ACCEPTED, &prog);
        }
        render_template(method, StatusCode::ACCEPTED, ProgressFragmentTemplate { prog })
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_verify_events(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        repo: &str,
        proxy: &ProxyMeta,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };
        let notify_opt = self.verify_jobs.lock().get(&rk).map(|j| Arc::clone(&j.notify));
        let notifiers = notify_opt.into_iter().collect();
        let guard = state.http_telemetry.begin_sse_stream(
            &format!("/groups/{group}/repos/{repo}/verify/events"),
            peer,
            policy,
            req_id,
        );
        let jobs = Arc::clone(&self.verify_jobs);
        let events_url = proxy.prefixed(&format!("/groups/{group}/repos/{repo}/verify/events"));
        stream_sse(
            method,
            self.sse_timings,
            notifiers,
            state.shutdown_rx.clone(),
            Some(guard),
            move || {
                let jobs = Arc::clone(&jobs);
                let rk = rk.clone();
                let events_url = events_url.clone();
                async move {
                    let (prog, running) = if let Some(j) = jobs.lock().get(&rk) {
                        (
                            job_to_view(
                                j,
                                "Verification Progress",
                                "verify-status-box",
                                "verify-sse-badge",
                                events_url,
                            ),
                            j.running,
                        )
                    } else {
                        (
                            JobStatusView {
                                title: "Verification Progress".to_string(),
                                container_id: "verify-status-box".to_string(),
                                badge_id: "verify-sse-badge".to_string(),
                                events_url,
                                running: false,
                                percent: 0,
                                state_label: "idle".to_string(),
                                detail: "No verification active".to_string(),
                                error: None,
                            },
                            false,
                        )
                    };
                    let html = ProgressFragmentTemplate { prog }
                        .render()
                        .map_err(|e| format!("render verify progress: {e}"))?;
                    Ok(if running {
                        SseRender::Live(html)
                    } else {
                        SseRender::Done(html)
                    })
                }
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_repo_reindex(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        repo: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some((is_s3, pack_target)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "reindex is not applicable to S3-backed groups",
            );
        }
        let expected = format!("{group}/{repo}");
        let form = parse_form_urlencoded(req.body());
        let confirm = form_confirm(&form);
        if confirm != expected {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {expected:?}"),
            );
        }

        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };
        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "repo_reindex",
            target = %rk,
            "Admin UI triggered repository reindex"
        );

        let guard = match state.storage.local().open_repo(&rk, pack_target).await {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                return error_response(method, StatusCode::NOT_FOUND, is_json, &m);
            }
            Err(e) => {
                return error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string());
            }
        };
        match guard.reindex().await {
            Ok(outcome) => {
                telemetry::record_reindex("ui");
                let locks_preserved = guard.lock_count().unwrap_or(0);
                drop(guard);
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "pack_count": outcome.stats.pack_count,
                            "logical_bytes": outcome.stats.logical_bytes,
                            "locks_preserved": locks_preserved,
                            "max_vol_id": outcome.max_vol_id,
                        }),
                    );
                }
                let mut resp = redirect_see_other(&proxy.prefixed(&format!("/groups/{group}/repos/{repo}")));
                FlashStore::set(
                    resp.headers_mut(),
                    proxy,
                    "success",
                    &format!(
                        "Rebuilt index.redb for {group}/{repo} ({} packs, {} logical, {} locks preserved)",
                        outcome.stats.pack_count,
                        human_bytes(outcome.stats.logical_bytes),
                        locks_preserved
                    ),
                );
                resp
            }
            Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_repo_delete(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        repo: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let (is_s3, has_repl) = {
            let auth_snap = state.auth.snapshot();
            match auth_snap.groups.get(group) {
                Some(g) => match g.local_role {
                    GroupLocalRole::NotHosted => {
                        return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
                    }
                    GroupLocalRole::Passive | GroupLocalRole::Archive => {
                        return error_response(
                            method,
                            StatusCode::FORBIDDEN,
                            is_json,
                            "repository soft-delete is disabled on passive/archive read-only replicas",
                        );
                    }
                    GroupLocalRole::Active => (
                        matches!(g.backend, EffectiveBackend::S3(_)),
                        g.has_any_replication(),
                    ),
                },
                None => {
                    let Some((is_s3, _)) = self.resolve_group_kind(state, group).await else {
                        return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
                    };
                    (is_s3, false)
                }
            }
        };
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "soft-delete is disabled on S3-backed groups",
            );
        }
        let form = parse_form_urlencoded(req.body());
        if form_confirm(&form) != repo {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {repo:?}"),
            );
        }

        let rk = ObjectRepo {
            group: group.to_string(),
            repo: repo.to_string(),
        };
        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "repo_soft_delete",
            target = %rk,
            "Admin UI triggered repository soft-delete"
        );

        if has_repl
            && let Some(ref repl) = state.peer_replicator
        {
            match repl.sync_soft_delete_repo(&rk).await {
                Ok(()) => {
                    state.storage.invalidate_free_bytes_cache();
                    self.notify_ui();
                    if is_json {
                        return json_response(
                            method,
                            StatusCode::OK,
                            &serde_json::json!({
                                "ok": true,
                                "group": group,
                                "repo": repo,
                                "trash_name": serde_json::Value::Null,
                            }),
                        );
                    }
                    let mut resp = redirect_see_other(&proxy.prefixed(&format!("/groups/{group}")));
                    FlashStore::set(
                        resp.headers_mut(),
                        proxy,
                        "warning",
                        &format!("Soft-deleted {group}/{repo} to trash."),
                    );
                    return resp;
                }
                Err(SyncOpError::Offline503(m) | SyncOpError::Timeout503(m)) => {
                    return error_response(method, StatusCode::SERVICE_UNAVAILABLE, is_json, &m);
                }
                Err(SyncOpError::Conflict409(m)) => {
                    return error_response(method, StatusCode::CONFLICT, is_json, &m);
                }
                Err(SyncOpError::Storage(StorageError::NotFound(m))) => {
                    return error_response(method, StatusCode::NOT_FOUND, is_json, &m);
                }
                Err(SyncOpError::Storage(StorageError::Conflict(m))) => {
                    return error_response(method, StatusCode::CONFLICT, is_json, &m);
                }
                Err(SyncOpError::Storage(e)) => {
                    return error_response(
                        method,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        is_json,
                        &e.to_string(),
                    );
                }
            }
        }

        match state.storage.local().delete_repo(&rk).await {
            Ok(entry) => {
                self.notify_ui();
                if is_json {
                    return json_response(method, StatusCode::OK, &entry);
                }
                let mut resp = redirect_see_other(&proxy.prefixed(&format!("/groups/{group}")));
                FlashStore::set(
                    resp.headers_mut(),
                    proxy,
                    "warning",
                    &format!("Soft-deleted {group}/{repo} to {}", entry.trash_name),
                );
                resp
            }
            Err(StorageError::Conflict(m)) => error_response(method, StatusCode::CONFLICT, is_json, &m),
            Err(StorageError::NotFound(m)) => error_response(method, StatusCode::NOT_FOUND, is_json, &m),
            Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
        }
    }

    // -------------------------------------------------------------------------
    // Tab 3: Trash
    // -------------------------------------------------------------------------

    async fn handle_trash(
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
        let entries_raw = match state.storage.local().list_trash(None).await {
            Ok(v) => v,
            Err(e) => return error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
        };
        let retention = state.storage.storage_cfg().trash_retention;
        let ret_secs = retention.as_secs();
        let retention_human = if retention.is_zero() {
            "disabled".to_string()
        } else {
            format!("{}h ({}d)", ret_secs / 3600, ret_secs / 86_400)
        };
        let auth_snap = state.auth.snapshot();
        let config_read_only = state.config_store().is_read_only();
        let entries: Vec<TrashEntryView> = entries_raw
            .into_iter()
            .map(|t| {
                let expires_ns = if retention.is_zero() {
                    0
                } else {
                    t.deleted_at_unix_ns
                        .saturating_add(i64::try_from(retention.as_nanos()).unwrap_or(i64::MAX))
                };
                let group_read_only = matches!(
                    auth_snap.groups.get(&t.group).map(|g| g.local_role),
                    Some(GroupLocalRole::Passive | GroupLocalRole::Archive)
                );
                TrashEntryView {
                    restore_url: proxy.prefixed(&format!("/trash/{}/{}/restore", t.group, t.trash_name)),
                    purge_url: proxy.prefixed(&format!("/trash/{}/{}/purge", t.group, t.trash_name)),
                    deleted_at_rfc3339: format_rfc3339_ns(t.deleted_at_unix_ns),
                    expires_at_rfc3339: if expires_ns == 0 {
                        "never".to_string()
                    } else {
                        format_rfc3339_ns(expires_ns)
                    },
                    disk_human: human_bytes(t.disk_bytes),
                    group: t.group,
                    repo: t.repo,
                    trash_name: t.trash_name,
                    deleted_at_unix_ns: t.deleted_at_unix_ns,
                    expires_at_unix_ns: expires_ns,
                    disk_bytes: t.disk_bytes,
                    group_read_only,
                }
            })
            .collect();

        if is_json {
            return json_response(method, StatusCode::OK, &entries);
        }
        let mut layout = build_layout(proxy, session, "Trash", "trash", None, "", false);
        let mut temp_resp = Response::new(MegaBody::empty());
        layout.flash = FlashStore::pop(req_headers, temp_resp.headers_mut(), proxy);
        let mut resp = render_template(
            method,
            StatusCode::OK,
            TrashTemplate {
                layout,
                retention_human,
                config_read_only,
                entries,
            },
        );
        resp.headers_mut().extend(temp_resp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_trash(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        rest: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "not found");
        }
        let (group, trash_name, action) = (parts[0], parts[1], parts[2]);
        let form = parse_form_urlencoded(req.body());

        match action {
            "restore" => {
                let (pack_target_size, has_repl) = {
                    let auth_snap = state.auth.snapshot();
                    match auth_snap.groups.get(group) {
                        Some(g) => match g.local_role {
                            GroupLocalRole::NotHosted => {
                                return error_response(
                                    method,
                                    StatusCode::NOT_FOUND,
                                    is_json,
                                    "group not found",
                                );
                            }
                            GroupLocalRole::Passive | GroupLocalRole::Archive => {
                                return error_response(
                                    method,
                                    StatusCode::FORBIDDEN,
                                    is_json,
                                    "trash restore is disabled on passive/archive read-only replicas",
                                );
                            }
                            GroupLocalRole::Active => {
                                let pts = match g.backend {
                                    EffectiveBackend::Local { pack_target_size } => pack_target_size,
                                    _ => state.storage.storage_cfg().pack_target_size,
                                };
                                (pts, g.has_any_replication())
                            }
                        },
                        None => (state.storage.storage_cfg().pack_target_size, false),
                    }
                };
                let target_name = form_first(&form, "target_name")
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "trash_restore",
                    group = %group,
                    trash_name = %trash_name,
                    target_name = ?target_name,
                    "Admin UI restoring repository from Trash"
                );
                match state
                    .storage
                    .local()
                    .restore_trash(group, trash_name, target_name)
                    .await
                {
                    Ok(rk) => {
                        if has_repl
                            && let Some(ref repl) = state.peer_replicator
                        {
                            let _ = repl
                                .peer_state()
                                .remove_soft_deleted_repo(&rk.group, &rk.repo);
                            let seq = match state.storage.local().open_repo(&rk, pack_target_size).await {
                                Ok(guard) => {
                                    let s = guard
                                        .max_seq()
                                        .unwrap_or(0)
                                        .max(guard.max_local_seq().unwrap_or(0));
                                    drop(guard);
                                    s
                                }
                                Err(_) => 0,
                            };
                            if seq > 0 {
                                repl.notify_local_write(&rk, seq);
                            }
                        }
                        self.notify_ui();
                        if is_json {
                            return json_response(method, StatusCode::OK, &serde_json::json!({ "restored": rk.to_string() }));
                        }
                        let mut resp = redirect_see_other(&proxy.prefixed("/trash"));
                        FlashStore::set(
                            resp.headers_mut(),
                            proxy,
                            "success",
                            &format!("Restored {trash_name} -> {rk}"),
                        );
                        resp
                    }
                    Err(StorageError::RepoAlreadyExists(m) | StorageError::Conflict(m)) => {
                        error_response(method, StatusCode::CONFLICT, is_json, &m)
                    }
                    Err(StorageError::NotFound(m)) => {
                        error_response(method, StatusCode::NOT_FOUND, is_json, &m)
                    }
                    Err(StorageError::InvalidInput(m)) => {
                        error_response(method, StatusCode::BAD_REQUEST, is_json, &m)
                    }
                    Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
                }
            }
            "purge" => {
                if form_confirm(&form) != trash_name {
                    return error_response(
                        method,
                        StatusCode::BAD_REQUEST,
                        is_json,
                        &format!("typed confirmation mismatch: expected {trash_name:?}"),
                    );
                }
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "trash_purge",
                    group = %group,
                    trash_name = %trash_name,
                    "Admin UI permanently purging Trash entry"
                );
                match state.storage.local().purge_trash_entry(group, trash_name).await {
                    Ok(freed) => {
                        self.notify_ui();
                        if is_json {
                            return json_response(method, StatusCode::OK, &serde_json::json!({ "purged": trash_name, "freed_bytes": freed }));
                        }
                        let mut resp = redirect_see_other(&proxy.prefixed("/trash"));
                        FlashStore::set(
                            resp.headers_mut(),
                            proxy,
                            "warning",
                            &format!("Permanently purged {trash_name} (freed {})", human_bytes(freed)),
                        );
                        resp
                    }
                    Err(StorageError::NotFound(m)) => {
                        error_response(method, StatusCode::NOT_FOUND, is_json, &m)
                    }
                    Err(StorageError::InvalidInput(m)) => {
                        error_response(method, StatusCode::BAD_REQUEST, is_json, &m)
                    }
                    Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, is_json, &e.to_string()),
                }
            }
            _ => error_response(method, StatusCode::NOT_FOUND, is_json, "not found"),
        }
    }

    // -------------------------------------------------------------------------
    // Tab 4: Requests
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn handle_requests(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        req_headers: &HeaderMap,
        query: &HashMap<String, Vec<String>>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let (filter, view_filter) = parse_request_filter(query);
        let snapshot = state.http_telemetry.snapshot(Some(&filter));
        if is_json {
            return json_response(method, StatusCode::OK, &snapshot);
        }

        let events_url = {
            let mut u = proxy.prefixed("/requests/events");
            let qs = build_filter_qs(&view_filter);
            if !qs.is_empty() {
                u.push('?');
                u.push_str(&qs);
            }
            u
        };
        let json_url = {
            let mut u = proxy.prefixed("/requests?format=json");
            let qs = build_filter_qs(&view_filter);
            if !qs.is_empty() {
                u.push('&');
                u.push_str(&qs);
            }
            u
        };

        if super::auth::is_htmx_request(req_headers) {
            return render_template(method, StatusCode::OK, RequestsBodyTemplate { snapshot });
        }

        let mut layout = build_layout(
            proxy,
            session,
            "Requests",
            "requests",
            Some(proxy.prefixed("/requests")),
            "#requests-live-body",
            true,
        );
        let mut temp_resp = Response::new(MegaBody::empty());
        layout.flash = FlashStore::pop(req_headers, temp_resp.headers_mut(), proxy);
        let mut resp = render_template(
            method,
            StatusCode::OK,
            RequestsTemplate {
                layout,
                filter: view_filter,
                snapshot,
                events_url,
                json_url,
            },
        );
        resp.headers_mut().extend(temp_resp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_requests_events(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        query: &HashMap<String, Vec<String>>,
        _proxy: &ProxyMeta,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let (filter, _) = parse_request_filter(query);
        let guard = state
            .http_telemetry
            .begin_sse_stream("/requests/events", peer, policy, req_id);
        let st = Arc::clone(state);
        stream_html_sse(
            method,
            self.sse_timings,
            vec![state.http_telemetry.notify_handle()],
            state.shutdown_rx.clone(),
            Some(guard),
            move || {
                let st = Arc::clone(&st);
                let f = filter.clone();
                async move {
                    let snapshot = st.http_telemetry.snapshot(Some(&f));
                    RequestsBodyTemplate { snapshot }
                        .render()
                        .map_err(|e| format!("render requests body: {e}"))
                }
            },
        )
    }

    // -------------------------------------------------------------------------
    // Tab 5: Tools
    // -------------------------------------------------------------------------

    async fn handle_tools(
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
        let reload = state.reloader.state_snapshot();
        let ui_users = self.users.snapshot().usernames();
        let ui_users_count = ui_users.len();
        let cache = state.storage.cache().detailed_stats();
        let s3_groups_count = state.storage.s3_groups_snapshot().len();
        let manage = super::manage::build_tools_manage_view(state);

        if is_json {
            let payload = serde_json::json!({
                "config": state.redacted_config.as_deref(),
                "config_backend": manage.config_backend,
                "config_read_only": manage.config_read_only,
                "reload": reload,
                "ui_users_count": ui_users_count,
                "ui_users": ui_users,
                "global_users": manage.global_users,
                "portal_users": manage.portal_users,
                "portal_invites": manage.portal_invites,
                "portal_providers": manage.portal_providers,
                "ephemeral_session_secret": self.auth.ephemeral_secret(),
                "cache": cache,
                "s3_groups_count": s3_groups_count,
            });
            return json_response(method, StatusCode::OK, &payload);
        }

        let mut layout = build_layout(proxy, session, "Tools", "tools", None, "", false);
        let mut temp_resp = Response::new(MegaBody::empty());
        layout.flash = FlashStore::pop(req_headers, temp_resp.headers_mut(), proxy);
        let mut resp = render_template(
            method,
            StatusCode::OK,
            ToolsTemplate {
                layout,
                config: state.redacted_config.as_deref().cloned(),
                reload,
                ui_users,
                ui_users_count,
                ephemeral_session_secret: self.auth.ephemeral_secret(),
                cache,
                s3_groups_count,
                manage,
            },
        );
        resp.headers_mut().extend(temp_resp.headers().clone());
        resp
    }

    async fn handle_tools_reload(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "tools_reload",
            target = "config",
            "Admin UI triggered config/ui-users/TLS reload"
        );
        let rec = state.reloader.reload(ReloadTrigger::Ui).await;
        self.notify_ui();
        let mut resp = redirect_see_other(&proxy.prefixed("/tools"));
        if rec.ok {
            FlashStore::set(
                resp.headers_mut(),
                proxy,
                "success",
                &format!("Reloaded cleanly in {} ms", rec.duration_ms),
            );
        } else {
            FlashStore::set(
                resp.headers_mut(),
                proxy,
                "danger",
                &format!("Reload reported errors: {}", rec.config_result.detail),
            );
        }
        resp
    }

    fn handle_tools_cache_clear(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "tools_cache_clear",
            target = "s3fifo_cache",
            "Admin UI cleared S3FifoCache"
        );
        state.storage.cache().clear();
        self.notify_ui();
        let mut resp = redirect_see_other(&proxy.prefixed("/tools"));
        FlashStore::set(resp.headers_mut(), proxy, "success", "Cleared S3-FIFO read cache.");
        resp
    }

    async fn handle_tools_s3_rescan(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "tools_s3_rescan",
            target = "s3_groups",
            "Admin UI triggered S3 stats rescan"
        );
        state.storage.rescan_all_s3().await;
        self.notify_ui();
        let mut resp = redirect_see_other(&proxy.prefixed("/tools"));
        FlashStore::set(
            resp.headers_mut(),
            proxy,
            "success",
            "Completed S3 repository statistics rescan.",
        );
        resp
    }
}

// =============================================================================
// Templates & View Structs
// =============================================================================

#[derive(Clone)]
pub struct LayoutData {
    pub page_title: String,
    pub base_path: String,
    pub active_nav: &'static str,
    pub username: String,
    pub bootstrap_css_url: String,
    pub bootstrap_js_url: String,
    pub htmx_js_url: String,
    pub app_css_url: String,
    pub app_js_url: String,
    pub flash: Option<FlashMessage>,
    pub refresh_url: Option<String>,
    pub refresh_target: String,
    pub live_sse: bool,
}

impl LayoutData {
    pub fn p(&self, suffix: &str) -> String {
        prefixed_path(&self.base_path, suffix)
    }
}

pub(super) fn build_layout(
    proxy: &ProxyMeta,
    session: &SessionUser,
    title: &str,
    active_nav: &'static str,
    refresh_url: Option<String>,
    refresh_target: &str,
    live_sse: bool,
) -> LayoutData {
    LayoutData {
        page_title: title.to_string(),
        base_path: proxy.base_path.clone(),
        active_nav,
        username: session.username.clone(),
        bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
        bootstrap_js_url: static_url(&proxy.base_path, "vendor/bootstrap.bundle.min.js"),
        htmx_js_url: static_url(&proxy.base_path, "vendor/htmx.min.js"),
        app_css_url: static_url(&proxy.base_path, "app.css"),
        app_js_url: static_url(&proxy.base_path, "app.js"),
        flash: None,
        refresh_url,
        refresh_target: refresh_target.to_string(),
        live_sse,
    }
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    bootstrap_css_url: String,
    bootstrap_js_url: String,
    app_css_url: String,
    app_js_url: String,
    login_action: String,
    next: String,
    username: String,
    users_file: String,
    users_unconfigured: bool,
    error: Option<String>,
}

#[derive(Serialize)]
struct StatusView {
    healthy: bool,
    health_detail: String,
    base_path_disk_free_bytes: u64,
    base_path_disk_total_bytes: u64,
    base_path_disk_free_human: String,
    base_path_disk_total_human: String,
    groups_count: usize,
    total_repos: usize,
    open_local_repos: usize,
    s3_groups_count: usize,
    total_logical_bytes: u64,
    total_apparent_bytes: u64,
    total_allocated_bytes: u64,
    total_reclaimable_bytes: u64,
    total_snapshots: u64,
    total_logical_human: String,
    total_apparent_human: String,
    total_allocated_human: String,
    total_reclaimable_human: String,
    cache: CacheDetailedStats,
    cache_hit_ratio: String,
    cache_usage_human: String,
    fd_cache_hits: u64,
    fd_cache_misses: u64,
    fd_cache_evictions: u64,
    fd_cache_open: usize,
    listeners: Vec<ListenerDescription>,
    http: HttpTelemetrySnapshot,
    reload: ReloadState,
}

#[derive(Template)]
#[template(path = "status.html")]
struct StatusTemplate {
    layout: LayoutData,
    data: StatusView,
}

#[derive(Template)]
#[template(path = "status_body.html")]
struct StatusBodyTemplate {
    data: StatusView,
}

#[derive(Serialize)]
struct GroupSummaryView {
    name: String,
    detail_url: String,
    backend: String,
    pack_target_bytes: u64,
    pack_target_human: String,
    user_count: usize,
    repo_count: usize,
    logical_bytes: u64,
    logical_human: String,
    allocated_bytes: u64,
    allocated_human: String,
    reclaimable_bytes: u64,
    reclaimable_human: String,
    snapshot_count: u64,
    orphaned: bool,
    s3_bucket: Option<String>,
    s3_prefix: Option<String>,
}

#[derive(Template)]
#[template(path = "groups.html")]
struct GroupsTemplate {
    layout: LayoutData,
    groups: Vec<GroupSummaryView>,
    policies: Vec<super::manage::GroupPolicyRowView>,
    available_profiles: Vec<String>,
    config_read_only: bool,
}

#[derive(Serialize)]
struct RepoRowView {
    detail_url: String,
    repo: String,
    initialized: bool,
    logical_bytes: u64,
    apparent_bytes: u64,
    allocated_bytes: u64,
    reclaimable_bytes: u64,
    logical_human: String,
    apparent_human: String,
    allocated_human: String,
    reclaimable_human: String,
    snapshot_count: u64,
    deletes_since_compaction: u64,
    pack_count: u64,
    last_modified_unix: u64,
    last_compaction_unix: u64,
    last_modified_rfc3339: String,
    last_compaction_rfc3339: String,
    compaction_in_progress: bool,
    verify_in_progress: bool,
}

#[derive(Template)]
#[template(path = "group_detail.html")]
struct GroupDetailTemplate {
    layout: LayoutData,
    group: String,
    is_s3: bool,
    json_url: String,
    events_url: String,
    repos: Vec<RepoRowView>,
    manage: super::manage::GroupManageView,
}

#[derive(Template)]
#[template(path = "group_body.html")]
struct GroupBodyTemplate {
    repos: Vec<RepoRowView>,
}

#[derive(Serialize)]
struct PackRowView {
    vol_id: u64,
    vol_id_hex: String,
    detail_url: String,
    sealed: bool,
    live_blobs: u64,
    total_blobs: u64,
    live_human: String,
    reclaimable_bytes: u64,
    reclaimable_human: String,
    apparent_human: String,
    allocated_human: String,
}

#[derive(Serialize)]
struct JobStatusView {
    title: String,
    container_id: String,
    badge_id: String,
    events_url: String,
    running: bool,
    percent: u64,
    state_label: String,
    detail: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "progress_fragment.html")]
struct ProgressFragmentTemplate {
    prog: JobStatusView,
}

#[derive(Serialize)]
struct RepoDetailView {
    group: String,
    repo: String,
    is_s3: bool,
    group_read_only: bool,
    config_read_only: bool,
    group_url: String,
    json_url: String,
    compact_url: String,
    verify_url: String,
    reindex_url: String,
    delete_url: String,
    filter_all_url: String,
    filter_compactable_url: String,
    filter_dead_url: String,
    filter_active_url: String,
    pack_filter: String,
    logical_human: String,
    apparent_human: String,
    allocated_human: String,
    reclaimable_human: String,
    deletes_log_human: String,
    last_modified_rfc3339: String,
    last_compaction_rfc3339: String,
    active_vol_hex: String,
    stats: RepoStats,
    watermark: Watermark,
    deletes_log_bytes: u64,
    lock_count: usize,
    packs: Vec<PackRowView>,
    compact_job: Option<JobStatusView>,
    verify_job: Option<JobStatusView>,
}

#[derive(Template)]
#[template(path = "repo_detail.html")]
struct RepoDetailTemplate {
    layout: LayoutData,
    data: RepoDetailView,
}

#[derive(Serialize)]
struct PackEntryView {
    kind: String,
    id_hex: String,
    needle_offset: u64,
    payload_len: u64,
    payload_human: String,
    seq: u64,
}

#[derive(Template)]
#[template(path = "pack_detail.html")]
struct PackDetailTemplate {
    layout: LayoutData,
    group: String,
    repo: String,
    vol_id_hex: String,
    group_url: String,
    repo_url: String,
    json_url: String,
    apparent_human: String,
    allocated_human: String,
    reclaimable_human: String,
    punched_human: String,
    pack: PackSummary,
    page: usize,
    total_pages: usize,
    total_entries: usize,
    entries: Vec<PackEntryView>,
    prev_url: Option<String>,
    next_url: Option<String>,
}

#[derive(Serialize)]
struct TrashEntryView {
    group: String,
    repo: String,
    trash_name: String,
    deleted_at_unix_ns: i64,
    expires_at_unix_ns: i64,
    deleted_at_rfc3339: String,
    expires_at_rfc3339: String,
    disk_bytes: u64,
    disk_human: String,
    restore_url: String,
    purge_url: String,
    group_read_only: bool,
}

#[derive(Template)]
#[template(path = "trash.html")]
struct TrashTemplate {
    layout: LayoutData,
    retention_human: String,
    config_read_only: bool,
    entries: Vec<TrashEntryView>,
}

struct RequestFilterView {
    group: String,
    repo: String,
    method: String,
    op: String,
    status: String,
    path: String,
    min_ms: String,
}

#[derive(Template)]
#[template(path = "requests.html")]
struct RequestsTemplate {
    layout: LayoutData,
    filter: RequestFilterView,
    snapshot: HttpTelemetrySnapshot,
    events_url: String,
    json_url: String,
}

#[derive(Template)]
#[template(path = "requests_body.html")]
struct RequestsBodyTemplate {
    snapshot: HttpTelemetrySnapshot,
}

#[derive(Template)]
#[template(path = "tools.html")]
struct ToolsTemplate {
    layout: LayoutData,
    config: Option<RedactedConfigSummary>,
    reload: ReloadState,
    ui_users: Vec<String>,
    ui_users_count: usize,
    ephemeral_session_secret: bool,
    cache: CacheDetailedStats,
    s3_groups_count: usize,
    manage: super::manage::ToolsManageView,
}

// =============================================================================
// Helpers
// =============================================================================

fn job_to_view(
    j: &JobProgressState,
    title: &str,
    container_id: &str,
    badge_id: &str,
    events_url: String,
) -> JobStatusView {
    JobStatusView {
        title: title.to_string(),
        container_id: container_id.to_string(),
        badge_id: badge_id.to_string(),
        events_url,
        running: j.running,
        percent: j.percent,
        state_label: j.state_label.clone(),
        detail: j.detail.clone(),
        error: j.error.clone(),
    }
}

fn render_login_page(
    method: &Method,
    status: StatusCode,
    tmpl: LoginTemplate,
) -> Response<MegaBody> {
    let mut resp = render_template(method, status, tmpl);
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

pub(super) fn render_template<T: Template>(
    method: &Method,
    status: StatusCode,
    tmpl: T,
) -> Response<MegaBody> {
    match tmpl.render() {
        Ok(html) => {
            let len = html.len();
            let body = if *method == Method::HEAD {
                MegaBody::empty()
            } else {
                MegaBody::full(Bytes::from(html))
            };
            Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "text/html; charset=utf-8")
                .header(CONTENT_LENGTH, len.to_string())
                .body(body)
                .unwrap()
        }
        Err(e) => {
            let msg = format!("template render failed: {e}");
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(MegaBody::full(msg))
                .unwrap()
        }
    }
}

pub(super) fn json_response<T: Serialize>(
    method: &Method,
    status: StatusCode,
    val: &T,
) -> Response<MegaBody> {
    match serde_json::to_vec(val) {
        Ok(bytes) => {
            let len = bytes.len();
            let body = if *method == Method::HEAD {
                MegaBody::empty()
            } else {
                MegaBody::full(Bytes::from(bytes))
            };
            Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, len.to_string())
                .body(body)
                .unwrap()
        }
        Err(e) => error_response(method, StatusCode::INTERNAL_SERVER_ERROR, true, &e.to_string()),
    }
}

pub(super) fn error_response(
    method: &Method,
    status: StatusCode,
    is_json: bool,
    msg: &str,
) -> Response<MegaBody> {
    if is_json {
        let payload = serde_json::json!({ "error": msg });
        return json_response(method, status, &payload);
    }
    let html_body = format!(
        "<div class=\"alert alert-danger m-3\" role=\"alert\">{}</div>",
        escape_html_text(msg)
    );
    let len = html_body.len();
    let body = if *method == Method::HEAD {
        MegaBody::empty()
    } else {
        MegaBody::full(Bytes::from(html_body))
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CONTENT_LENGTH, len.to_string())
        .body(body)
        .unwrap()
}

pub(super) fn redirect_see_other(location: &str) -> Response<MegaBody> {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, location)
        .header(CONTENT_LENGTH, "0")
        .body(MegaBody::empty())
        .unwrap()
}

pub(super) fn method_not_allowed(allowed: &'static str) -> Response<MegaBody> {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(ALLOW, allowed)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(MegaBody::full("method not allowed\n"))
        .unwrap()
}

fn escape_html_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn parse_vol_id(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex_s) = t.strip_prefix("0x") {
        u64::from_str_radix(hex_s, 16).ok()
    } else if t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        u64::from_str_radix(t, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

pub fn fmt_unix_or_dash(ts_secs: u64) -> String {
    if ts_secs == 0 {
        "-".to_string()
    } else {
        format_rfc3339_ns((ts_secs as i64).saturating_mul(1_000_000_000))
    }
}

pub(super) use crate::config::human_bytes;

pub(super) fn parse_query(raw: Option<&str>) -> HashMap<String, Vec<String>> {
    parse_kv_pairs(raw.unwrap_or("").as_bytes(), false)
}

pub(super) fn parse_form_urlencoded(body: &[u8]) -> HashMap<String, Vec<String>> {
    parse_kv_pairs(body, true)
}

fn parse_kv_pairs(raw: &[u8], plus_as_space: bool) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let Ok(s) = std::str::from_utf8(raw) else {
        return map;
    };
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let k = decode_part(k_raw, plus_as_space);
        let v = decode_part(v_raw, plus_as_space);
        map.entry(k).or_default().push(v);
    }
    map
}

fn decode_part(raw: &str, plus_as_space: bool) -> String {
    if plus_as_space && raw.contains('+') {
        let replaced = raw.replace('+', " ");
        percent_decode_str(&replaced).decode_utf8_lossy().into_owned()
    } else {
        percent_decode_str(raw).decode_utf8_lossy().into_owned()
    }
}

fn query_first<'a>(map: &'a HashMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(|v| v.first()).map(String::as_str)
}

pub(super) fn form_first<'a>(map: &'a HashMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    query_first(map, key)
}

pub(super) fn form_confirm<'a>(map: &'a HashMap<String, Vec<String>>) -> &'a str {
    form_first(map, "confirm")
        .or_else(|| form_first(map, "confirmation"))
        .unwrap_or("")
        .trim()
}

fn parse_request_filter(query: &HashMap<String, Vec<String>>) -> (RequestFilter, RequestFilterView) {
    let group = query_first(query, "group").unwrap_or("").trim().to_string();
    let repo = query_first(query, "repo").unwrap_or("").trim().to_string();
    let method = query_first(query, "method").unwrap_or("").trim().to_string();
    let op = query_first(query, "op").unwrap_or("").trim().to_string();
    let status = query_first(query, "status").unwrap_or("").trim().to_string();
    let path = query_first(query, "path").unwrap_or("").trim().to_string();
    let min_ms_s = query_first(query, "min_ms").unwrap_or("").trim().to_string();
    let min_ms = min_ms_s.parse::<u64>().ok();

    let filter = RequestFilter {
        group: (!group.is_empty()).then(|| group.clone()),
        repo: (!repo.is_empty()).then(|| repo.clone()),
        method: (!method.is_empty()).then(|| method.clone()),
        op: (!op.is_empty()).then(|| op.clone()),
        status_class: (!status.is_empty()).then(|| status.clone()),
        path_prefix: (!path.is_empty()).then(|| path.clone()),
        min_duration_ms: min_ms,
        limit: Some(200),
    };
    let view = RequestFilterView {
        group,
        repo,
        method,
        op,
        status,
        path,
        min_ms: min_ms_s,
    };
    (filter, view)
}

fn build_filter_qs(v: &RequestFilterView) -> String {
    let mut parts = Vec::new();
    for (k, val) in [
        ("group", &v.group),
        ("repo", &v.repo),
        ("method", &v.method),
        ("op", &v.op),
        ("status", &v.status),
        ("path", &v.path),
        ("min_ms", &v.min_ms),
    ] {
        if !val.is_empty() {
            parts.push(format!("{k}={}", encode_query_value(val)));
        }
    }
    parts.join("&")
}
