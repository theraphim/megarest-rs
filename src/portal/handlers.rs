//! Strict tenant-scoped HTTP/HTMX/SSE/JSON handlers for `/portal/*`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Instant;

use askama::Template;
use bytes::Bytes;
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use percent_encoding::percent_decode_str;
use serde::Serialize;
use tokio::sync::Notify;
use crate::auth::{
    CapabilityTokenConfig, CompiledAuth, EffectiveBackend, GroupLocalRole, UserConfig,
    generate_capability_token, normalize_portal_username,
};
use crate::cli::hash::{DEFAULT_BCRYPT_COST, hash_password_str};
use crate::config::{human_bytes, parse_bytes, parse_duration, validate_pack_target_size};
use crate::config_store::ConfigStoreError;
use crate::http::handlers::{AppState, MegaBody};
use crate::http::ranges::format_rfc3339_ns;
use crate::http::telemetry::{ListenerPolicy, PeerInfo};
use crate::peer::{PeerConnectionState, SyncOpError};
use crate::storage::peer_state::RepoSyncState;
use crate::storage::{
    ObjectRepo, RepoStats, StorageError, unix_now_secs, validate_repo_or_group_name,
};
use crate::telemetry;
use crate::ui::assets::{serve_static, static_url};
use crate::ui::auth::{encode_query_value, is_htmx_request, now_unix_secs};
use crate::ui::csrf::CrossOriginProtection;
use crate::ui::flash::FlashMessage;
use crate::ui::handlers::fmt_unix_or_dash;
use crate::ui::proxy::{ProxyMeta, prefixed_path};
use crate::ui::sse::{SseTimings, stream_html_sse};

use super::auth::{
    PortalAuthManager, PortalFlashStore, PortalLoginOutcome, PortalSession, PortalSessionCheck,
    effective_public_url, parse_kv_query_or_form, sanitize_portal_next_path,
};
use super::invite;
use super::oauth::OAuthClient;

const MIN_PORTAL_PASSWORD_LEN: usize = 8;

#[derive(Clone)]
pub(super) struct PortalHandlerRef {
    pub(super) auth: Arc<PortalAuthManager>,
    pub(super) oauth: Arc<OAuthClient>,
    pub(super) portal_notify: Arc<Notify>,
    pub(super) sse_timings: SseTimings,
}

impl PortalHandlerRef {
    fn notify_portal(&self) {
        self.portal_notify.notify_waiters();
    }

    pub(super) async fn dispatch(
        &self,
        state: Arc<AppState>,
        req: Request<Bytes>,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: String,
    ) -> Response<MegaBody> {
        let raw_path = req.uri().path().to_string();
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| raw_path.clone());
        let query = parse_kv_query_or_form(req.uri().query().unwrap_or(""), false);
        let is_json = query
            .get("format")
            .and_then(|v| v.first())
            .is_some_and(|v| v.eq_ignore_ascii_case("json"));
        let method = req.method().clone();
        let proxy = ProxyMeta::from_request(req.headers(), peer, &state.ui_config.trusted_proxies);

        if let Err(reason) = CrossOriginProtection::check(&method, req.headers(), &proxy) {
            return error_response(&method, StatusCode::FORBIDDEN, is_json, reason);
        }

        if raw_path == "/" {
            if method != Method::GET && method != Method::HEAD {
                return method_not_allowed("GET, HEAD");
            }
            return redirect_see_other(&proxy.prefixed("/portal/"));
        }

        if raw_path.starts_with("/static/") {
            if method != Method::GET && method != Method::HEAD {
                return method_not_allowed("GET, HEAD");
            }
            return serve_static(&method, &raw_path);
        }

        if !raw_path.starts_with("/portal") {
            return error_response(&method, StatusCode::NOT_FOUND, is_json, "not found");
        }

        let portal_sub = &raw_path["/portal".len()..];
        if !portal_sub.is_empty() && !portal_sub.starts_with('/') {
            return error_response(&method, StatusCode::NOT_FOUND, is_json, "not found");
        }

        // Public portal routes (no session required)
        if portal_sub == "/login" {
            return self
                .handle_login(&state, &req, &method, &query, is_json, &proxy)
                .await;
        }
        if portal_sub == "/logout" {
            return self.handle_logout(&method, &proxy);
        }
        if let Some(rest) = portal_sub.strip_prefix("/auth/") {
            return self
                .dispatch_oauth(&state, &req, &method, rest, &proxy)
                .await;
        }
        if let Some(rest) = portal_sub.strip_prefix("/invite/") {
            return self
                .dispatch_invite(&state, &req, &method, rest, &proxy)
                .await;
        }

        // Authenticated portal routes — re-validated live against AuthStore on every request.
        let auth_snap = state.auth.snapshot();
        let now_secs = now_unix_secs();
        let session = match self.auth.authenticate_request(
            req.headers(),
            &proxy,
            &state.portal_config,
            now_secs,
            &auth_snap,
        ) {
            PortalSessionCheck::Authenticated(s) => s,
            PortalSessionCheck::ProxyDenied => {
                return error_response(
                    &method,
                    StatusCode::FORBIDDEN,
                    is_json,
                    "Your account is not authorized for any backup groups.",
                );
            }
            PortalSessionCheck::Unauthenticated { clear_cookie } => {
                return self.auth.unauthorized_response(
                    &method,
                    &path_and_query,
                    &raw_path,
                    req.headers(),
                    is_json,
                    &proxy,
                    clear_cookie,
                );
            }
        };

        if portal_sub.is_empty() || portal_sub == "/" {
            return self
                .handle_home(&state, &auth_snap, &method, req.headers(), is_json, &proxy, &session)
                .await;
        }
        if portal_sub == "/account/password" {
            return self
                .handle_account_password(&state, &auth_snap, &req, &method, is_json, &proxy, &session)
                .await;
        }
        if let Some(rest) = portal_sub.strip_prefix("/groups/") {
            return self
                .dispatch_group(
                    &state,
                    &auth_snap,
                    &req,
                    &method,
                    rest,
                    is_json,
                    &proxy,
                    &session,
                    peer,
                    policy,
                    &req_id,
                )
                .await;
        }

        error_response(&method, StatusCode::NOT_FOUND, is_json, "not found")
    }

    async fn dispatch_oauth(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        rest: &str,
        proxy: &ProxyMeta,
    ) -> Response<MegaBody> {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 2 || parts[0].is_empty() {
            return error_response(method, StatusCode::NOT_FOUND, false, "not found");
        }
        let provider_id = parts[0];
        let action = parts[1];
        let query = parse_kv_query_or_form(req.uri().query().unwrap_or(""), false);
        let raw_next = query.get("next").and_then(|v| v.first()).map(String::as_str);

        match action {
            "start" => {
                self.oauth
                    .start_flow(
                        state,
                        &self.auth,
                        req.headers(),
                        method,
                        proxy,
                        provider_id,
                        None,
                        raw_next,
                    )
                    .await
            }
            "callback" => {
                self.oauth
                    .handle_callback(
                        state,
                        &self.auth,
                        req.headers(),
                        method,
                        req.uri().query(),
                        proxy,
                        provider_id,
                    )
                    .await
            }
            _ => error_response(method, StatusCode::NOT_FOUND, false, "not found"),
        }
    }

    async fn dispatch_invite(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        rest: &str,
        proxy: &ProxyMeta,
    ) -> Response<MegaBody> {
        let mut parts = rest.split('/');
        let Some(token_raw) = parts.next().filter(|s| !s.is_empty()) else {
            let mut r = error_response(method, StatusCode::NOT_FOUND, false, "invite not found");
            r.headers_mut()
                .insert(http::header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            return r;
        };
        let decoded_tok = percent_decode_str(token_raw).decode_utf8_lossy().into_owned();
        let sub_action = match parts.next() {
            None | Some("") => None,
            Some(s) if parts.next().is_none() => Some(s),
            _ => {
                let mut r = error_response(method, StatusCode::NOT_FOUND, false, "not found");
                r.headers_mut()
                    .insert(http::header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
                return r;
            }
        };
        invite::handle_invite_request(
            state,
            &self.auth,
            &self.oauth,
            req,
            method,
            proxy,
            &decoded_tok,
            sub_action,
        )
        .await
    }

    async fn handle_login(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        query: &HashMap<String, Vec<String>>,
        is_json: bool,
        proxy: &ProxyMeta,
    ) -> Response<MegaBody> {
        let auth_snap = state.auth.snapshot();
        let now_secs = now_unix_secs();

        if (*method == Method::GET || *method == Method::HEAD)
            && matches!(
                self.auth.authenticate_request(
                    req.headers(),
                    proxy,
                    &state.portal_config,
                    now_secs,
                    &auth_snap,
                ),
                PortalSessionCheck::Authenticated(_)
            )
        {
            let next_raw = query.get("next").and_then(|v| v.first()).map(String::as_str).unwrap_or("");
            let dest = sanitize_portal_next_path(&proxy.base_path, next_raw);
            return redirect_see_other(&dest);
        }

        let providers: Vec<PortalProviderButtonView> = auth_snap
            .portal_providers
            .values()
            .map(|p| {
                let next_q = query
                    .get("next")
                    .and_then(|v| v.first())
                    .map(|n| format!("?next={}", encode_query_value(n)))
                    .unwrap_or_default();
                PortalProviderButtonView {
                    id: p.id.clone(),
                    display_name: p.display_name.clone(),
                    start_url: format!("{}{next_q}", proxy.prefixed(&format!("/portal/auth/{}/start", p.id))),
                }
            })
            .collect();

        if *method == Method::GET || *method == Method::HEAD {
            let mut temp = Response::new(MegaBody::empty());
            let flash = PortalFlashStore::pop(req.headers(), temp.headers_mut(), proxy);
            let error = flash.filter(|f| f.kind == "danger").map(|f| f.message);
            let next = query
                .get("next")
                .and_then(|v| v.first())
                .map(|s| sanitize_portal_next_path(&proxy.base_path, s))
                .unwrap_or_default();
            let mut resp = render_portal_template(
                method,
                StatusCode::OK,
                PortalLoginTemplate {
                    bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                    bootstrap_js_url: static_url(&proxy.base_path, "vendor/bootstrap.bundle.min.js"),
                    app_css_url: static_url(&proxy.base_path, "app.css"),
                    app_js_url: static_url(&proxy.base_path, "app.js"),
                    login_action: proxy.prefixed("/portal/login"),
                    next,
                    username: String::new(),
                    providers,
                    has_password_users: !auth_snap.portal_users.is_empty(),
                    error,
                },
            );
            resp.headers_mut().extend(temp.headers().clone());
            return resp;
        }

        if *method != Method::POST {
            return method_not_allowed("GET, HEAD, POST");
        }

        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let username = form.get("username").and_then(|v| v.first()).map(String::as_str).unwrap_or("").trim().to_string();
        let password = form.get("password").and_then(|v| v.first()).map(String::as_str).unwrap_or("");
        let raw_next = form.get("next").and_then(|v| v.first()).map(String::as_str).unwrap_or("");

        match self
            .auth
            .verify_password_login(
                Instant::now(),
                &proxy.client_ip,
                &username,
                password,
                &auth_snap,
            )
            .await
        {
            PortalLoginOutcome::Authenticated(session) => {
                let tok = self.auth.sign_session(
                    &session.username,
                    &session.auth_mode,
                    &[],
                    None,
                    now_unix_secs(),
                );
                let mut hdrs = HeaderMap::new();
                self.auth.set_session_cookie(&mut hdrs, proxy, &tok);
                if is_json {
                    let mut resp = json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "username": session.username,
                            "groups": session.groups,
                        }),
                    );
                    resp.headers_mut().extend(hdrs);
                    return resp;
                }
                let dest = sanitize_portal_next_path(&proxy.base_path, raw_next);
                portal_redirect_with_headers(&dest, hdrs)
            }
            PortalLoginOutcome::RateLimited => {
                if is_json {
                    return error_response(
                        method,
                        StatusCode::TOO_MANY_REQUESTS,
                        true,
                        "too many login attempts; please try again later",
                    );
                }
                render_portal_template(
                    method,
                    StatusCode::TOO_MANY_REQUESTS,
                    PortalLoginTemplate {
                        bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                        bootstrap_js_url: static_url(&proxy.base_path, "vendor/bootstrap.bundle.min.js"),
                        app_css_url: static_url(&proxy.base_path, "app.css"),
                        app_js_url: static_url(&proxy.base_path, "app.js"),
                        login_action: proxy.prefixed("/portal/login"),
                        next: sanitize_portal_next_path(&proxy.base_path, raw_next),
                        username,
                        providers,
                        has_password_users: !auth_snap.portal_users.is_empty(),
                        error: Some("Too many failed login attempts. Please try again later.".into()),
                    },
                )
            }
            PortalLoginOutcome::Invalid => {
                if is_json {
                    return error_response(
                        method,
                        StatusCode::UNAUTHORIZED,
                        true,
                        "invalid username or password",
                    );
                }
                render_portal_template(
                    method,
                    StatusCode::UNAUTHORIZED,
                    PortalLoginTemplate {
                        bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                        bootstrap_js_url: static_url(&proxy.base_path, "vendor/bootstrap.bundle.min.js"),
                        app_css_url: static_url(&proxy.base_path, "app.css"),
                        app_js_url: static_url(&proxy.base_path, "app.js"),
                        login_action: proxy.prefixed("/portal/login"),
                        next: sanitize_portal_next_path(&proxy.base_path, raw_next),
                        username,
                        providers,
                        has_password_users: !auth_snap.portal_users.is_empty(),
                        error: Some("Invalid username or password.".into()),
                    },
                )
            }
        }
    }

    fn handle_logout(&self, method: &Method, proxy: &ProxyMeta) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let mut hdrs = HeaderMap::new();
        self.auth.clear_session_cookie(&mut hdrs, proxy);
        PortalFlashStore::set(&mut hdrs, proxy, "info", "Signed out.");
        portal_redirect_with_headers(&proxy.prefixed("/portal/login"), hdrs)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_home(
        &self,
        state: &Arc<AppState>,
        auth_snap: &CompiledAuth,
        method: &Method,
        req_headers: &HeaderMap,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let hosted_groups: Vec<&String> = session
            .groups
            .iter()
            .filter(|g| {
                auth_snap
                    .groups
                    .get(*g)
                    .is_some_and(|cg| cg.is_hosted())
            })
            .collect();
        if is_json {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "username": session.username,
                    "auth_mode": session.auth_mode,
                    "can_change_password": session.can_change_password,
                    "is_proxy_auth": session.is_proxy_auth,
                    "groups": hosted_groups,
                }),
            );
        }
        if hosted_groups.len() == 1 {
            let g = hosted_groups[0];
            return redirect_see_other(
                &proxy.prefixed(&format!("/portal/groups/{}", encode_query_value(g))),
            );
        }

        let mut cards = Vec::with_capacity(hosted_groups.len());
        for g in hosted_groups {
            if let Some(cg) = auth_snap.groups.get(g) {
                let used = state.storage.group_logical_bytes(g);
                let quota = cg.quota_bytes;
                let pct = quota_percent(used, quota);
                let is_s3 = matches!(cg.backend, EffectiveBackend::S3(_));
                let repos = self.collect_group_repos(state, g, is_s3).await;
                let repl_badge = simplified_replication_badge(
                    state,
                    g,
                    is_s3,
                    cg.local_role,
                    cg.has_any_replication(),
                );
                cards.push(PortalGroupCardView {
                    name: g.clone(),
                    detail_url: proxy.prefixed(&format!("/portal/groups/{}", encode_query_value(g))),
                    backend_label: if is_s3 { "S3" } else { "Local" }.to_string(),
                    used_human: human_bytes(used),
                    quota_human: quota.map(human_bytes).unwrap_or_else(|| "Unlimited".to_string()),
                    quota_percent: pct,
                    repo_count: repos.len(),
                    replication_badge: repl_badge,
                });
            }
        }

        let mut layout = build_portal_layout(
            proxy,
            session,
            auth_snap,
            "My Backup Groups",
            "",
            "",
            None,
            "",
            false,
        );
        let mut temp = Response::new(MegaBody::empty());
        layout.flash = PortalFlashStore::pop(req_headers, temp.headers_mut(), proxy);
        let mut resp = render_portal_template(
            method,
            StatusCode::OK,
            PortalHomeTemplate {
                layout,
                groups: cards,
            },
        );
        resp.headers_mut().extend(temp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_account_password(
        &self,
        state: &Arc<AppState>,
        auth_snap: &CompiledAuth,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        let config_read_only = state.config_store().is_read_only();
        if *method == Method::GET || *method == Method::HEAD {
            if is_json {
                return json_response(
                    method,
                    StatusCode::OK,
                    &serde_json::json!({
                        "username": session.username,
                        "auth_mode": session.auth_mode,
                        "can_change_password": session.can_change_password,
                        "config_read_only": config_read_only,
                    }),
                );
            }
            let current_group = hosted_group_names(session, auth_snap)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut layout = build_portal_layout(
                proxy,
                session,
                auth_snap,
                "Account Password",
                "account",
                &current_group,
                None,
                "",
                false,
            );
            let mut temp = Response::new(MegaBody::empty());
            layout.flash = PortalFlashStore::pop(req.headers(), temp.headers_mut(), proxy);
            let mut resp = render_portal_template(
                method,
                StatusCode::OK,
                PortalAccountTemplate {
                    layout,
                    can_change_password: session.can_change_password,
                    config_read_only,
                    auth_mode: session.auth_mode.clone(),
                    action_url: proxy.prefixed("/portal/account/password"),
                },
            );
            resp.headers_mut().extend(temp.headers().clone());
            return resp;
        }

        if *method != Method::POST {
            return method_not_allowed("GET, HEAD, POST");
        }
        if config_read_only {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "configuration is read-only on this follower node",
            );
        }

        if !session.can_change_password {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "password changes are disabled for SSO-only or proxy-authenticated accounts",
            );
        }

        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let cur_pw = form
            .get("current_password")
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or("");
        let new_pw = form
            .get("new_password")
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or("");
        let confirm_pw = form
            .get("confirm_password")
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or("");

        let Some(existing_hash) = auth_snap
            .portal_users
            .get(&session.canonical_username)
            .and_then(|u| u.password_hash.clone())
        else {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "account has no local password configured",
            );
        };

        let cur_owned = cur_pw.to_string();
        let cur_ok = tokio::task::spawn_blocking(move || {
            bcrypt::verify(&cur_owned, &existing_hash).unwrap_or(false)
        })
        .await
        .unwrap_or(false);

        if !cur_ok {
            telemetry::record_portal_action("password_change", "invalid_current");
            if is_json {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    true,
                    "current password is incorrect",
                );
            }
            return redirect_with_flash(
                proxy,
                "/portal/account/password",
                "danger",
                "Current password is incorrect.",
            );
        }

        if new_pw.len() < MIN_PORTAL_PASSWORD_LEN {
            if is_json {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    true,
                    "new password must be at least 8 characters",
                );
            }
            return redirect_with_flash(
                proxy,
                "/portal/account/password",
                "danger",
                "New password must be at least 8 characters long.",
            );
        }
        if new_pw != confirm_pw {
            if is_json {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    true,
                    "new passwords do not match",
                );
            }
            return redirect_with_flash(
                proxy,
                "/portal/account/password",
                "danger",
                "New passwords do not match.",
            );
        }

        let cost = if cfg!(test) { 4 } else { DEFAULT_BCRYPT_COST };
        let new_owned = new_pw.to_string();
        let hashed = match tokio::task::spawn_blocking(move || hash_password_str(&new_owned, cost)).await
        {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            Err(e) => {
                return error_response(
                    method,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    is_json,
                    &e.to_string(),
                );
            }
        };

        let canon = session.canonical_username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(entry) = doc.portal_users.iter_mut().find(|u| {
                    normalize_portal_username(&u.username).ok().as_deref() == Some(&canon)
                }) else {
                    return Err(ConfigStoreError::NotFound("portal user not found".into()));
                };
                entry.password_hash = Some(hashed.clone());
                Ok(())
            })
            .await;

        match res {
            Ok(_) => {
                telemetry::record_portal_action("password_change", "ok");
                if is_json {
                    return json_response(method, StatusCode::OK, &serde_json::json!({ "ok": true }));
                }
                redirect_with_flash(
                    proxy,
                    "/portal/account/password",
                    "success",
                    "Portal password updated.",
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_group(
        &self,
        state: &Arc<AppState>,
        auth_snap: &CompiledAuth,
        req: &Request<Bytes>,
        method: &Method,
        rest: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let mut segs = rest.split('/');
        let Some(group_raw) = segs.next().filter(|s| !s.is_empty()) else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "not found");
        };
        let group_decoded = percent_decode_str(group_raw).decode_utf8_lossy().into_owned();
        let group = group_decoded.as_str();

        // STRICT TENANT ISOLATION: Return 404 BEFORE any other inspection for unauthorized or missing groups.
        if !session.groups.iter().any(|g| g == group) {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "not found");
        }
        let Some(compiled_group) = auth_snap.groups.get(group) else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "not found");
        };
        if !compiled_group.is_hosted() {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "not found");
        }
        let is_s3 = matches!(compiled_group.backend, EffectiveBackend::S3(_));
        let pack_target_size = match compiled_group.backend {
            EffectiveBackend::Local { pack_target_size } => pack_target_size,
            EffectiveBackend::S3(_) | EffectiveBackend::NotHosted { .. } => {
                state.storage.storage_cfg().pack_target_size
            }
        };
        let local_role = compiled_group.local_role;
        let has_replication = compiled_group.has_any_replication();

        let second = segs.next();
        if second.is_none() || second == Some("") {
            return self
                .handle_group_dashboard(
                    state,
                    auth_snap,
                    method,
                    req.headers(),
                    group,
                    is_s3,
                    compiled_group.quota_bytes,
                    local_role,
                    has_replication,
                    is_json,
                    proxy,
                    session,
                )
                .await;
        }

        match second {
            Some("events") if segs.next().is_none() => {
                self.handle_group_events(
                    state,
                    method,
                    group,
                    is_s3,
                    compiled_group.quota_bytes,
                    local_role,
                    has_replication,
                    proxy,
                    peer,
                    policy,
                    req_id,
                )
                .await
            }
            Some("credentials") if segs.next().is_none() => {
                self.handle_credentials(state, auth_snap, method, req.headers(), group, is_json, proxy, session)
                    .await
            }
            Some("tokens") => match (segs.next(), segs.next(), segs.next()) {
                (Some("create"), None, None) => {
                    self.handle_token_create(state, req, method, group, is_json, proxy, session)
                        .await
                }
                (Some(tok_id_raw), Some("revoke"), None) if !tok_id_raw.is_empty() => {
                    let tok_id = percent_decode_str(tok_id_raw).decode_utf8_lossy().into_owned();
                    self.handle_token_revoke(state, req, method, group, &tok_id, is_json, proxy, session)
                        .await
                }
                _ => error_response(method, StatusCode::NOT_FOUND, is_json, "not found"),
            },
            Some("users") => match (segs.next(), segs.next()) {
                (Some("create"), None) => {
                    self.handle_group_user_create(state, req, method, group, is_json, proxy, session)
                        .await
                }
                (Some("passwd"), None) => {
                    self.handle_group_user_update(state, req, method, group, true, is_json, proxy, session)
                        .await
                }
                (Some("update"), None) => {
                    self.handle_group_user_update(state, req, method, group, false, is_json, proxy, session)
                        .await
                }
                (Some("delete"), None) => {
                    self.handle_group_user_delete(state, req, method, group, is_json, proxy, session)
                        .await
                }
                _ => error_response(method, StatusCode::NOT_FOUND, is_json, "not found"),
            },
            Some("repos") => match (segs.next(), segs.next(), segs.next()) {
                (Some(repo_raw), Some("delete"), None) if !repo_raw.is_empty() => {
                    let repo = percent_decode_str(repo_raw).decode_utf8_lossy().into_owned();
                    self.handle_repo_soft_delete(
                        state,
                        req,
                        method,
                        group,
                        &repo,
                        is_s3,
                        local_role,
                        has_replication,
                        is_json,
                        proxy,
                        session,
                    )
                    .await
                }
                _ => error_response(method, StatusCode::NOT_FOUND, is_json, "not found"),
            },
            Some("trash") => {
                let third = segs.next();
                if third.is_none() || third == Some("") {
                    return self
                        .handle_trash_list(
                            state,
                            auth_snap,
                            method,
                            req.headers(),
                            group,
                            is_s3,
                            local_role,
                            is_json,
                            proxy,
                            session,
                        )
                        .await;
                }
                match (third, segs.next(), segs.next()) {
                    (Some(trash_raw), Some("restore"), None) if !trash_raw.is_empty() => {
                        let trash_name =
                            percent_decode_str(trash_raw).decode_utf8_lossy().into_owned();
                        self.handle_trash_restore(
                            state,
                            req,
                            method,
                            group,
                            &trash_name,
                            is_s3,
                            pack_target_size,
                            local_role,
                            has_replication,
                            is_json,
                            proxy,
                            session,
                        )
                        .await
                    }
                    _ => error_response(method, StatusCode::NOT_FOUND, is_json, "not found"),
                }
            }
            Some("snapshots") => {
                let third = segs.next();
                if third.is_none() || third == Some("") {
                    return self
                        .handle_snapshots_list(
                            state,
                            auth_snap,
                            method,
                            req.headers(),
                            group,
                            is_s3,
                            local_role,
                            is_json,
                            proxy,
                            session,
                        )
                        .await;
                }
                match (third, segs.next(), segs.next()) {
                    (Some(snap_raw), Some("restore"), None) if !snap_raw.is_empty() => {
                        let snap = percent_decode_str(snap_raw).decode_utf8_lossy().into_owned();
                        self.handle_snapshot_restore(
                            state,
                            req,
                            method,
                            group,
                            &snap,
                            is_s3,
                            pack_target_size,
                            compiled_group.quota_bytes,
                            local_role,
                            has_replication,
                            is_json,
                            proxy,
                            session,
                        )
                        .await
                    }
                    _ => error_response(method, StatusCode::NOT_FOUND, is_json, "not found"),
                }
            }
            _ => error_response(method, StatusCode::NOT_FOUND, is_json, "not found"),
        }
    }

    async fn collect_group_repos(
        &self,
        state: &Arc<AppState>,
        group: &str,
        is_s3: bool,
    ) -> Vec<PortalRepoRowView> {
        let mut by_repo: BTreeMap<String, RepoStats> = BTreeMap::new();
        for (rk, st, s3_flag) in state.storage.all_repo_stats() {
            if rk.group == group && s3_flag == is_s3 {
                by_repo.insert(rk.repo, st);
            }
        }
        if !is_s3 {
            let gdir = state.storage.local().base_path().join(group);
            let local_names = tokio::task::spawn_blocking(move || {
                let mut out = Vec::new();
                if let Ok(entries) = std::fs::read_dir(&gdir) {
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
                }
                out.sort();
                out
            })
            .await
            .unwrap_or_default();
            for rname in local_names {
                by_repo.entry(rname).or_default();
            }
        }

        by_repo
            .into_iter()
            .map(|(repo, st)| PortalRepoRowView {
                repo: repo.clone(),
                initialized: st.initialized,
                logical_bytes: st.logical_bytes,
                logical_human: human_bytes(st.logical_bytes),
                snapshot_count: st.snapshot_count,
                last_modified_unix: st.last_modified_unix,
                last_modified_rfc3339: fmt_unix_or_dash(st.last_modified_unix),
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_group_body_data(
        &self,
        state: &Arc<AppState>,
        group: &str,
        is_s3: bool,
        quota_bytes: Option<u64>,
        local_role: GroupLocalRole,
        has_replication: bool,
        proxy: &ProxyMeta,
    ) -> PortalGroupBodyData {
        let (eff_local_role, eff_has_repl) = state
            .auth
            .snapshot()
            .groups
            .get(group)
            .map(|cg| (cg.local_role, cg.has_any_replication()))
            .unwrap_or((local_role, has_replication));
        let group_read_only = matches!(
            eff_local_role,
            GroupLocalRole::Passive | GroupLocalRole::Archive
        );
        let repos = self.collect_group_repos(state, group, is_s3).await;
        let used_bytes = state.storage.group_logical_bytes(group);
        let pct = quota_percent(used_bytes, quota_bytes);
        let repl_badge =
            simplified_replication_badge(state, group, is_s3, eff_local_role, eff_has_repl);
        let g_enc = encode_query_value(group);

        PortalGroupBodyData {
            group: group.to_string(),
            is_s3,
            group_read_only,
            used_bytes,
            used_human: human_bytes(used_bytes),
            quota_bytes,
            quota_human: quota_bytes
                .map(human_bytes)
                .unwrap_or_else(|| "Unlimited".to_string()),
            quota_percent: pct,
            replication_badge: repl_badge,
            delete_action_prefix: proxy.prefixed(&format!("/portal/groups/{g_enc}/repos")),
            repos,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_group_dashboard(
        &self,
        state: &Arc<AppState>,
        auth_snap: &CompiledAuth,
        method: &Method,
        req_headers: &HeaderMap,
        group: &str,
        is_s3: bool,
        quota_bytes: Option<u64>,
        local_role: GroupLocalRole,
        has_replication: bool,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let body = self
            .build_group_body_data(
                state,
                group,
                is_s3,
                quota_bytes,
                local_role,
                has_replication,
                proxy,
            )
            .await;
        let public_url = effective_public_url(state, req_headers, proxy);
        let base_url = public_url.trim_end_matches('/');
        let snippets = PortalSnippetsView {
            public_url: base_url.to_string(),
            basic_rustic_url: format!("rest:{}", format_basic_auth_url(base_url, group)),
            token_rustic_url: format!("rest:{base_url}/t/<token>/<repo>/"),
            rustic_init_cmd: format!("rustic -r rest:{base_url}/t/<token>/<repo>/ init"),
            rustic_backup_cmd: format!("rustic -r rest:{base_url}/t/<token>/<repo>/ backup ~/data"),
        };

        if is_json {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "group": body.group,
                    "backend": if body.is_s3 { "s3" } else { "local" },
                    "used_bytes": body.used_bytes,
                    "quota_bytes": body.quota_bytes,
                    "quota_percent": body.quota_percent,
                    "replication_badge": body.replication_badge,
                    "repos": body.repos,
                    "snippets": snippets,
                }),
            );
        }

        if is_htmx_request(req_headers) {
            return render_portal_template(method, StatusCode::OK, PortalGroupBodyTemplate { body });
        }

        let g_enc = encode_query_value(group);
        let mut layout = build_portal_layout(
            proxy,
            session,
            auth_snap,
            &format!("Group: {group}"),
            "dashboard",
            group,
            Some(proxy.prefixed(&format!("/portal/groups/{g_enc}"))),
            "#portal-group-live-body",
            true,
        );
        let mut temp = Response::new(MegaBody::empty());
        layout.flash = PortalFlashStore::pop(req_headers, temp.headers_mut(), proxy);

        let mut resp = render_portal_template(
            method,
            StatusCode::OK,
            PortalGroupTemplate {
                layout,
                body,
                snippets,
                json_url: proxy.prefixed(&format!("/portal/groups/{g_enc}?format=json")),
                events_url: proxy.prefixed(&format!("/portal/groups/{g_enc}/events")),
                credentials_url: proxy.prefixed(&format!("/portal/groups/{g_enc}/credentials")),
            },
        );
        resp.headers_mut().extend(temp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_group_events(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        is_s3: bool,
        quota_bytes: Option<u64>,
        local_role: GroupLocalRole,
        has_replication: bool,
        proxy: &ProxyMeta,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: &str,
    ) -> Response<MegaBody> {
        let guard = state.http_telemetry.begin_sse_stream(
            &format!("/portal/groups/{group}/events"),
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
            vec![Arc::clone(&self.portal_notify)],
            state.shutdown_rx.clone(),
            Some(guard),
            move || {
                let me = me.clone();
                let st = Arc::clone(&st);
                let g = g.clone();
                let p = p.clone();
                async move {
                    let body = me
                        .build_group_body_data(
                            &st,
                            &g,
                            is_s3,
                            quota_bytes,
                            local_role,
                            has_replication,
                            &p,
                        )
                        .await;
                    PortalGroupBodyTemplate { body }
                        .render()
                        .map_err(|e| format!("render portal group body: {e}"))
                }
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_credentials(
        &self,
        state: &Arc<AppState>,
        auth_snap: &CompiledAuth,
        method: &Method,
        req_headers: &HeaderMap,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let cg = &auth_snap.groups[group];
        let now_u = unix_now_secs();
        let g_enc = encode_query_value(group);

        let mut tokens: Vec<PortalTokenRowView> = cg
            .tokens
            .iter()
            .map(|t| {
                let hash_hex = hex::encode(t.token_hash);
                let masked_hash = format!("sha256:{}...", &hash_hex[..12]);
                let repos_display = match &t.repos {
                    None => "* (all)".to_string(),
                    Some(set) => {
                        let mut list: Vec<String> = set.iter().cloned().collect();
                        list.sort();
                        list.join(", ")
                    }
                };
                PortalTokenRowView {
                    id: t.id.clone(),
                    can_delete: t.can_delete,
                    can_delete_repo: t.can_delete_repo,
                    repos_display,
                    expires_rfc3339: t.expires_unix.map(fmt_unix_or_dash).unwrap_or_else(|| "never".to_string()),
                    expired: t.expires_unix.is_some_and(|exp| now_u >= exp),
                    masked_hash,
                    revoke_url: proxy.prefixed(&format!(
                        "/portal/groups/{g_enc}/tokens/{}/revoke",
                        encode_query_value(&t.id)
                    )),
                }
            })
            .collect();
        tokens.sort_by(|a, b| a.id.cmp(&b.id));

        let mut users: Vec<PortalBackupUserRowView> = cg
            .users
            .values()
            .map(|u| PortalBackupUserRowView {
                name: u.name.clone(),
                can_delete: u.can_delete,
                can_delete_repo: u.can_delete_repo,
            })
            .collect();
        users.sort_by(|a, b| a.name.cmp(&b.name));

        let config_read_only = state.config_store().is_read_only();
        if is_json {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "group": group,
                    "config_read_only": config_read_only,
                    "tokens": tokens,
                    "users": users,
                    "public_url": effective_public_url(state, req_headers, proxy),
                }),
            );
        }

        let mut layout = build_portal_layout(
            proxy,
            session,
            auth_snap,
            &format!("Credentials — {group}"),
            "credentials",
            group,
            None,
            "",
            false,
        );
        let mut temp = Response::new(MegaBody::empty());
        layout.flash = PortalFlashStore::pop(req_headers, temp.headers_mut(), proxy);

        let mut resp = render_portal_template(
            method,
            StatusCode::OK,
            PortalCredentialsTemplate {
                layout,
                group: group.to_string(),
                config_read_only,
                tokens,
                users,
                token_create_url: proxy.prefixed(&format!("/portal/groups/{g_enc}/tokens/create")),
                user_create_url: proxy.prefixed(&format!("/portal/groups/{g_enc}/users/create")),
                user_update_url: proxy.prefixed(&format!("/portal/groups/{g_enc}/users/update")),
                user_delete_url: proxy.prefixed(&format!("/portal/groups/{g_enc}/users/delete")),
            },
        );
        resp.headers_mut().extend(temp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_token_create(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if state.config_store().is_read_only() {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "configuration is read-only on this follower node",
            );
        }
        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let raw_id = form_first(&form, "id").unwrap_or("");
        let token_id = match validate_token_id(raw_id) {
            Ok(id) => id,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let repos = parse_csv_list(form_first(&form, "repos"));
        for r in &repos {
            if let Err(e) = validate_repo_or_group_name(r) {
                return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
            }
        }
        let expires_unix = match form_first(&form, "expires_in")
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("never"))
        {
            None => None,
            Some(ttl_str) => match parse_duration(ttl_str) {
                Ok(d) if !d.is_zero() => Some(unix_now_secs().saturating_add(d.as_secs())),
                Ok(_) => {
                    return error_response(
                        method,
                        StatusCode::BAD_REQUEST,
                        is_json,
                        "expires_in must be greater than 0s",
                    );
                }
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            },
        };
        let can_delete = parse_form_bool(&form, "can_delete");
        let can_delete_repo = parse_form_bool(&form, "can_delete_repo");

        let (secret_token, token_hash_hex) = generate_capability_token();
        let g_owned = group.to_string();
        let id_owned = token_id.clone();
        let hash_owned = token_hash_hex.clone();
        let repos_owned = repos.clone();

        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(grp) = doc.groups.get_mut(&g_owned) else {
                    return Err(ConfigStoreError::NotFound(format!("group {g_owned:?} not found")));
                };
                if grp.tokens.iter().any(|t| t.id == id_owned) {
                    return Err(ConfigStoreError::Validation(format!(
                        "capability token id {id_owned:?} already exists in group {g_owned}"
                    )));
                }
                grp.tokens.push(CapabilityTokenConfig {
                    id: id_owned.clone(),
                    token_hash: hash_owned.clone(),
                    can_delete,
                    can_delete_repo,
                    repos: repos_owned.clone(),
                    expires_unix,
                });
                grp.tokens.sort_by(|a, b| a.id.cmp(&b.id));
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                telemetry::record_portal_action("token_create", "ok");
                tracing::info!(
                    portal_user = %session.username,
                    client_ip = %proxy.client_ip,
                    group = %group,
                    token_id = %token_id,
                    "Portal user created capability token"
                );
                self.notify_portal();
                let public_url = effective_public_url(state, req.headers(), proxy);
                let sample_repo = repos.first().map(String::as_str).unwrap_or("<repo>");
                let rest_url = format!(
                    "rest:{}/t/{secret_token}/{sample_repo}/",
                    public_url.trim_end_matches('/')
                );
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "id": token_id,
                            "token": secret_token,
                            "rest_url": rest_url,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let g_enc = encode_query_value(group);
                redirect_with_flash(
                    proxy,
                    &format!("/portal/groups/{g_enc}/credentials"),
                    "success",
                    &format!(
                        "Created token '{token_id}' — SAVE THIS SECRET NOW (shown once): {rest_url}"
                    ),
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_token_revoke(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        token_id: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if state.config_store().is_read_only() {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "configuration is read-only on this follower node",
            );
        }
        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        if let Some(conf) = form_first(&form, "confirm")
            && conf.trim() != token_id
        {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {token_id:?}"),
            );
        }

        let g_owned = group.to_string();
        let id_owned = token_id.to_string();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(grp) = doc.groups.get_mut(&g_owned) else {
                    return Err(ConfigStoreError::NotFound(format!("group {g_owned:?} not found")));
                };
                let prev = grp.tokens.len();
                grp.tokens.retain(|t| t.id != id_owned);
                if grp.tokens.len() == prev {
                    return Err(ConfigStoreError::NotFound(format!(
                        "token {id_owned:?} not found"
                    )));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                telemetry::record_portal_action("token_revoke", "ok");
                tracing::info!(
                    portal_user = %session.username,
                    client_ip = %proxy.client_ip,
                    group = %group,
                    token_id = %token_id,
                    "Portal user revoked capability token"
                );
                self.notify_portal();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "revoked": token_id,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let g_enc = encode_query_value(group);
                redirect_with_flash(
                    proxy,
                    &format!("/portal/groups/{g_enc}/credentials"),
                    "warning",
                    &format!("Revoked capability token {token_id}."),
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_group_user_create(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if state.config_store().is_read_only() {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "configuration is read-only on this follower node",
            );
        }
        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let raw_user = form_first(&form, "username").unwrap_or("");
        let username = match validate_basic_username(raw_user) {
            Ok(u) => u,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let password = form_first(&form, "password").unwrap_or("");
        if password.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "password must not be empty",
            );
        }
        let can_delete = parse_form_bool(&form, "can_delete");
        let can_delete_repo = parse_form_bool(&form, "can_delete_repo");
        let cost = if cfg!(test) { 4 } else { DEFAULT_BCRYPT_COST };
        let pw_owned = password.to_string();
        let hash = match tokio::task::spawn_blocking(move || hash_password_str(&pw_owned, cost)).await
        {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            Err(e) => {
                return error_response(
                    method,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    is_json,
                    &e.to_string(),
                );
            }
        };

        let g_owned = group.to_string();
        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(grp) = doc.groups.get_mut(&g_owned) else {
                    return Err(ConfigStoreError::NotFound(format!("group {g_owned:?} not found")));
                };
                if grp.users.iter().any(|u| u.name == u_owned) {
                    return Err(ConfigStoreError::Validation(format!(
                        "user {u_owned:?} already exists in group {g_owned}"
                    )));
                }
                grp.users.push(UserConfig {
                    name: u_owned.clone(),
                    password_hash: hash.clone(),
                    can_delete,
                    can_delete_repo,
                });
                grp.users.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                telemetry::record_portal_action("user_create", "ok");
                tracing::info!(
                    portal_user = %session.username,
                    client_ip = %proxy.client_ip,
                    group = %group,
                    target_user = %username,
                    "Portal user created group backup user"
                );
                self.notify_portal();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "username": username,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let g_enc = encode_query_value(group);
                redirect_with_flash(
                    proxy,
                    &format!("/portal/groups/{g_enc}/credentials"),
                    "success",
                    &format!("Created group backup user {username}."),
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_group_user_update(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        passwd_endpoint: bool,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if state.config_store().is_read_only() {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "configuration is read-only on this follower node",
            );
        }
        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let raw_user = form_first(&form, "username").unwrap_or("");
        let username = match validate_basic_username(raw_user) {
            Ok(u) => u,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let password = form_first(&form, "password").unwrap_or("");
        let new_hash = if password.is_empty() {
            None
        } else {
            let cost = if cfg!(test) { 4 } else { DEFAULT_BCRYPT_COST };
            let pw_owned = password.to_string();
            match tokio::task::spawn_blocking(move || hash_password_str(&pw_owned, cost)).await {
                Ok(Ok(h)) => Some(h),
                Ok(Err(e)) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
                Err(e) => {
                    return error_response(
                        method,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        is_json,
                        &e.to_string(),
                    );
                }
            }
        };

        let update_perms = !passwd_endpoint || parse_form_bool(&form, "update_perms");
        if passwd_endpoint && new_hash.is_none() && !update_perms {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "password must not be empty",
            );
        }
        let can_delete = parse_form_bool(&form, "can_delete");
        let can_delete_repo = parse_form_bool(&form, "can_delete_repo");

        let g_owned = group.to_string();
        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(grp) = doc.groups.get_mut(&g_owned) else {
                    return Err(ConfigStoreError::NotFound(format!("group {g_owned:?} not found")));
                };
                let Some(entry) = grp.users.iter_mut().find(|u| u.name == u_owned) else {
                    return Err(ConfigStoreError::NotFound(format!(
                        "user {u_owned:?} not found in group {g_owned}"
                    )));
                };
                if let Some(ref h) = new_hash {
                    entry.password_hash = h.clone();
                }
                if update_perms {
                    entry.can_delete = can_delete;
                    entry.can_delete_repo = can_delete_repo;
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                telemetry::record_portal_action("user_update", "ok");
                tracing::info!(
                    portal_user = %session.username,
                    client_ip = %proxy.client_ip,
                    group = %group,
                    target_user = %username,
                    "Portal user updated group backup user"
                );
                self.notify_portal();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "username": username,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let g_enc = encode_query_value(group);
                redirect_with_flash(
                    proxy,
                    &format!("/portal/groups/{g_enc}/credentials"),
                    "success",
                    &format!("Updated group backup user {username}."),
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_group_user_delete(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if state.config_store().is_read_only() {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "configuration is read-only on this follower node",
            );
        }
        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let username = form_first(&form, "username").unwrap_or("").trim().to_string();
        if username.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "username is required",
            );
        }
        if let Some(conf) = form_first(&form, "confirm")
            && conf.trim() != username
        {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {username:?}"),
            );
        }

        let g_owned = group.to_string();
        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(grp) = doc.groups.get_mut(&g_owned) else {
                    return Err(ConfigStoreError::NotFound(format!("group {g_owned:?} not found")));
                };
                let prev = grp.users.len();
                grp.users.retain(|u| u.name != u_owned);
                if grp.users.len() == prev {
                    return Err(ConfigStoreError::NotFound(format!(
                        "user {u_owned:?} not found in group {g_owned}"
                    )));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                telemetry::record_portal_action("user_delete", "ok");
                tracing::info!(
                    portal_user = %session.username,
                    client_ip = %proxy.client_ip,
                    group = %group,
                    target_user = %username,
                    "Portal user deleted group backup user"
                );
                self.notify_portal();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "deleted": username,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let g_enc = encode_query_value(group);
                redirect_with_flash(
                    proxy,
                    &format!("/portal/groups/{g_enc}/credentials"),
                    "warning",
                    &format!("Removed group backup user {username}."),
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_repo_soft_delete(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        repo: &str,
        is_s3: bool,
        local_role: GroupLocalRole,
        has_replication: bool,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if matches!(local_role, GroupLocalRole::Passive | GroupLocalRole::Archive) {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "repository is read-only on this replica node",
            );
        }
        if let Err(e) = validate_repo_or_group_name(repo) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "soft-delete is only supported for local-backed groups",
            );
        }

        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let confirm = form_first(&form, "confirm")
            .or_else(|| form_first(&form, "confirmation"))
            .unwrap_or("")
            .trim();
        if confirm != repo {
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
            portal_user = %session.username,
            client_ip = %proxy.client_ip,
            action = "portal_repo_soft_delete",
            target = %rk,
            "Portal user triggered repository soft-delete"
        );

        let res = if has_replication && let Some(ref repl) = state.peer_replicator {
            repl.sync_soft_delete_repo(&rk).await.map(|()| None)
        } else {
            state
                .storage
                .local()
                .delete_repo(&rk)
                .await
                .map(Some)
                .map_err(SyncOpError::from)
        };

        match res {
            Ok(entry_opt) => {
                state.storage.invalidate_free_bytes_cache();
                telemetry::record_portal_action("repo_delete", "ok");
                self.notify_portal();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "repo": repo,
                            "trash_name": entry_opt.as_ref().map(|e| &e.trash_name),
                        }),
                    );
                }
                let g_enc = encode_query_value(group);
                let msg = match entry_opt {
                    Some(e) => format!("Moved {repo} to trash ({}).", e.trash_name),
                    None => format!("Moved {repo} to trash."),
                };
                redirect_with_flash(proxy, &format!("/portal/groups/{g_enc}"), "warning", &msg)
            }
            Err(SyncOpError::Offline503(m) | SyncOpError::Timeout503(m)) => {
                error_response(method, StatusCode::SERVICE_UNAVAILABLE, is_json, &m)
            }
            Err(SyncOpError::Conflict409(m)) => {
                error_response(method, StatusCode::CONFLICT, is_json, &m)
            }
            Err(SyncOpError::Storage(e)) => map_storage_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_trash_list(
        &self,
        state: &Arc<AppState>,
        auth_snap: &CompiledAuth,
        method: &Method,
        req_headers: &HeaderMap,
        group: &str,
        is_s3: bool,
        local_role: GroupLocalRole,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let group_read_only = matches!(local_role, GroupLocalRole::Passive | GroupLocalRole::Archive);
        let g_enc = encode_query_value(group);
        let retention = state.storage.storage_cfg().trash_retention;
        let retention_human = if retention.is_zero() {
            "disabled".to_string()
        } else {
            let secs = retention.as_secs();
            format!("{}h ({}d)", secs / 3600, secs / 86_400)
        };

        let entries: Vec<PortalTrashRowView> = if is_s3 {
            Vec::new()
        } else {
            match state.storage.local().list_trash(Some(group)).await {
                Ok(raw) => raw
                    .into_iter()
                    .map(|t| {
                        let expires_ns = if retention.is_zero() {
                            0
                        } else {
                            t.deleted_at_unix_ns.saturating_add(
                                i64::try_from(retention.as_nanos()).unwrap_or(i64::MAX),
                            )
                        };
                        PortalTrashRowView {
                            repo: t.repo,
                            trash_name: t.trash_name.clone(),
                            deleted_at_unix_ns: t.deleted_at_unix_ns,
                            expires_at_unix_ns: expires_ns,
                            deleted_at_rfc3339: format_rfc3339_ns(t.deleted_at_unix_ns),
                            expires_at_rfc3339: if expires_ns == 0 {
                                "never".to_string()
                            } else {
                                format_rfc3339_ns(expires_ns)
                            },
                            disk_bytes: t.disk_bytes,
                            disk_human: human_bytes(t.disk_bytes),
                            restore_url: proxy.prefixed(&format!(
                                "/portal/groups/{g_enc}/trash/{}/restore",
                                encode_query_value(&t.trash_name)
                            )),
                        }
                    })
                    .collect(),
                Err(e) => return map_storage_error(method, is_json, e),
            }
        };

        if is_json {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "group": group,
                    "is_s3": is_s3,
                    "retention_human": retention_human,
                    "entries": entries,
                }),
            );
        }

        let mut layout = build_portal_layout(
            proxy,
            session,
            auth_snap,
            &format!("Trash — {group}"),
            "trash",
            group,
            None,
            "",
            false,
        );
        let mut temp = Response::new(MegaBody::empty());
        layout.flash = PortalFlashStore::pop(req_headers, temp.headers_mut(), proxy);

        let mut resp = render_portal_template(
            method,
            StatusCode::OK,
            PortalTrashTemplate {
                layout,
                group: group.to_string(),
                is_s3,
                group_read_only,
                retention_human,
                entries,
            },
        );
        resp.headers_mut().extend(temp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_trash_restore(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        trash_name: &str,
        is_s3: bool,
        pack_target_size: u64,
        local_role: GroupLocalRole,
        has_replication: bool,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if matches!(local_role, GroupLocalRole::Passive | GroupLocalRole::Archive) {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "repository is read-only on this replica node",
            );
        }
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "trash restore is not applicable to S3-backed groups",
            );
        }
        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let target_name = form_first(&form, "target_name")
            .map(str::trim)
            .filter(|s| !s.is_empty());

        tracing::info!(
            portal_user = %session.username,
            client_ip = %proxy.client_ip,
            action = "portal_trash_restore",
            group = %group,
            trash_name = %trash_name,
            target_name = ?target_name,
            "Portal user restoring repository from Trash"
        );

        match state
            .storage
            .local()
            .restore_trash(group, trash_name, target_name)
            .await
        {
            Ok(rk) => {
                if has_replication
                    && let Some(ref repl) = state.peer_replicator
                    && let Ok(guard) = state.storage.local().open_repo(&rk, pack_target_size).await
                {
                    let seq = guard
                        .max_seq()
                        .unwrap_or(0)
                        .max(guard.max_local_seq().unwrap_or(0));
                    drop(guard);
                    if seq > 0 {
                        repl.notify_local_write(&rk, seq);
                    }
                }
                telemetry::record_portal_action("trash_restore", "ok");
                self.notify_portal();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": rk.group,
                            "repo": rk.repo,
                        }),
                    );
                }
                let g_enc = encode_query_value(group);
                redirect_with_flash(
                    proxy,
                    &format!("/portal/groups/{g_enc}/trash"),
                    "success",
                    &format!("Restored {} -> {}/{}", trash_name, rk.group, rk.repo),
                )
            }
            Err(e) => map_storage_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_snapshots_list(
        &self,
        state: &Arc<AppState>,
        auth_snap: &CompiledAuth,
        method: &Method,
        req_headers: &HeaderMap,
        group: &str,
        is_s3: bool,
        local_role: GroupLocalRole,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let group_read_only = matches!(local_role, GroupLocalRole::Passive | GroupLocalRole::Archive);
        let mgr = state.storage.snapshots();
        let snapshots_enabled = !is_s3 && mgr.is_enabled();
        let g_enc = encode_query_value(group);

        let snapshots: Vec<PortalSnapshotRowView> = if snapshots_enabled {
            match mgr.list_group_snapshots(group).await {
                Ok(status) => status
                    .snapshots
                    .into_iter()
                    .map(|s| PortalSnapshotRowView {
                        name: s.name.clone(),
                        created_unix: s.created_unix,
                        created_rfc3339: fmt_unix_or_dash(s.created_unix),
                        repos_joined: if s.repos.is_empty() {
                            "-".to_string()
                        } else {
                            s.repos.join(", ")
                        },
                        repos: s.repos,
                        restore_url: proxy.prefixed(&format!(
                            "/portal/groups/{g_enc}/snapshots/{}/restore",
                            encode_query_value(&s.name)
                        )),
                    })
                    .collect(),
                Err(e) => return map_storage_error(method, is_json, e),
            }
        } else {
            Vec::new()
        };

        if is_json {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "group": group,
                    "is_s3": is_s3,
                    "snapshots_enabled": snapshots_enabled,
                    "snapshots": snapshots,
                }),
            );
        }

        let mut layout = build_portal_layout(
            proxy,
            session,
            auth_snap,
            &format!("Snapshots — {group}"),
            "snapshots",
            group,
            None,
            "",
            false,
        );
        let mut temp = Response::new(MegaBody::empty());
        layout.flash = PortalFlashStore::pop(req_headers, temp.headers_mut(), proxy);

        let mut resp = render_portal_template(
            method,
            StatusCode::OK,
            PortalSnapshotsTemplate {
                layout,
                group: group.to_string(),
                is_s3,
                group_read_only,
                snapshots_enabled,
                snapshots,
            },
        );
        resp.headers_mut().extend(temp.headers().clone());
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_snapshot_restore(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        snap_name: &str,
        is_s3: bool,
        pack_target_size: u64,
        quota_bytes: Option<u64>,
        local_role: GroupLocalRole,
        has_replication: bool,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &PortalSession,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        if matches!(local_role, GroupLocalRole::Passive | GroupLocalRole::Archive) {
            return error_response(
                method,
                StatusCode::FORBIDDEN,
                is_json,
                "repository is read-only on this replica node",
            );
        }
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "bcachefs snapshots are not supported for S3-backed groups",
            );
        }
        let mgr = state.storage.snapshots();
        if !mgr.is_enabled() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "bcachefs snapshots are not enabled",
            );
        }

        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let source_repo = form_first(&form, "source_repo")
            .or_else(|| form_first(&form, "repo"))
            .unwrap_or("")
            .trim()
            .to_string();
        let target_repo = form_first(&form, "target_repo")
            .or_else(|| form_first(&form, "target"))
            .unwrap_or("")
            .trim()
            .to_string();

        if source_repo.is_empty() || target_repo.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "source_repo and target_repo are required",
            );
        }

        let eff_pts = match form_first(&form, "pack_target_size")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => pack_target_size,
            Some(raw) => match parse_bytes(raw).and_then(|b| validate_pack_target_size(b).map(|()| b))
            {
                Ok(b) => b,
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            },
        };

        tracing::info!(
            portal_user = %session.username,
            client_ip = %proxy.client_ip,
            action = "portal_snapshot_restore",
            group = %group,
            snapshot = %snap_name,
            source_repo = %source_repo,
            target_repo = %target_repo,
            "Portal user restoring repository from read-only snapshot"
        );

        match mgr
            .restore_repo_from_snapshot(
                &state.storage,
                group,
                snap_name,
                &source_repo,
                &target_repo,
                eff_pts,
                quota_bytes,
                has_replication,
                state.peer_replicator.as_deref(),
            )
            .await
        {
            Ok(outcome) => {
                telemetry::record_portal_action("snapshot_restore", "ok");
                self.notify_portal();
                if is_json {
                    return json_response(method, StatusCode::OK, &outcome);
                }
                let g_enc = encode_query_value(group);
                redirect_with_flash(
                    proxy,
                    &format!("/portal/groups/{g_enc}/snapshots"),
                    "success",
                    &format!(
                        "Restored snapshot {snap_name}/{source_repo} -> {group}/{target_repo} ({}).",
                        human_bytes(outcome.total_bytes)
                    ),
                )
            }
            Err(e) => map_storage_error(method, is_json, e),
        }
    }
}

fn simplified_replication_badge(
    state: &AppState,
    group: &str,
    is_s3: bool,
    local_role: GroupLocalRole,
    has_replication: bool,
) -> String {
    if is_s3 {
        return "S3".to_string();
    }
    if matches!(local_role, GroupLocalRole::Passive | GroupLocalRole::Archive) {
        return "Read-only replica".to_string();
    }
    if !has_replication {
        return "Local only".to_string();
    }
    let Some(ref repl) = state.peer_replicator else {
        return "Local only".to_string();
    };
    let epoch_state = repl.group_epoch_state(group);
    let auth_snap = state.auth.snapshot();
    let Some(cg) = auth_snap.groups.get(group) else {
        return "Local only".to_string();
    };
    let non_fenced_peers: Vec<_> = cg
        .peer_assignments
        .iter()
        .filter(|a| !epoch_state.fenced_peers.contains(&a.peer_name))
        .collect();
    if non_fenced_peers.is_empty() {
        return "Local only".to_string();
    }

    let total_replicas = 1 + non_fenced_peers.len();
    let local_healthy = usize::from(!epoch_state.needs_rebootstrap);
    let mut online_peers = 0usize;
    let mut healthy_peers = 0usize;

    if !epoch_state.standalone_mode
        && let Some(t) = repl.transport()
    {
        let statuses = t.all_statuses();
        let status_by_peer: HashMap<&str, _> = statuses
            .iter()
            .map(|s| (s.peer_name.as_str(), s))
            .collect();
        let peers_guard = repl.peers_config().load();
        let peers_ref = (**peers_guard).as_ref();
        let metrics = repl.metrics_snapshot();

        for assign in non_fenced_peers {
            let Some(st) = status_by_peer.get(assign.peer_name.as_str()) else {
                continue;
            };
            if st.state == PeerConnectionState::Disconnected {
                continue;
            }
            let remote_group = peers_ref
                .and_then(|c| c.translate_local_to_remote(&assign.peer_name, group))
                .unwrap_or(&assign.remote_group);
            let hello_ok = match st
                .peer_group_hellos
                .iter()
                .find(|gh| gh.group == remote_group)
                .or_else(|| st.peer_group_hellos.iter().find(|gh| gh.group == group))
            {
                Some(gh) => !gh.fenced && gh.group_epoch <= epoch_state.group_epoch,
                None => st.state == PeerConnectionState::Connected,
            };
            if !hello_ok {
                continue;
            }
            online_peers += 1;
            let peer_node_id = t.peer_node_id(&assign.peer_name);
            let lagging = metrics.repos.iter().any(|m| {
                m.group == group
                    && (m.peer_name == assign.peer_name
                        || peer_node_id.is_some_and(|id| m.peer_node_id == id))
                    && (m.state != RepoSyncState::Synced || m.lag_seqs > 0)
            });
            if !lagging {
                healthy_peers += 1;
            }
        }
    }

    let online_replicas = local_healthy + online_peers;
    let healthy_replicas = local_healthy + healthy_peers;

    if healthy_replicas == total_replicas {
        format!("Synced ({healthy_replicas}/{total_replicas})")
    } else if online_replicas == total_replicas {
        format!("Syncing ({healthy_replicas}/{total_replicas})")
    } else if healthy_replicas >= 2 {
        format!("Degraded ({healthy_replicas}/{total_replicas})")
    } else if healthy_replicas == 1 && local_healthy == 1 {
        format!("Single-copy (1/{total_replicas})")
    } else {
        format!("Degraded ({healthy_replicas}/{total_replicas})")
    }
}

fn quota_percent(used: u64, quota: Option<u64>) -> u64 {
    match quota {
        Some(q) if q > 0 => ((used as f64 / q as f64) * 100.0).round().clamp(0.0, 100.0) as u64,
        _ => 0,
    }
}

fn form_first<'a>(map: &'a HashMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(|v| v.first()).map(String::as_str)
}

fn parse_form_bool(map: &HashMap<String, Vec<String>>, key: &str) -> bool {
    matches!(
        form_first(map, key)
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "on" | "yes")
    )
}

fn parse_csv_list(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn validate_basic_username(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || name != trimmed {
        return Err("username must be non-empty without leading or trailing whitespace".into());
    }
    if trimmed.chars().any(|c| c.is_ascii_control()) || trimmed.contains(':') {
        return Err("username contains disallowed control characters or ':'".into());
    }
    Ok(trimmed.to_string())
}

fn validate_token_id(id: &str) -> Result<String, String> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("token id must be 1..=64 non-empty characters".into());
    }
    if trimmed
        .chars()
        .any(|c| c.is_ascii_control() || c.is_whitespace() || c == '/')
    {
        return Err("token id cannot contain whitespace, '/', or control characters".into());
    }
    Ok(trimmed.to_string())
}

pub(super) fn apply_portal_security_headers(resp: &mut Response<MegaBody>) {
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
}

pub(super) fn render_portal_template<T: Template>(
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
            let mut resp = Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "text/html; charset=utf-8")
                .header(CONTENT_LENGTH, len.to_string())
                .body(body)
                .unwrap();
            apply_portal_security_headers(&mut resp);
            resp
        }
        Err(e) => error_response(
            method,
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
            &format!("template render error: {e}"),
        ),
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
            let mut resp = Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, len.to_string())
                .body(body)
                .unwrap();
            apply_portal_security_headers(&mut resp);
            resp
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
        return json_response(method, status, &serde_json::json!({ "error": msg }));
    }
    let html = format!(
        "<div class=\"alert alert-danger m-3\" role=\"alert\">{}</div>",
        escape_html(msg)
    );
    let len = html.len();
    let body = if *method == Method::HEAD {
        MegaBody::empty()
    } else {
        MegaBody::full(Bytes::from(html))
    };
    let mut resp = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CONTENT_LENGTH, len.to_string())
        .body(body)
        .unwrap();
    apply_portal_security_headers(&mut resp);
    resp
}

pub(super) fn redirect_see_other(location: &str) -> Response<MegaBody> {
    let mut resp = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, location)
        .header(CONTENT_LENGTH, "0")
        .body(MegaBody::empty())
        .unwrap();
    apply_portal_security_headers(&mut resp);
    resp
}

pub(super) fn portal_redirect_with_headers(location: &str, hdrs: HeaderMap) -> Response<MegaBody> {
    let mut resp = redirect_see_other(location);
    resp.headers_mut().extend(hdrs);
    resp
}

fn redirect_with_flash(
    proxy: &ProxyMeta,
    path: &str,
    level: &str,
    msg: &str,
) -> Response<MegaBody> {
    let mut resp = redirect_see_other(&proxy.prefixed(path));
    PortalFlashStore::set(resp.headers_mut(), proxy, level, msg);
    resp
}

pub(super) fn method_not_allowed(allowed: &'static str) -> Response<MegaBody> {
    let mut resp = Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(ALLOW, allowed)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(MegaBody::full("method not allowed\n"))
        .unwrap();
    apply_portal_security_headers(&mut resp);
    resp
}

fn map_config_store_error(
    method: &Method,
    is_json: bool,
    err: ConfigStoreError,
) -> Response<MegaBody> {
    let status = match &err {
        ConfigStoreError::Validation(_) | ConfigStoreError::NotSupported(_) => StatusCode::BAD_REQUEST,
        ConfigStoreError::NotFound(_) => StatusCode::NOT_FOUND,
        ConfigStoreError::PreconditionFailed(_) => StatusCode::CONFLICT,
        ConfigStoreError::ReadOnly(_) => StatusCode::FORBIDDEN,
        ConfigStoreError::Io(_) | ConfigStoreError::S3(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    error_response(method, status, is_json, &err.to_string())
}

fn map_storage_error(method: &Method, is_json: bool, err: StorageError) -> Response<MegaBody> {
    let status = match &err {
        StorageError::Conflict(_)
        | StorageError::RepoBusy(_)
        | StorageError::RepoAlreadyExists(_)
        | StorageError::AlreadyExists(_) => StatusCode::CONFLICT,
        StorageError::NotFound(_) => StatusCode::NOT_FOUND,
        StorageError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        StorageError::InsufficientStorage(_) => StatusCode::INSUFFICIENT_STORAGE,
        StorageError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    error_response(method, status, is_json, &err.to_string())
}

fn escape_html(s: &str) -> String {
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

// =============================================================================
// Templates & View Structs
// =============================================================================

#[derive(Clone)]
pub struct PortalLayoutData {
    pub page_title: String,
    pub base_path: String,
    pub active_nav: &'static str,
    pub current_group: String,
    pub username: String,
    pub groups: Vec<String>,
    pub can_change_password: bool,
    pub is_proxy_auth: bool,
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

impl PortalLayoutData {
    pub fn p(&self, suffix: &str) -> String {
        prefixed_path(&self.base_path, suffix)
    }

    pub fn g(&self, suffix: &str) -> String {
        if self.current_group.is_empty() {
            self.p("/portal/")
        } else {
            let g_enc = encode_query_value(&self.current_group);
            if suffix.is_empty() {
                self.p(&format!("/portal/groups/{g_enc}"))
            } else {
                self.p(&format!("/portal/groups/{g_enc}{suffix}"))
            }
        }
    }

    pub fn group_url(&self, group: &str) -> String {
        self.p(&format!("/portal/groups/{}", encode_query_value(group)))
    }
}

fn hosted_group_names(session: &PortalSession, auth_snap: &CompiledAuth) -> Vec<String> {
    session
        .groups
        .iter()
        .filter(|g| auth_snap.groups.get(*g).is_some_and(|cg| cg.is_hosted()))
        .cloned()
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_portal_layout(
    proxy: &ProxyMeta,
    session: &PortalSession,
    auth_snap: &CompiledAuth,
    title: &str,
    active_nav: &'static str,
    current_group: &str,
    refresh_url: Option<String>,
    refresh_target: &str,
    live_sse: bool,
) -> PortalLayoutData {
    PortalLayoutData {
        page_title: title.to_string(),
        base_path: proxy.base_path.clone(),
        active_nav,
        current_group: current_group.to_string(),
        username: session.username.clone(),
        groups: hosted_group_names(session, auth_snap),
        can_change_password: session.can_change_password,
        is_proxy_auth: session.is_proxy_auth,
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

#[derive(Clone, Serialize)]
pub struct PortalProviderButtonView {
    pub id: String,
    pub display_name: String,
    pub start_url: String,
}

#[derive(Template)]
#[template(path = "portal_login.html")]
struct PortalLoginTemplate {
    bootstrap_css_url: String,
    bootstrap_js_url: String,
    app_css_url: String,
    app_js_url: String,
    login_action: String,
    next: String,
    username: String,
    providers: Vec<PortalProviderButtonView>,
    has_password_users: bool,
    error: Option<String>,
}

#[derive(Clone, Serialize)]
struct PortalGroupCardView {
    name: String,
    detail_url: String,
    backend_label: String,
    used_human: String,
    quota_human: String,
    quota_percent: u64,
    repo_count: usize,
    replication_badge: String,
}

#[derive(Template)]
#[template(path = "portal_home.html")]
struct PortalHomeTemplate {
    layout: PortalLayoutData,
    groups: Vec<PortalGroupCardView>,
}

#[derive(Clone, Serialize)]
struct PortalRepoRowView {
    repo: String,
    initialized: bool,
    logical_bytes: u64,
    logical_human: String,
    snapshot_count: u64,
    last_modified_unix: u64,
    last_modified_rfc3339: String,
}

#[derive(Clone)]
struct PortalGroupBodyData {
    group: String,
    is_s3: bool,
    group_read_only: bool,
    used_bytes: u64,
    used_human: String,
    quota_bytes: Option<u64>,
    quota_human: String,
    quota_percent: u64,
    replication_badge: String,
    delete_action_prefix: String,
    repos: Vec<PortalRepoRowView>,
}

fn format_basic_auth_url(public_url: &str, group: &str) -> String {
    let base = public_url.trim_end_matches('/');
    match base.split_once("://") {
        Some((scheme, rest)) => {
            format!("{scheme}://<user>:<password>@{rest}/backup/{group}/<repo>/")
        }
        None => format!("{base}/backup/{group}/<repo>/"),
    }
}

#[derive(Clone, Serialize)]
struct PortalSnippetsView {
    public_url: String,
    basic_rustic_url: String,
    token_rustic_url: String,
    rustic_init_cmd: String,
    rustic_backup_cmd: String,
}

#[derive(Template)]
#[template(path = "portal_group.html")]
struct PortalGroupTemplate {
    layout: PortalLayoutData,
    body: PortalGroupBodyData,
    snippets: PortalSnippetsView,
    json_url: String,
    events_url: String,
    credentials_url: String,
}

#[derive(Template)]
#[template(path = "portal_group_body.html")]
struct PortalGroupBodyTemplate {
    body: PortalGroupBodyData,
}

#[derive(Clone, Serialize)]
struct PortalTokenRowView {
    id: String,
    can_delete: bool,
    can_delete_repo: bool,
    repos_display: String,
    expires_rfc3339: String,
    expired: bool,
    masked_hash: String,
    revoke_url: String,
}

#[derive(Clone, Serialize)]
struct PortalBackupUserRowView {
    name: String,
    can_delete: bool,
    can_delete_repo: bool,
}

#[derive(Template)]
#[template(path = "portal_credentials.html")]
struct PortalCredentialsTemplate {
    layout: PortalLayoutData,
    group: String,
    config_read_only: bool,
    tokens: Vec<PortalTokenRowView>,
    users: Vec<PortalBackupUserRowView>,
    token_create_url: String,
    user_create_url: String,
    user_update_url: String,
    user_delete_url: String,
}

#[derive(Clone, Serialize)]
struct PortalTrashRowView {
    repo: String,
    trash_name: String,
    deleted_at_unix_ns: i64,
    expires_at_unix_ns: i64,
    deleted_at_rfc3339: String,
    expires_at_rfc3339: String,
    disk_bytes: u64,
    disk_human: String,
    restore_url: String,
}

#[derive(Template)]
#[template(path = "portal_trash.html")]
struct PortalTrashTemplate {
    layout: PortalLayoutData,
    group: String,
    is_s3: bool,
    group_read_only: bool,
    retention_human: String,
    entries: Vec<PortalTrashRowView>,
}

#[derive(Clone, Serialize)]
struct PortalSnapshotRowView {
    name: String,
    created_unix: u64,
    created_rfc3339: String,
    repos_joined: String,
    repos: Vec<String>,
    restore_url: String,
}

#[derive(Template)]
#[template(path = "portal_snapshots.html")]
struct PortalSnapshotsTemplate {
    layout: PortalLayoutData,
    group: String,
    is_s3: bool,
    group_read_only: bool,
    snapshots_enabled: bool,
    snapshots: Vec<PortalSnapshotRowView>,
}

#[derive(Template)]
#[template(path = "portal_account.html")]
struct PortalAccountTemplate {
    layout: PortalLayoutData,
    can_change_password: bool,
    config_read_only: bool,
    auth_mode: String,
    action_url: String,
}
