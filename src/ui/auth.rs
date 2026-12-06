//! Stateless HMAC-SHA256 UI session cookies (`megarest_session`), live user revocation,
//! rate-limited operator authentication (`ui-users.toml` only), and client-aware unauthorized handling.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use hmac::{Hmac, Mac};
use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::http::handlers::MegaBody;
use crate::telemetry;

use super::flash::{format_cookie_attr, read_cookie_value};
use super::limiter::LoginLimiter;
use super::proxy::ProxyMeta;
use super::users::{UiUsersStore, UiUsersTable};

pub const SESSION_COOKIE_NAME: &str = "megarest_session";
type HmacSha256 = Hmac<Sha256>;

const QUERY_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'/')
    .add(b':')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub fn encode_query_value(s: &str) -> String {
    utf8_percent_encode(s, QUERY_ENCODE_SET).to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionUser {
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionClaims {
    u: String,
    exp: i64,
}

#[derive(Debug, Clone)]
pub enum SessionCheck {
    Authenticated(SessionUser),
    Unauthenticated { clear_cookie: bool },
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub struct UiAuthManager {
    signing_key: [u8; 32],
    ephemeral_secret: bool,
    session_ttl: Duration,
    limiter: LoginLimiter,
}

impl UiAuthManager {
    pub fn new(session_secret: Option<&[u8]>, session_ttl: Duration) -> Self {
        let mut ephemeral = false;
        let raw_secret: Vec<u8> = match session_secret {
            Some(s) if !s.is_empty() => s.to_vec(),
            _ => {
                ephemeral = true;
                tracing::warn!(
                    "MEGAREST_UI_SESSION_SECRET not set; generated ephemeral random UI session signing key"
                );
                let mut buf = vec![0u8; 32];
                rand::rng().fill_bytes(&mut buf);
                buf
            }
        };

        let mut hasher = Sha256::new();
        hasher.update(b"megarest-ui-session-v1\0");
        hasher.update(&raw_secret);
        let signing_key: [u8; 32] = hasher.finalize().into();

        let ttl = if session_ttl.is_zero() {
            Duration::from_secs(24 * 3600)
        } else {
            session_ttl
        };

        Self {
            signing_key,
            ephemeral_secret: ephemeral,
            session_ttl: ttl,
            limiter: LoginLimiter::default(),
        }
    }

    pub fn ephemeral_secret(&self) -> bool {
        self.ephemeral_secret
    }

    pub fn session_ttl_secs(&self) -> i64 {
        self.session_ttl.as_secs().max(1) as i64
    }

    pub fn limiter(&self) -> &LoginLimiter {
        &self.limiter
    }

    pub fn sign_session(&self, username: &str, now_secs: i64) -> String {
        let claims = SessionClaims {
            u: username.to_string(),
            exp: now_secs.saturating_add(self.session_ttl_secs()),
        };
        let payload = serde_json::to_vec(&claims).unwrap_or_default();
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
        let mut mac =
            HmacSha256::new_from_slice(&self.signing_key).expect("HMAC accepts 32-byte key");
        mac.update(payload_b64.as_bytes());
        let tag = mac.finalize().into_bytes();
        let tag_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag);
        format!("{payload_b64}.{tag_b64}")
    }

    pub fn verify_session_cookie(
        &self,
        headers: &HeaderMap,
        now_secs: i64,
        users: &UiUsersTable,
    ) -> SessionCheck {
        let Some(raw) = read_cookie_value(headers, SESSION_COOKIE_NAME) else {
            return SessionCheck::Unauthenticated { clear_cookie: false };
        };
        if raw.is_empty() {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        }
        let Some((payload_b64, tag_b64)) = raw.split_once('.') else {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        };
        if payload_b64.is_empty() || tag_b64.is_empty() || tag_b64.contains('.') {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        }

        let Ok(tag_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(tag_b64) else {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        };
        let mut mac =
            HmacSha256::new_from_slice(&self.signing_key).expect("HMAC accepts 32-byte key");
        mac.update(payload_b64.as_bytes());
        if mac.verify_slice(&tag_bytes).is_err() {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        }

        let Ok(payload_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64)
        else {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        };
        let Ok(claims) = serde_json::from_slice::<SessionClaims>(&payload_bytes) else {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        };
        if claims.u.is_empty() || now_secs >= claims.exp || !users.contains(&claims.u) {
            return SessionCheck::Unauthenticated { clear_cookie: true };
        }

        SessionCheck::Authenticated(SessionUser { username: claims.u })
    }

    pub fn set_session_cookie(&self, headers: &mut HeaderMap, proxy: &ProxyMeta, token: &str) {
        let cookie = format_cookie_attr(
            SESSION_COOKIE_NAME,
            token,
            &proxy.cookie_path(),
            self.session_ttl_secs(),
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            headers.append(SET_COOKIE, hv);
        }
    }

    pub fn clear_session_cookie(&self, headers: &mut HeaderMap, proxy: &ProxyMeta) {
        let cookie = format_cookie_attr(
            SESSION_COOKIE_NAME,
            "",
            &proxy.cookie_path(),
            0,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            headers.append(SET_COOKIE, hv);
        }
    }

    pub async fn verify_login(
        &self,
        now_mono: Instant,
        client_ip: &str,
        username: &str,
        password: &str,
        users: &UiUsersStore,
    ) -> LoginOutcome {
        let table = users.snapshot();
        if table.is_empty() {
            telemetry::record_ui_login("denied");
            return LoginOutcome::Unconfigured;
        }

        if !self.limiter.allowed(now_mono, client_ip, username) {
            telemetry::record_ui_login("rate_limited");
            return LoginOutcome::RateLimited;
        }

        let trimmed_user = username.trim();
        match users.verify(trimmed_user, password).await {
            Ok(Some(display_user)) => {
                self.limiter.reset_account(client_ip, trimmed_user);
                telemetry::record_ui_login("ok");
                LoginOutcome::Authenticated(SessionUser {
                    username: display_user,
                })
            }
            _ => {
                self.limiter.record_failure(now_mono, client_ip, trimmed_user);
                telemetry::record_ui_login("invalid");
                LoginOutcome::Invalid
            }
        }
    }

    pub fn unauthorized_response(
        &self,
        method: &Method,
        path_and_query: &str,
        path: &str,
        headers: &HeaderMap,
        is_json_format: bool,
        proxy: &ProxyMeta,
        clear_cookie: bool,
    ) -> Response<MegaBody> {
        let mut resp = if is_sse_request(path, headers) {
            let msg = "authentication required\n";
            let body = if *method == Method::HEAD {
                MegaBody::empty()
            } else {
                MegaBody::full(msg)
            };
            let mut r = Response::new(body);
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r.headers_mut().insert(
                HeaderName::from_static("x-megarest-auth"),
                HeaderValue::from_static("required"),
            );
            r.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            r
        } else if is_htmx_request(headers) {
            let login_target = build_login_redirect(method, path_and_query, proxy);
            let msg = "authentication required\n";
            let mut r = Response::new(if *method == Method::HEAD {
                MegaBody::empty()
            } else {
                MegaBody::full(msg)
            });
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            if let Ok(hv) = HeaderValue::from_str(&login_target) {
                r.headers_mut()
                    .insert(HeaderName::from_static("hx-redirect"), hv);
            }
            r.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            r
        } else if is_json_format {
            let payload = "{\"error\":\"authentication required\"}\n";
            let len = payload.len();
            let mut r = Response::new(if *method == Method::HEAD {
                MegaBody::empty()
            } else {
                MegaBody::full(payload)
            });
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if let Ok(cl) = HeaderValue::from_str(&len.to_string()) {
                r.headers_mut().insert(CONTENT_LENGTH, cl);
            }
            r
        } else if *method == Method::GET || *method == Method::HEAD {
            let login_target = build_login_redirect(method, path_and_query, proxy);
            let mut r = Response::new(MegaBody::empty());
            *r.status_mut() = StatusCode::SEE_OTHER;
            if let Ok(hv) = HeaderValue::from_str(&login_target) {
                r.headers_mut().insert(LOCATION, hv);
            }
            r
        } else {
            let mut r = Response::new(MegaBody::full("authentication required\n"));
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            r
        };

        resp.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        resp.headers_mut()
            .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        if clear_cookie {
            self.clear_session_cookie(resp.headers_mut(), proxy);
        }
        resp
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    Authenticated(SessionUser),
    Invalid,
    RateLimited,
    Unconfigured,
}

pub fn is_htmx_request(headers: &HeaderMap) -> bool {
    let hx_req = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "true");
    let hx_boosted = headers
        .get("hx-boosted")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.is_empty());
    hx_req && !hx_boosted
}

pub fn is_sse_request(path: &str, headers: &HeaderMap) -> bool {
    path.ends_with("/events")
        || headers
            .get(http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/event-stream"))
}

fn build_login_redirect(method: &Method, path_and_query: &str, proxy: &ProxyMeta) -> String {
    let mut target = proxy.prefixed("/login");
    if *method == Method::GET || *method == Method::HEAD {
        let next = sanitize_next_path(path_and_query, &proxy.base_path);
        if !next.is_empty() {
            target.push_str("?next=");
            target.push_str(&encode_query_value(&next));
        }
    }
    target
}

pub fn sanitize_next_path(raw_uri: &str, base_path: &str) -> String {
    let raw = raw_uri.trim();
    if raw.is_empty() || !raw.starts_with('/') || raw.starts_with("//") {
        return String::new();
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return String::new();
    }
    let Ok(u) = Url::parse(&format!("http://placeholder.invalid{raw}")) else {
        return String::new();
    };
    if u.scheme() != "http"
        || u.host_str() != Some("placeholder.invalid")
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return String::new();
    }
    let mut p = u.path().to_string();
    if p.starts_with("//") {
        return String::new();
    }
    if !base_path.is_empty() {
        if p == base_path {
            p = "/".to_string();
        } else if let Some(rest) = p.strip_prefix(&format!("{base_path}/")) {
            p = format!("/{rest}");
        }
    }
    if matches!(p.as_str(), "" | "/" | "/login" | "/logout" | "/status") || p.ends_with("/events")
    {
        return String::new();
    }
    match u.query() {
        Some(q) if !q.is_empty() => format!("{p}?{q}"),
        _ => p,
    }
}
