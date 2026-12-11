//! Stateless HMAC-SHA256 Portal session cookies (`megarest_portal_session`), strict domain
//! separation from Admin UI cookies, trusted proxy forward-auth (`Remote-User` / `Remote-Groups`),
//! live `AuthStore` group & user re-validation, and signed OAuth2/OIDC PKCE state cookies.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use base64::Engine as _;
use hmac::{Hmac, Mac};
use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::{
    CompiledAuth, CompiledPortalProvider, PortalProviderKind, normalize_portal_username,
};
use crate::config::PortalConfig;
use crate::config_store::derive_portal_session_secret;
use crate::http::handlers::{AppState, MegaBody};
use crate::telemetry;
use crate::ui::auth::{encode_query_value, is_htmx_request, is_sse_request};
use crate::ui::flash::{FlashMessage, format_cookie_attr, read_cookie_value};
use crate::ui::limiter::LoginLimiter;
use crate::ui::proxy::{ProxyMeta, effective_host, prefixed_path};

pub const PORTAL_SESSION_COOKIE_NAME: &str = "megarest_portal_session";
pub const PORTAL_FLASH_COOKIE_NAME: &str = "megarest_portal_flash";
pub const PORTAL_OAUTH_STATE_COOKIE_NAME: &str = "megarest_portal_oauth_state";
const PORTAL_FLASH_MAX_AGE_SECS: i64 = 60;
const PORTAL_OAUTH_STATE_TTL_SECS: i64 = 600;

type HmacSha256 = Hmac<Sha256>;

pub fn portal_cookie_path(proxy: &ProxyMeta) -> String {
    prefixed_path(&proxy.base_path, "/portal")
}

pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalSession {
    pub username: String,
    pub canonical_username: String,
    pub auth_mode: String,
    pub groups: Vec<String>,
    pub can_change_password: bool,
    pub is_proxy_auth: bool,
}

#[derive(Debug, Clone)]
pub enum PortalSessionCheck {
    Authenticated(PortalSession),
    Unauthenticated { clear_cookie: bool },
    ProxyDenied,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PortalSessionClaims {
    u: String,
    m: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    g: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<String>,
    exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthStatePayload {
    pub provider_id: String,
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_hash_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

pub struct PortalAuthManager {
    signing_key: [u8; 32],
    oauth_state_key: [u8; 32],
    ephemeral_secret: bool,
    session_ttl: Duration,
    limiter: LoginLimiter,
}

impl PortalAuthManager {
    pub fn new(session_secret: Option<&[u8]>, session_ttl: Duration) -> Self {
        let mut ephemeral = false;
        let raw_secret: Vec<u8> = match session_secret {
            Some(s) if !s.is_empty() => s.to_vec(),
            _ => {
                ephemeral = true;
                tracing::warn!(
                    "MEGAREST_PORTAL_SESSION_SECRET not set; generated ephemeral random Portal session signing key"
                );
                let mut buf = vec![0u8; 32];
                rand::rng().fill_bytes(&mut buf);
                buf
            }
        };

        let signing_key = derive_portal_session_secret(&raw_secret);

        let mut st_hasher = Sha256::new();
        st_hasher.update(b"megarest-portal-oauth-state-v1\0");
        st_hasher.update(&raw_secret);
        let oauth_state_key: [u8; 32] = st_hasher.finalize().into();

        let ttl = if session_ttl.is_zero() {
            Duration::from_secs(24 * 3600)
        } else {
            session_ttl
        };

        Self {
            signing_key,
            oauth_state_key,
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

    fn sign_blob(key: &[u8; 32], payload: &[u8]) -> String {
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte key");
        mac.update(payload_b64.as_bytes());
        let tag = mac.finalize().into_bytes();
        let tag_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag);
        format!("{payload_b64}.{tag_b64}")
    }

    fn verify_blob(key: &[u8; 32], raw: &str) -> Option<Vec<u8>> {
        if raw.is_empty() {
            return None;
        }
        let (payload_b64, tag_b64) = raw.split_once('.')?;
        if payload_b64.is_empty() || tag_b64.is_empty() || tag_b64.contains('.') {
            return None;
        }
        let tag_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(tag_b64)
            .ok()?;
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte key");
        mac.update(payload_b64.as_bytes());
        if mac.verify_slice(&tag_bytes).is_err() {
            return None;
        }
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .ok()
    }

    pub fn sign_session(
        &self,
        username: &str,
        auth_mode: &str,
        claim_groups: &[String],
        provider_id: Option<&str>,
        now_secs: i64,
    ) -> String {
        let claims = PortalSessionClaims {
            u: username.to_string(),
            m: auth_mode.to_string(),
            g: claim_groups.to_vec(),
            pid: provider_id.map(ToString::to_string),
            exp: now_secs.saturating_add(self.session_ttl_secs()),
        };
        let payload = serde_json::to_vec(&claims).unwrap_or_default();
        Self::sign_blob(&self.signing_key, &payload)
    }

    pub fn set_session_cookie(&self, headers: &mut HeaderMap, proxy: &ProxyMeta, token: &str) {
        let cookie = format_cookie_attr(
            PORTAL_SESSION_COOKIE_NAME,
            token,
            &portal_cookie_path(proxy),
            self.session_ttl_secs(),
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            headers.append(SET_COOKIE, hv);
        }
    }

    pub fn clear_session_cookie(&self, headers: &mut HeaderMap, proxy: &ProxyMeta) {
        let cookie = format_cookie_attr(
            PORTAL_SESSION_COOKIE_NAME,
            "",
            &portal_cookie_path(proxy),
            0,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            headers.append(SET_COOKIE, hv);
        }
    }

    pub fn issue_oauth_state(&self, headers: &mut HeaderMap, proxy: &ProxyMeta, payload: &OAuthStatePayload) {
        let bytes = serde_json::to_vec(payload).unwrap_or_default();
        let token = Self::sign_blob(&self.oauth_state_key, &bytes);
        let cookie = format_cookie_attr(
            PORTAL_OAUTH_STATE_COOKIE_NAME,
            &token,
            &portal_cookie_path(proxy),
            PORTAL_OAUTH_STATE_TTL_SECS,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            headers.append(SET_COOKIE, hv);
        }
    }

    pub fn verify_oauth_state_cookie(
        &self,
        headers: &HeaderMap,
        now_secs: i64,
    ) -> Option<OAuthStatePayload> {
        let raw = read_cookie_value(headers, PORTAL_OAUTH_STATE_COOKIE_NAME)?;
        let bytes = Self::verify_blob(&self.oauth_state_key, raw)?;
        let payload: OAuthStatePayload = serde_json::from_slice(&bytes).ok()?;
        if now_secs >= payload.exp || payload.provider_id.is_empty() || payload.state.is_empty() {
            return None;
        }
        Some(payload)
    }

    pub fn clear_oauth_state_cookie(&self, headers: &mut HeaderMap, proxy: &ProxyMeta) {
        let cookie = format_cookie_attr(
            PORTAL_OAUTH_STATE_COOKIE_NAME,
            "",
            &portal_cookie_path(proxy),
            0,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            headers.append(SET_COOKIE, hv);
        }
    }

    pub fn authenticate_request(
        &self,
        headers: &HeaderMap,
        proxy: &ProxyMeta,
        portal_cfg: &PortalConfig,
        now_secs: i64,
        auth_snap: &CompiledAuth,
    ) -> PortalSessionCheck {
        if portal_cfg.proxy_auth_enabled
            && proxy.trusted_peer
            && let Some(raw_user) = first_header_value(headers, &portal_cfg.proxy_user_header)
        {
            let trimmed = raw_user.trim();
            if !trimmed.is_empty() {
                let Ok(canonical) = normalize_portal_username(trimmed) else {
                    return PortalSessionCheck::ProxyDenied;
                };
                let mut groups_set = BTreeSet::new();
                if let Some(pu) = auth_snap.portal_users.get(&canonical) {
                    for g in &pu.groups {
                        if auth_snap.groups.contains_key(g) {
                            groups_set.insert(g.clone());
                        }
                    }
                }
                if let Ok(hn) = HeaderName::from_bytes(portal_cfg.proxy_groups_header.as_bytes()) {
                    for hv in headers.get_all(&hn) {
                        let Ok(s) = hv.to_str() else {
                            continue;
                        };
                        for item in s.split(',') {
                            let cand = item.trim();
                            if cand.is_empty() {
                                continue;
                            }
                            let mapped = if portal_cfg.proxy_group_prefix.is_empty() {
                                cand
                            } else if let Some(rest) = cand.strip_prefix(&portal_cfg.proxy_group_prefix) {
                                rest.trim()
                            } else {
                                continue;
                            };
                            if auth_snap.groups.contains_key(mapped) {
                                groups_set.insert(mapped.to_string());
                            }
                        }
                    }
                }
                if groups_set.is_empty() {
                    return PortalSessionCheck::ProxyDenied;
                }
                return PortalSessionCheck::Authenticated(PortalSession {
                    username: canonical.clone(),
                    canonical_username: canonical,
                    auth_mode: "proxy".to_string(),
                    groups: groups_set.into_iter().collect(),
                    can_change_password: false,
                    is_proxy_auth: true,
                });
            }
        }

        self.verify_session_cookie(headers, now_secs, auth_snap)
    }

    pub fn verify_session_cookie(
        &self,
        headers: &HeaderMap,
        now_secs: i64,
        auth_snap: &CompiledAuth,
    ) -> PortalSessionCheck {
        let Some(raw) = read_cookie_value(headers, PORTAL_SESSION_COOKIE_NAME) else {
            return PortalSessionCheck::Unauthenticated { clear_cookie: false };
        };
        let Some(payload_bytes) = Self::verify_blob(&self.signing_key, raw) else {
            return PortalSessionCheck::Unauthenticated { clear_cookie: true };
        };
        let Ok(claims) = serde_json::from_slice::<PortalSessionClaims>(&payload_bytes) else {
            return PortalSessionCheck::Unauthenticated { clear_cookie: true };
        };
        if claims.u.is_empty() || now_secs >= claims.exp {
            return PortalSessionCheck::Unauthenticated { clear_cookie: true };
        }
        let Ok(canonical) = normalize_portal_username(&claims.u) else {
            return PortalSessionCheck::Unauthenticated { clear_cookie: true };
        };

        let mut groups_set = BTreeSet::new();
        let mut can_change_password = false;

        match claims.m.as_str() {
            "password" | "google" | "github" => {
                let Some(pu) = auth_snap.portal_users.get(&canonical) else {
                    return PortalSessionCheck::Unauthenticated { clear_cookie: true };
                };
                can_change_password = pu.password_hash.is_some();
                for g in &pu.groups {
                    if auth_snap.groups.contains_key(g) {
                        groups_set.insert(g.clone());
                    }
                }
            }
            "oidc" => {
                if let Some(pu) = auth_snap.portal_users.get(&canonical) {
                    can_change_password = pu.password_hash.is_some();
                    for g in &pu.groups {
                        if auth_snap.groups.contains_key(g) {
                            groups_set.insert(g.clone());
                        }
                    }
                }
                if !claims.g.is_empty() {
                    let prov_ok = claims
                        .pid
                        .as_deref()
                        .and_then(|pid| auth_snap.portal_providers.get(pid))
                        .is_some_and(|p: &CompiledPortalProvider| {
                            p.kind == PortalProviderKind::Oidc && p.groups_claim.is_some()
                        });
                    if prov_ok {
                        for g in &claims.g {
                            if auth_snap.groups.contains_key(g) {
                                groups_set.insert(g.clone());
                            }
                        }
                    }
                }
            }
            _ => return PortalSessionCheck::Unauthenticated { clear_cookie: true },
        }

        if groups_set.is_empty() {
            return PortalSessionCheck::Unauthenticated { clear_cookie: true };
        }

        PortalSessionCheck::Authenticated(PortalSession {
            username: auth_snap
                .portal_users
                .get(&canonical)
                .map(|pu| pu.username.clone())
                .unwrap_or(claims.u),
            canonical_username: canonical,
            auth_mode: claims.m,
            groups: groups_set.into_iter().collect(),
            can_change_password,
            is_proxy_auth: false,
        })
    }

    pub async fn verify_password_login(
        &self,
        now_mono: Instant,
        client_ip: &str,
        username: &str,
        password: &str,
        auth_snap: &CompiledAuth,
    ) -> PortalLoginOutcome {
        let trimmed_user = username.trim();
        if !self.limiter.allowed(now_mono, client_ip, trimmed_user) {
            telemetry::record_portal_login("password", "rate_limited");
            return PortalLoginOutcome::RateLimited;
        }

        let canonical_opt = normalize_portal_username(trimmed_user).ok();
        let matched_user = canonical_opt
            .as_deref()
            .and_then(|cu| auth_snap.portal_users.get(cu).cloned());

        let (target_hash, has_real_password, eff_groups, display_name, canonical) = match matched_user {
            Some(ref pu) => {
                let eff: Vec<String> = pu
                    .groups
                    .iter()
                    .filter(|g| auth_snap.groups.contains_key(g.as_str()))
                    .cloned()
                    .collect();
                match &pu.password_hash {
                    Some(h) if !eff.is_empty() => (
                        h.clone(),
                        true,
                        eff,
                        pu.username.clone(),
                        pu.canonical_username.clone(),
                    ),
                    _ => (
                        auth_snap.dummy_bcrypt_hash.clone(),
                        false,
                        Vec::new(),
                        String::new(),
                        String::new(),
                    ),
                }
            }
            None => (
                auth_snap.dummy_bcrypt_hash.clone(),
                false,
                Vec::new(),
                String::new(),
                String::new(),
            ),
        };

        let pass_owned = password.to_string();
        let verify_ok = tokio::task::spawn_blocking(move || {
            bcrypt::verify(&pass_owned, &target_hash).unwrap_or(false)
        })
        .await
        .unwrap_or(false);

        if has_real_password && verify_ok {
            self.limiter.reset_account(client_ip, trimmed_user);
            telemetry::record_portal_login("password", "ok");
            return PortalLoginOutcome::Authenticated(PortalSession {
                username: display_name,
                canonical_username: canonical,
                auth_mode: "password".to_string(),
                groups: eff_groups,
                can_change_password: true,
                is_proxy_auth: false,
            });
        }

        self.limiter.record_failure(now_mono, client_ip, trimmed_user);
        telemetry::record_portal_login("password", "invalid");
        PortalLoginOutcome::Invalid
    }

    #[allow(clippy::too_many_arguments)]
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
            let login_target = build_portal_login_redirect(method, path_and_query, proxy);
            let mut r = Response::new(if *method == Method::HEAD {
                MegaBody::empty()
            } else {
                MegaBody::full("authentication required\n")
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
            let login_target = build_portal_login_redirect(method, path_and_query, proxy);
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
pub enum PortalLoginOutcome {
    Authenticated(PortalSession),
    Invalid,
    RateLimited,
}

fn first_header_value<'a>(headers: &'a HeaderMap, header_name: &str) -> Option<&'a str> {
    let hn = HeaderName::from_bytes(header_name.as_bytes()).ok()?;
    headers.get(&hn).and_then(|v| v.to_str().ok())
}

pub fn sanitize_portal_next_path(base_path: &str, raw: &str) -> String {
    let default_next = prefixed_path(base_path, "/portal/");
    let t = raw.trim();
    if t.is_empty()
        || !t.starts_with('/')
        || t.starts_with("//")
        || t.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return default_next;
    }
    let path_only = t.split(['?', '#']).next().unwrap_or("");
    let local_part = if !base_path.is_empty() {
        let Some(rest) = path_only.strip_prefix(base_path) else {
            return default_next;
        };
        if !rest.is_empty() && !rest.starts_with('/') {
            return default_next;
        }
        if rest.is_empty() { "/" } else { rest }
    } else {
        path_only
    };

    if local_part == "/portal" || local_part.starts_with("/portal/") {
        if local_part.starts_with("/portal/login")
            || local_part.starts_with("/portal/logout")
            || local_part.starts_with("/portal/invite")
            || local_part.starts_with("/portal/auth/")
        {
            return default_next;
        }
        return t.to_string();
    }
    default_next
}

fn build_portal_login_redirect(method: &Method, path_and_query: &str, proxy: &ProxyMeta) -> String {
    let login_url = proxy.prefixed("/portal/login");
    if *method == Method::GET || *method == Method::HEAD {
        let safe_next = sanitize_portal_next_path(&proxy.base_path, &proxy.prefixed(path_and_query));
        if safe_next != proxy.prefixed("/portal/") {
            return format!("{login_url}?next={}", encode_query_value(&safe_next));
        }
    }
    login_url
}

pub fn effective_public_url(state: &AppState, req_headers: &HeaderMap, proxy: &ProxyMeta) -> String {
    if let Some(ref pub_url) = state.portal_config.public_url {
        return pub_url.clone();
    }
    let scheme = if proxy.is_https { "https" } else { "http" };
    let host = effective_host(req_headers, proxy.trusted_peer).unwrap_or("localhost");
    format!("{scheme}://{host}{}", proxy.base_path)
}

pub struct PortalFlashStore;

impl PortalFlashStore {
    pub fn set(resp_headers: &mut HeaderMap, proxy: &ProxyMeta, kind: &str, msg: &str) {
        if msg.is_empty() {
            return;
        }
        let Ok(payload) = serde_json::to_vec(&FlashMessage {
            kind: kind.to_string(),
            message: msg.to_string(),
        }) else {
            return;
        };
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
        let cookie_str = format_cookie_attr(
            PORTAL_FLASH_COOKIE_NAME,
            &encoded,
            &portal_cookie_path(proxy),
            PORTAL_FLASH_MAX_AGE_SECS,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie_str) {
            resp_headers.append(SET_COOKIE, hv);
        }
    }

    pub fn pop(
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        proxy: &ProxyMeta,
    ) -> Option<FlashMessage> {
        let val = read_cookie_value(req_headers, PORTAL_FLASH_COOKIE_NAME)?;
        let clear = format_cookie_attr(
            PORTAL_FLASH_COOKIE_NAME,
            "",
            &portal_cookie_path(proxy),
            0,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&clear) {
            resp_headers.append(SET_COOKIE, hv);
        }

        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(val)
            .ok()?;
        let fm: FlashMessage = serde_json::from_slice(&raw).ok()?;
        if fm.message.is_empty() {
            None
        } else {
            Some(fm)
        }
    }
}

pub fn build_query_string(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode_query_value(k), encode_query_value(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn parse_kv_query_or_form(raw: &str, plus_as_space: bool) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let decode = |part: &str| {
            if plus_as_space && part.contains('+') {
                let replaced = part.replace('+', " ");
                percent_encoding::percent_decode_str(&replaced)
                    .decode_utf8_lossy()
                    .into_owned()
            } else {
                percent_encoding::percent_decode_str(part)
                    .decode_utf8_lossy()
                    .into_owned()
            }
        };
        map.entry(decode(k_raw)).or_default().push(decode(v_raw));
    }
    map
}
