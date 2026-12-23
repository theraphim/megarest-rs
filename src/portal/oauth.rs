//! Multi-provider OAuth2 / OIDC PKCE (`S256`), JWKS fetching, `aws-lc-rs` asymmetric JWT
//! signature verification (`RS256`/`RS384`/`RS512`, `ES256`/`ES384`, `EdDSA`), default-deny
//! identity allowlisting, and atomic first-login immutable ID pinning (`google:sub:*`, `github:id:*`).

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use base64::Engine as _;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{HeaderMap, Method, Response, StatusCode};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::auth::{
    CompiledAuth, CompiledPortalProvider, PortalProviderKind, PortalSecretSource,
    normalize_pinned_identity, normalize_portal_username,
};
use crate::config::read_secret_file;
use crate::config_store::ConfigStoreError;
use crate::http::handlers::{AppState, MegaBody};
use crate::telemetry;
use crate::ui::auth::now_unix_secs;
use crate::ui::proxy::ProxyMeta;

use super::auth::{
    OAuthStatePayload, PortalAuthManager, PortalFlashStore, PortalSession, build_query_string,
    constant_time_eq_bytes, effective_public_url, parse_kv_query_or_form, sanitize_portal_next_path,
};
use super::handlers::{error_response, portal_redirect_with_headers};
use super::invite;

const OIDC_CACHE_TTL: Duration = Duration::from_secs(3600);
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);
const JWT_CLOCK_SKEW_SECS: i64 = 60;
const OAUTH_STATE_TTL_SECS: i64 = 600;
const GOOGLE_DEFAULT_ISSUER: &str = "https://accounts.google.com";
const GITHUB_DEFAULT_AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const GITHUB_DEFAULT_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const GITHUB_DEFAULT_API_BASE: &str = "https://api.github.com";

#[derive(Debug, Clone, Default)]
pub struct OAuthEndpointOverrides {
    pub google_issuer: Option<String>,
    pub github_authorize_url: Option<String>,
    pub github_token_url: Option<String>,
    pub github_api_base: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct OidcDiscoveryDoc {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Clone)]
struct CachedDiscovery {
    doc: OidcDiscoveryDoc,
    fetched_at: Instant,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkKey {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(rename = "use", default)]
    key_use: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksDoc {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    keys: Vec<JwkKey>,
    fetched_at: Instant,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: String,
    aud: AudClaim,
    #[serde(default)]
    azp: Option<String>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    nonce: Option<String>,
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct TokenExchangeResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubUser {
    id: u64,
    login: String,
}

#[derive(Debug, Deserialize)]
struct GitHubEmail {
    email: String,
    verified: bool,
}

pub struct OAuthClient {
    http: reqwest::Client,
    overrides: OAuthEndpointOverrides,
    discovery_cache: RwLock<HashMap<String, CachedDiscovery>>,
    jwks_cache: RwLock<HashMap<String, CachedJwks>>,
}

impl OAuthClient {
    pub fn new(overrides: OAuthEndpointOverrides) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build reqwest OAuth HTTP client");
        Self {
            http,
            overrides,
            discovery_cache: RwLock::new(HashMap::new()),
            jwks_cache: RwLock::new(HashMap::new()),
        }
    }

    fn google_issuer(&self) -> &str {
        self.overrides
            .google_issuer
            .as_deref()
            .unwrap_or(GOOGLE_DEFAULT_ISSUER)
            .trim_end_matches('/')
    }

    fn github_authorize_url(&self) -> &str {
        self.overrides
            .github_authorize_url
            .as_deref()
            .unwrap_or(GITHUB_DEFAULT_AUTHORIZE_URL)
    }

    fn github_token_url(&self) -> &str {
        self.overrides
            .github_token_url
            .as_deref()
            .unwrap_or(GITHUB_DEFAULT_TOKEN_URL)
    }

    fn github_api_base(&self) -> &str {
        self.overrides
            .github_api_base
            .as_deref()
            .unwrap_or(GITHUB_DEFAULT_API_BASE)
            .trim_end_matches('/')
    }

    async fn get_oidc_discovery(&self, issuer_base: &str) -> Result<OidcDiscoveryDoc, String> {
        let base = issuer_base.trim_end_matches('/');
        {
            let guard = self.discovery_cache.read().await;
            if let Some(entry) = guard.get(base)
                && entry.fetched_at.elapsed() < OIDC_CACHE_TTL
            {
                return Ok(entry.doc.clone());
            }
        }
        let well_known = format!("{base}/.well-known/openid-configuration");
        let resp = self
            .http
            .get(&well_known)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("OIDC discovery request {well_known}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "OIDC discovery {well_known} failed with status {}",
                resp.status()
            ));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("read OIDC discovery {well_known}: {e}"))?;
        let doc: OidcDiscoveryDoc = serde_json::from_slice(&body)
            .map_err(|e| format!("parse OIDC discovery {well_known}: {e}"))?;
        if doc.issuer.trim_end_matches('/') != base {
            return Err(format!(
                "OIDC discovery issuer mismatch: expected {base}, got {}",
                doc.issuer
            ));
        }

        let mut guard = self.discovery_cache.write().await;
        guard.insert(
            base.to_string(),
            CachedDiscovery {
                doc: doc.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(doc)
    }

    async fn get_jwks(&self, jwks_uri: &str, force_refresh: bool) -> Result<Vec<JwkKey>, String> {
        {
            let guard = self.jwks_cache.read().await;
            if let Some(entry) = guard.get(jwks_uri) {
                let stale = entry.fetched_at.elapsed() >= OIDC_CACHE_TTL;
                let allow_refresh = entry.fetched_at.elapsed() >= JWKS_REFRESH_COOLDOWN;
                if !stale && !(force_refresh && allow_refresh) {
                    return Ok(entry.keys.clone());
                }
            }
        }
        let resp = self
            .http
            .get(jwks_uri)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("JWKS request {jwks_uri}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "JWKS {jwks_uri} failed with status {}",
                resp.status()
            ));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("read JWKS {jwks_uri}: {e}"))?;
        let doc: JwksDoc =
            serde_json::from_slice(&body).map_err(|e| format!("parse JWKS {jwks_uri}: {e}"))?;

        let mut guard = self.jwks_cache.write().await;
        guard.insert(
            jwks_uri.to_string(),
            CachedJwks {
                keys: doc.keys.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(doc.keys)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_flow(
        &self,
        state: &AppState,
        auth_mgr: &PortalAuthManager,
        req_headers: &HeaderMap,
        method: &Method,
        proxy: &ProxyMeta,
        provider_id: &str,
        invite_hash_hex: Option<String>,
        raw_next: Option<&str>,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD && invite_hash_hex.is_none() {
            return error_response(
                method,
                StatusCode::METHOD_NOT_ALLOWED,
                false,
                "method not allowed",
            );
        }
        let auth_snap = state.auth.snapshot();
        let Some(provider) = auth_snap.portal_providers.get(provider_id).cloned() else {
            return error_response(method, StatusCode::NOT_FOUND, false, "unknown SSO provider");
        };

        let (auth_endpoint, scope, include_nonce) = match provider.kind {
            PortalProviderKind::Oidc => {
                let Some(ref issuer) = provider.issuer else {
                    return error_response(
                        method,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        "OIDC provider missing issuer",
                    );
                };
                match self.get_oidc_discovery(issuer).await {
                    Ok(doc) => (doc.authorization_endpoint, "openid email profile", true),
                    Err(e) => {
                        tracing::warn!(provider = %provider.id, error = %e, "OIDC discovery failed");
                        return render_sso_error_redirect(
                            proxy,
                            "Identity provider discovery is currently unavailable.",
                            None,
                        );
                    }
                }
            }
            PortalProviderKind::Google => {
                match self.get_oidc_discovery(self.google_issuer()).await {
                    Ok(doc) => (doc.authorization_endpoint, "openid email", true),
                    Err(e) => {
                        tracing::warn!(provider = %provider.id, error = %e, "Google OIDC discovery failed");
                        return render_sso_error_redirect(
                            proxy,
                            "Google sign-in discovery is currently unavailable.",
                            None,
                        );
                    }
                }
            }
            PortalProviderKind::Github => (
                self.github_authorize_url().to_string(),
                "read:user user:email",
                false,
            ),
        };

        let mut rand_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut rand_bytes);
        let pkce_verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand_bytes);
        let challenge_digest = Sha256::digest(pkce_verifier.as_bytes());
        let code_challenge =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge_digest);

        let mut state_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut state_bytes);
        let state_val = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(state_bytes);

        let mut nonce_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce_val = if include_nonce {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce_bytes)
        } else {
            String::new()
        };

        let public_base = effective_public_url(state, req_headers, proxy);
        let redirect_uri = format!(
            "{}/portal/auth/{}/callback",
            public_base.trim_end_matches('/'),
            provider.id
        );

        let mut q_pairs: Vec<(&str, &str)> = vec![
            ("response_type", "code"),
            ("client_id", &provider.client_id),
            ("redirect_uri", &redirect_uri),
            ("scope", scope),
            ("state", &state_val),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
        ];
        if include_nonce {
            q_pairs.push(("nonce", &nonce_val));
        }
        let sep = if auth_endpoint.contains('?') { '&' } else { '?' };
        let authorize_location = format!("{auth_endpoint}{sep}{}", build_query_string(&q_pairs));

        let safe_next = raw_next.map(|n| sanitize_portal_next_path(&proxy.base_path, n));
        let now = now_unix_secs();
        let oauth_payload = OAuthStatePayload {
            provider_id: provider.id.clone(),
            state: state_val,
            nonce: nonce_val,
            pkce_verifier,
            exp: now.saturating_add(OAUTH_STATE_TTL_SECS),
            invite_hash_hex,
            next: safe_next,
        };

        let mut hdrs = HeaderMap::new();
        auth_mgr.issue_oauth_state(&mut hdrs, proxy, &oauth_payload);
        portal_redirect_with_headers(&authorize_location, hdrs)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_callback(
        &self,
        state: &AppState,
        auth_mgr: &PortalAuthManager,
        req_headers: &HeaderMap,
        method: &Method,
        raw_query: Option<&str>,
        proxy: &ProxyMeta,
        provider_id: &str,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return error_response(
                method,
                StatusCode::METHOD_NOT_ALLOWED,
                false,
                "method not allowed",
            );
        }

        let auth_snap = state.auth.snapshot();
        let Some(provider) = auth_snap.portal_providers.get(provider_id).cloned() else {
            return error_response(method, StatusCode::NOT_FOUND, false, "unknown SSO provider");
        };

        let query = parse_kv_query_or_form(raw_query.unwrap_or(""), false);
        let q_first = |k: &str| query.get(k).and_then(|v| v.first()).map(String::as_str);

        let mut clear_state_hdrs = HeaderMap::new();
        auth_mgr.clear_oauth_state_cookie(&mut clear_state_hdrs, proxy);

        if let Some(err_code) = q_first("error") {
            tracing::warn!(provider = %provider.id, oauth_error = %err_code, "OAuth provider returned error");
            telemetry::record_portal_login(provider.kind.as_str(), "error");
            return render_sso_error_redirect(
                proxy,
                "Identity provider declined authentication.",
                Some(clear_state_hdrs),
            );
        }

        let now = now_unix_secs();
        let Some(oauth_state) = auth_mgr.verify_oauth_state_cookie(req_headers, now) else {
            telemetry::record_portal_login(provider.kind.as_str(), "invalid");
            return render_sso_error_redirect(
                proxy,
                "Authentication session expired or missing. Please try again.",
                Some(clear_state_hdrs),
            );
        };
        if oauth_state.provider_id != provider.id {
            telemetry::record_portal_login(provider.kind.as_str(), "invalid");
            return render_sso_error_redirect(
                proxy,
                "Authentication state mismatch. Please try again.",
                Some(clear_state_hdrs),
            );
        }

        let state_param = q_first("state").unwrap_or("");
        if !constant_time_eq_bytes(state_param.as_bytes(), oauth_state.state.as_bytes()) {
            telemetry::record_portal_login(provider.kind.as_str(), "invalid");
            return render_sso_error_redirect(
                proxy,
                "Authentication state verification failed.",
                Some(clear_state_hdrs),
            );
        }

        let code = q_first("code").unwrap_or("").trim();
        if code.is_empty() {
            telemetry::record_portal_login(provider.kind.as_str(), "invalid");
            return render_sso_error_redirect(
                proxy,
                "Missing authorization code from identity provider.",
                Some(clear_state_hdrs),
            );
        }

        let client_secret = match resolve_provider_secret(&provider.secret_source) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(provider = %provider.id, error = %e, "failed to resolve OAuth client secret");
                return render_sso_error_redirect(
                    proxy,
                    "Identity provider configuration error.",
                    Some(clear_state_hdrs),
                );
            }
        };

        let public_base = effective_public_url(state, req_headers, proxy);
        let redirect_uri = format!(
            "{}/portal/auth/{}/callback",
            public_base.trim_end_matches('/'),
            provider.id
        );

        let verified = match provider.kind {
            PortalProviderKind::Oidc | PortalProviderKind::Google => {
                self.complete_oidc_exchange(
                    &provider,
                    &auth_snap,
                    code,
                    &redirect_uri,
                    &oauth_state.pkce_verifier,
                    &oauth_state.nonce,
                    client_secret.as_deref(),
                    now,
                )
                .await
            }
            PortalProviderKind::Github => {
                self.complete_github_exchange(
                    &provider,
                    code,
                    &redirect_uri,
                    &oauth_state.pkce_verifier,
                    client_secret.as_deref(),
                )
                .await
            }
        };

        let identity = match verified {
            Ok(id) => id,
            Err(reason) => {
                tracing::warn!(
                    provider = %provider.id,
                    kind = provider.kind.as_str(),
                    error = %reason,
                    "SSO callback verification failed"
                );
                telemetry::record_portal_login(provider.kind.as_str(), "invalid");
                return render_sso_error_redirect(
                    proxy,
                    "Sign-in verification with the identity provider failed.",
                    Some(clear_state_hdrs),
                );
            }
        };

        if let Some(ref inv_hash_hex) = oauth_state.invite_hash_hex {
            match invite::redeem_invite_with_sso(state, inv_hash_hex, &identity.pinned_id).await {
                Ok((username, _groups, _can_change_password)) => {
                    telemetry::record_portal_invite("redeemed");
                    telemetry::record_portal_login(provider.kind.as_str(), "ok");
                    let tok = auth_mgr.sign_session(
                        &username,
                        provider.kind.as_str(),
                        &[],
                        Some(&provider.id),
                        now,
                    );
                    auth_mgr.set_session_cookie(&mut clear_state_hdrs, proxy, &tok);
                    PortalFlashStore::set(
                        &mut clear_state_hdrs,
                        proxy,
                        "success",
                        "Invite accepted and account linked.",
                    );
                    return portal_redirect_with_headers(
                        &proxy.prefixed("/portal/"),
                        clear_state_hdrs,
                    );
                }
                Err(invite::InviteRedeemError::Gone) => {
                    telemetry::record_portal_login(provider.kind.as_str(), "invalid");
                    let mut resp = error_response(
                        method,
                        StatusCode::NOT_FOUND,
                        false,
                        "invite not found or expired",
                    );
                    resp.headers_mut().extend(clear_state_hdrs);
                    return resp;
                }
                Err(invite::InviteRedeemError::ReadOnly(msg)) => {
                    telemetry::record_portal_login(provider.kind.as_str(), "denied");
                    let mut resp = error_response(method, StatusCode::FORBIDDEN, false, &msg);
                    resp.headers_mut().extend(clear_state_hdrs);
                    return resp;
                }
                Err(invite::InviteRedeemError::ConflictOrError(msg)) => {
                    tracing::warn!(provider = %provider.id, error = %msg, "SSO invite redemption conflict");
                    telemetry::record_portal_login(provider.kind.as_str(), "denied");
                    return render_sso_error_redirect(
                        proxy,
                        "This identity could not be linked to the invited account.",
                        Some(clear_state_hdrs),
                    );
                }
            }
        }

        // Standard SSO login: match pinned_id first, then allowlist (anti-hijack guard), then OIDC claims.
        match resolve_and_pin_sso_session(state, &auth_snap, &provider, &identity).await {
            Ok(Some((session, claim_groups))) => {
                telemetry::record_portal_login(provider.kind.as_str(), "ok");
                let tok = auth_mgr.sign_session(
                    &session.username,
                    &session.auth_mode,
                    &claim_groups,
                    Some(&provider.id),
                    now,
                );
                auth_mgr.set_session_cookie(&mut clear_state_hdrs, proxy, &tok);
                let next_dest = oauth_state
                    .next
                    .as_deref()
                    .map(|n| sanitize_portal_next_path(&proxy.base_path, n))
                    .unwrap_or_else(|| proxy.prefixed("/portal/"));
                portal_redirect_with_headers(&next_dest, clear_state_hdrs)
            }
            Ok(None) => {
                telemetry::record_portal_login(provider.kind.as_str(), "denied");
                render_sso_error_redirect(
                    proxy,
                    "Your account is not authorized for this portal.",
                    Some(clear_state_hdrs),
                )
            }
            Err(SsoResolveError::ReadOnly(msg)) => {
                telemetry::record_portal_login(provider.kind.as_str(), "denied");
                let mut resp = error_response(method, StatusCode::FORBIDDEN, false, &msg);
                resp.headers_mut().extend(clear_state_hdrs);
                resp
            }
            Err(SsoResolveError::Internal(e)) => {
                tracing::error!(provider = %provider.id, error = %e, "failed persisting SSO pin");
                telemetry::record_portal_login(provider.kind.as_str(), "error");
                render_sso_error_redirect(
                    proxy,
                    "Temporary error completing sign-in. Please try again.",
                    Some(clear_state_hdrs),
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_oidc_exchange(
        &self,
        provider: &CompiledPortalProvider,
        auth_snap: &CompiledAuth,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        expected_nonce: &str,
        client_secret: Option<&str>,
        now_secs: i64,
    ) -> Result<VerifiedExternalIdentity, String> {
        let issuer_base = match provider.kind {
            PortalProviderKind::Oidc => provider
                .issuer
                .as_deref()
                .ok_or_else(|| "missing OIDC issuer".to_string())?
                .trim_end_matches('/'),
            PortalProviderKind::Google => self.google_issuer(),
            PortalProviderKind::Github => return Err("unexpected GitHub kind".into()),
        };

        let discovery = self.get_oidc_discovery(issuer_base).await?;
        let mut form_pairs = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", &provider.client_id),
            ("code_verifier", code_verifier),
        ];
        if let Some(sec) = client_secret {
            form_pairs.push(("client_secret", sec));
        }

        let resp = self
            .http
            .post(&discovery.token_endpoint)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(build_query_string(&form_pairs))
            .send()
            .await
            .map_err(|e| format!("token exchange {}: {e}", discovery.token_endpoint))?;
        if !resp.status().is_success() {
            return Err(format!(
                "token endpoint returned status {}",
                resp.status()
            ));
        }
        let token_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("read token response: {e}"))?;
        let tok: TokenExchangeResponse = serde_json::from_slice(&token_bytes)
            .map_err(|e| format!("parse token response: {e}"))?;
        let id_token = tok
            .id_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "token response missing id_token".to_string())?;

        let claims = self
            .verify_id_token(
                provider,
                &discovery,
                issuer_base,
                id_token,
                expected_nonce,
                now_secs,
            )
            .await?;

        let verified_email = if claims.email_verified == Some(true) {
            claims
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
        } else {
            None
        };

        let pinned_raw = format!("{}:sub:{}", provider.id, claims.sub.trim());
        let pinned_id = normalize_pinned_identity(&pinned_raw)?;

        let mut candidates = BTreeSet::new();
        candidates.insert(pinned_id.clone());
        if let Some(ref email) = verified_email {
            candidates.insert(format!("{}:{email}", provider.id));
        }

        let mut claim_groups = Vec::new();
        if provider.kind == PortalProviderKind::Oidc
            && let Some(ref claim_name) = provider.groups_claim
            && let Some(val) = claims.extra.get(claim_name)
        {
            let mut extracted = BTreeSet::new();
            let mut push_raw = |s: &str| {
                let raw = s.trim();
                let mapped = match provider.group_prefix.as_deref() {
                    Some(pref) if !pref.is_empty() => {
                        let Some(rest) = raw.strip_prefix(pref) else {
                            return;
                        };
                        rest.trim()
                    }
                    _ => raw,
                };
                if auth_snap.groups.contains_key(mapped) {
                    extracted.insert(mapped.to_string());
                }
            };
            match val {
                serde_json::Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            push_raw(s);
                        }
                    }
                }
                serde_json::Value::String(s) => push_raw(s),
                _ => {}
            }
            claim_groups = extracted.into_iter().collect();
        }

        let display_hint = verified_email
            .clone()
            .or_else(|| {
                claims
                    .preferred_username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| format!("{}:{}", provider.id, claims.sub.trim()));

        Ok(VerifiedExternalIdentity {
            pinned_id,
            prov_pin_prefix: format!("{}:sub:", provider.id),
            allowlist_candidates: candidates,
            claim_groups,
            display_hint,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_id_token(
        &self,
        provider: &CompiledPortalProvider,
        discovery: &OidcDiscoveryDoc,
        expected_issuer: &str,
        id_token: &str,
        expected_nonce: &str,
        now_secs: i64,
    ) -> Result<IdTokenClaims, String> {
        let mut parts = id_token.split('.');
        let Some(hdr_b64) = parts.next() else {
            return Err("malformed JWT".into());
        };
        let Some(claims_b64) = parts.next() else {
            return Err("malformed JWT".into());
        };
        let Some(sig_b64) = parts.next() else {
            return Err("malformed JWT".into());
        };
        if parts.next().is_some() || hdr_b64.is_empty() || claims_b64.is_empty() || sig_b64.is_empty() {
            return Err("malformed JWT segment structure".into());
        }

        let hdr_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(hdr_b64)
            .map_err(|e| format!("decode JWT header: {e}"))?;
        let header: JwtHeader =
            serde_json::from_slice(&hdr_bytes).map_err(|e| format!("parse JWT header: {e}"))?;

        if !matches!(
            header.alg.as_str(),
            "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "EdDSA"
        ) {
            return Err(format!("unsupported or disallowed JWT alg {:?}", header.alg));
        }

        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| format!("decode JWT signature: {e}"))?;
        let signing_input = format!("{hdr_b64}.{claims_b64}");

        let keys = self.get_jwks(&discovery.jwks_uri, false).await?;
        if select_jwk(&keys, &header).is_some() {
            verify_jwt_with_matching_jwk(&keys, &header, signing_input.as_bytes(), &sig_bytes)?;
        } else if header.kid.is_some() {
            let refreshed = self.get_jwks(&discovery.jwks_uri, true).await?;
            verify_jwt_with_matching_jwk(&refreshed, &header, signing_input.as_bytes(), &sig_bytes)?;
        } else {
            return Err("no matching JWK found for ID token".into());
        }

        let claims_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(claims_b64)
            .map_err(|e| format!("decode JWT claims: {e}"))?;
        let claims: IdTokenClaims = serde_json::from_slice(&claims_bytes)
            .map_err(|e| format!("parse JWT claims: {e}"))?;

        let token_iss = claims.iss.trim_end_matches('/');
        let iss_ok = match provider.kind {
            PortalProviderKind::Google if self.overrides.google_issuer.is_none() => {
                token_iss == "https://accounts.google.com" || token_iss == "accounts.google.com"
            }
            _ => token_iss == expected_issuer.trim_end_matches('/'),
        };
        if !iss_ok {
            return Err(format!(
                "ID token issuer mismatch: expected {expected_issuer:?}, got {:?}",
                claims.iss
            ));
        }

        match &claims.aud {
            AudClaim::One(a) => {
                if a != &provider.client_id {
                    return Err("ID token aud mismatch".into());
                }
            }
            AudClaim::Many(list) => {
                if !list.iter().any(|a| a == &provider.client_id) {
                    return Err("ID token aud list does not contain client_id".into());
                }
                if list.len() > 1 && claims.azp.as_deref() != Some(provider.client_id.as_str()) {
                    return Err("multi-audience ID token azp mismatch".into());
                }
            }
        }

        if claims.exp.saturating_add(JWT_CLOCK_SKEW_SECS) <= now_secs {
            return Err("ID token expired".into());
        }
        if let Some(nbf) = claims.nbf
            && nbf > now_secs.saturating_add(JWT_CLOCK_SKEW_SECS)
        {
            return Err("ID token not yet valid (nbf)".into());
        }

        let tok_nonce = claims.nonce.as_deref().unwrap_or("");
        if expected_nonce.is_empty()
            || !constant_time_eq_bytes(tok_nonce.as_bytes(), expected_nonce.as_bytes())
        {
            return Err("ID token nonce mismatch".into());
        }

        if claims.sub.trim().is_empty() {
            return Err("ID token missing sub".into());
        }

        Ok(claims)
    }

    async fn complete_github_exchange(
        &self,
        provider: &CompiledPortalProvider,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        client_secret: Option<&str>,
    ) -> Result<VerifiedExternalIdentity, String> {
        let mut form_pairs = vec![
            ("client_id", provider.client_id.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", code_verifier),
        ];
        if let Some(sec) = client_secret {
            form_pairs.push(("client_secret", sec));
        }

        let tok_resp = self
            .http
            .post(self.github_token_url())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(build_query_string(&form_pairs))
            .send()
            .await
            .map_err(|e| format!("GitHub token exchange: {e}"))?;
        if !tok_resp.status().is_success() {
            return Err(format!(
                "GitHub token endpoint returned status {}",
                tok_resp.status()
            ));
        }
        let tok_bytes = tok_resp
            .bytes()
            .await
            .map_err(|e| format!("read GitHub token response: {e}"))?;
        let tok: TokenExchangeResponse = serde_json::from_slice(&tok_bytes)
            .map_err(|e| format!("parse GitHub token response: {e}"))?;
        let access_token = tok
            .access_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "GitHub token response missing access_token".to_string())?;

        let api_base = self.github_api_base();
        let auth_hdr = format!("Bearer {access_token}");

        let user_resp = self
            .http
            .get(format!("{api_base}/user"))
            .header(AUTHORIZATION, &auth_hdr)
            .header(USER_AGENT, "megarest")
            .header(ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| format!("GitHub /user request: {e}"))?;
        if !user_resp.status().is_success() {
            return Err(format!("GitHub /user returned status {}", user_resp.status()));
        }
        let user_bytes = user_resp
            .bytes()
            .await
            .map_err(|e| format!("read GitHub /user: {e}"))?;
        let gh_user: GitHubUser =
            serde_json::from_slice(&user_bytes).map_err(|e| format!("parse GitHub /user: {e}"))?;
        if gh_user.id == 0 || gh_user.login.trim().is_empty() {
            return Err("GitHub /user missing valid id or login".into());
        }

        let emails_resp = self
            .http
            .get(format!("{api_base}/user/emails"))
            .header(AUTHORIZATION, &auth_hdr)
            .header(USER_AGENT, "megarest")
            .header(ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| format!("GitHub /user/emails request: {e}"))?;
        let verified_emails = if emails_resp.status().is_success() {
            let em_bytes = emails_resp
                .bytes()
                .await
                .map_err(|e| format!("read GitHub /user/emails: {e}"))?;
            let list: Vec<GitHubEmail> = serde_json::from_slice(&em_bytes)
                .map_err(|e| format!("parse GitHub /user/emails: {e}"))?;
            list.into_iter()
                .filter(|e| e.verified && !e.email.trim().is_empty())
                .map(|e| e.email.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let pinned_raw = format!("{}:id:{}", provider.id, gh_user.id);
        let pinned_id = normalize_pinned_identity(&pinned_raw)?;

        let mut candidates = BTreeSet::new();
        candidates.insert(pinned_id.clone());
        candidates.insert(format!(
            "{}:{}",
            provider.id,
            gh_user.login.trim().to_ascii_lowercase()
        ));
        for email in &verified_emails {
            candidates.insert(format!("{}:{email}", provider.id));
        }

        Ok(VerifiedExternalIdentity {
            pinned_id,
            prov_pin_prefix: format!("{}:id:", provider.id),
            allowlist_candidates: candidates,
            claim_groups: Vec::new(),
            display_hint: format!("{}:{}", provider.id, gh_user.login.trim()),
        })
    }
}

struct VerifiedExternalIdentity {
    pinned_id: String,
    prov_pin_prefix: String,
    allowlist_candidates: BTreeSet<String>,
    claim_groups: Vec<String>,
    display_hint: String,
}

enum SsoResolveError {
    ReadOnly(String),
    Internal(String),
}

async fn resolve_and_pin_sso_session(
    state: &AppState,
    auth_snap: &CompiledAuth,
    provider: &CompiledPortalProvider,
    identity: &VerifiedExternalIdentity,
) -> Result<Option<(PortalSession, Vec<String>)>, SsoResolveError> {
    // 1. Exact immutable pinned identity lookup first.
    for pu in auth_snap.portal_users.values() {
        if pu.pinned_identities.iter().any(|p| p == &identity.pinned_id) {
            let eff_groups = merge_effective_groups(auth_snap, &pu.groups, &identity.claim_groups);
            if eff_groups.is_empty() {
                return Ok(None);
            }
            return Ok(Some((
                PortalSession {
                    username: pu.username.clone(),
                    canonical_username: pu.canonical_username.clone(),
                    auth_mode: provider.kind.as_str().to_string(),
                    groups: eff_groups,
                    can_change_password: pu.password_hash.is_some(),
                    is_proxy_auth: false,
                },
                identity.claim_groups.clone(),
            )));
        }
    }

    // 2. Allowlist lookup on `identities`, strictly skipping any account that ALREADY holds a
    //    different immutable pin for the same provider prefix (anti-hijack across handle renames).
    let matched_canonical = auth_snap
        .portal_users
        .values()
        .find(|pu| {
            !pu.pinned_identities
                .iter()
                .any(|p| p.starts_with(&identity.prov_pin_prefix))
                && pu
                    .identities
                    .iter()
                    .any(|id| identity.allowlist_candidates.contains(id))
        })
        .map(|pu| pu.canonical_username.clone());

    if let Some(target_canonical) = matched_canonical {
        let pinned_clone = identity.pinned_id.clone();
        let prefix_clone = identity.prov_pin_prefix.clone();
        let target_clone = target_canonical.clone();

        let write_res = state
            .config_store()
            .update_auth_config(4, move |doc| {
                // Ensure no other user owns this exact pin concurrently.
                if doc.portal_users.iter().any(|u| {
                    normalize_portal_username(&u.username).ok().as_deref() != Some(&target_clone)
                        && u.pinned_identities.iter().any(|p| p == &pinned_clone)
                }) {
                    return Err(ConfigStoreError::Validation(
                        "pinned identity is already bound to another user".to_string(),
                    ));
                }
                let Some(entry) = doc.portal_users.iter_mut().find(|u| {
                    normalize_portal_username(&u.username).ok().as_deref() == Some(&target_clone)
                }) else {
                    return Err(ConfigStoreError::NotFound(format!(
                        "portal user {target_clone:?} removed"
                    )));
                };
                if entry.pinned_identities.iter().any(|p| p == &pinned_clone) {
                    return Ok(());
                }
                if entry
                    .pinned_identities
                    .iter()
                    .any(|p| p.starts_with(&prefix_clone))
                {
                    return Err(ConfigStoreError::Validation(
                        "account already pinned to another subject on this provider".to_string(),
                    ));
                }
                entry.pinned_identities.push(pinned_clone.clone());
                entry.pinned_identities.sort();
                entry.pinned_identities.dedup();
                Ok(())
            })
            .await;

        match write_res {
            Ok(_) => {
                let fresh = state.auth.snapshot();
                if let Some(pu) = fresh.portal_users.get(&target_canonical) {
                    let eff_groups =
                        merge_effective_groups(&fresh, &pu.groups, &identity.claim_groups);
                    if !eff_groups.is_empty() {
                        return Ok(Some((
                            PortalSession {
                                username: pu.username.clone(),
                                canonical_username: pu.canonical_username.clone(),
                                auth_mode: provider.kind.as_str().to_string(),
                                groups: eff_groups,
                                can_change_password: pu.password_hash.is_some(),
                                is_proxy_auth: false,
                            },
                            identity.claim_groups.clone(),
                        )));
                    }
                }
                return Ok(None);
            }
            Err(ConfigStoreError::NotFound(_) | ConfigStoreError::Validation(_)) => {
                return Ok(None);
            }
            Err(err @ ConfigStoreError::ReadOnly(_)) => {
                return Err(SsoResolveError::ReadOnly(err.to_string()));
            }
            Err(e) => return Err(SsoResolveError::Internal(e.to_string())),
        }
    }

    // 3. Private OIDC `groups_claim` access without an explicit `[[portal_users]]` entry.
    if provider.kind == PortalProviderKind::Oidc && !identity.claim_groups.is_empty() {
        let canonical = normalize_portal_username(&identity.display_hint)
            .unwrap_or_else(|_| "oidc-user".to_string());
        return Ok(Some((
            PortalSession {
                username: canonical.clone(),
                canonical_username: canonical,
                auth_mode: "oidc".to_string(),
                groups: identity.claim_groups.clone(),
                can_change_password: false,
                is_proxy_auth: false,
            },
            identity.claim_groups.clone(),
        )));
    }

    // Default-deny for unrecognized Google/GitHub identities or empty claim groups.
    Ok(None)
}

fn merge_effective_groups(
    auth_snap: &CompiledAuth,
    user_groups: &[String],
    claim_groups: &[String],
) -> Vec<String> {
    let mut set = BTreeSet::new();
    for g in user_groups.iter().chain(claim_groups.iter()) {
        if auth_snap.groups.contains_key(g.as_str()) {
            set.insert(g.clone());
        }
    }
    set.into_iter().collect()
}

fn render_sso_error_redirect(
    proxy: &ProxyMeta,
    msg: &str,
    extra_hdrs: Option<HeaderMap>,
) -> Response<MegaBody> {
    let mut hdrs = extra_hdrs.unwrap_or_default();
    PortalFlashStore::set(&mut hdrs, proxy, "danger", msg);
    portal_redirect_with_headers(&proxy.prefixed("/portal/login"), hdrs)
}

fn resolve_provider_secret(src: &PortalSecretSource) -> Result<Option<String>, String> {
    match src {
        PortalSecretSource::None => Ok(None),
        PortalSecretSource::Inline(s) => Ok(Some(s.clone())),
        PortalSecretSource::File(p) => {
            let p_str = p
                .to_str()
                .ok_or_else(|| format!("non-UTF8 client_secret_file path {}", p.display()))?;
            let sec = read_secret_file(p_str)?;
            if sec.is_empty() {
                return Err(format!("client_secret_file {} is empty", p.display()));
            }
            Ok(Some(sec))
        }
        PortalSecretSource::Env(name) => {
            let val = std::env::var(name)
                .map_err(|_| format!("environment variable {name} is not set"))?;
            let trimmed = val.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(format!("environment variable {name} is empty"));
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

fn jwk_matches_header(k: &JwkKey, header: &JwtHeader) -> bool {
    if let Some(ref use_val) = k.key_use
        && use_val != "sig"
    {
        return false;
    }
    if let Some(ref k_alg) = k.alg
        && k_alg != &header.alg
    {
        return false;
    }
    if let Some(ref h_kid) = header.kid
        && k.kid.as_deref() != Some(h_kid.as_str())
    {
        return false;
    }
    match header.alg.as_str() {
        "RS256" | "RS384" | "RS512" => k.kty == "RSA",
        "ES256" => k.kty == "EC" && k.crv.as_deref() == Some("P-256"),
        "ES384" => k.kty == "EC" && k.crv.as_deref() == Some("P-384"),
        "EdDSA" => k.kty == "OKP" && k.crv.as_deref() == Some("Ed25519"),
        _ => false,
    }
}

fn select_jwk<'a>(keys: &'a [JwkKey], header: &JwtHeader) -> Option<&'a JwkKey> {
    keys.iter().find(|k| jwk_matches_header(k, header))
}

fn verify_jwt_with_matching_jwk(
    keys: &[JwkKey],
    header: &JwtHeader,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    let mut last_err = None;
    let mut tried = 0usize;
    for jwk in keys.iter().filter(|k| jwk_matches_header(k, header)) {
        tried += 1;
        match verify_jwt_single_jwk(jwk, &header.alg, signing_input, sig_bytes) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    if tried == 0 {
        return Err("no matching JWK found for ID token".into());
    }
    Err(last_err.unwrap_or_else(|| "JWT signature verification failed".into()))
}

fn strip_leading_zeros(mut bytes: &[u8]) -> Result<&[u8], String> {
    while let Some((&0, rest)) = bytes.split_first() {
        bytes = rest;
    }
    if bytes.is_empty() {
        return Err("RSA JWK component cannot be zero".into());
    }
    Ok(bytes)
}

fn pad_ec_coord(raw: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let stripped = match raw.iter().position(|&b| b != 0) {
        Some(idx) => &raw[idx..],
        None => &[],
    };
    if stripped.len() > expected_len {
        return Err("EC JWK coordinate exceeds curve size".into());
    }
    let mut out = vec![0u8; expected_len];
    let offset = expected_len - stripped.len();
    out[offset..].copy_from_slice(stripped);
    Ok(out)
}

fn verify_jwt_single_jwk(
    jwk: &JwkKey,
    alg: &str,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    match alg {
        "RS256" | "RS384" | "RS512" => {
            let n_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwk.n.as_deref().ok_or("RSA JWK missing n")?)
                .map_err(|e| format!("decode JWK n: {e}"))?;
            let e_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwk.e.as_deref().ok_or("RSA JWK missing e")?)
                .map_err(|e| format!("decode JWK e: {e}"))?;
            let rsa_comp = RsaPublicKeyComponents {
                n: strip_leading_zeros(&n_raw)?,
                e: strip_leading_zeros(&e_raw)?,
            };
            let params = match alg {
                "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                _ => &RSA_PKCS1_2048_8192_SHA512,
            };
            rsa_comp
                .verify(params, signing_input, sig_bytes)
                .map_err(|_| "RSA JWT signature verification failed".to_string())
        }
        "ES256" | "ES384" => {
            let coord_len = if alg == "ES256" { 32 } else { 48 };
            let x_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwk.x.as_deref().ok_or("EC JWK missing x")?)
                .map_err(|e| format!("decode JWK x: {e}"))?;
            let y_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwk.y.as_deref().ok_or("EC JWK missing y")?)
                .map_err(|e| format!("decode JWK y: {e}"))?;
            let mut sec1 = Vec::with_capacity(1 + coord_len * 2);
            sec1.push(0x04);
            sec1.extend_from_slice(&pad_ec_coord(&x_raw, coord_len)?);
            sec1.extend_from_slice(&pad_ec_coord(&y_raw, coord_len)?);
            let verify_alg = if alg == "ES256" {
                &ECDSA_P256_SHA256_FIXED
            } else {
                &ECDSA_P384_SHA384_FIXED
            };
            UnparsedPublicKey::new(verify_alg, &sec1)
                .verify(signing_input, sig_bytes)
                .map_err(|_| "ECDSA JWT signature verification failed".to_string())
        }
        "EdDSA" => {
            let x_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwk.x.as_deref().ok_or("OKP JWK missing x")?)
                .map_err(|e| format!("decode JWK x: {e}"))?;
            UnparsedPublicKey::new(&ED25519, &x_raw)
                .verify(signing_input, sig_bytes)
                .map_err(|_| "EdDSA JWT signature verification failed".to_string())
        }
        other => Err(format!("unsupported alg {other:?}")),
    }
}
