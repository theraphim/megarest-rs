//! Tenant / Friend Self-Service Web Portal (`/portal/`).
//!
//! Strictly isolated from Admin UI sessions (`megarest_portal_session` with domain-separated
//! signing key) and storage credentials (`/backup/` and `/t/`). Supports built-in bcrypt logins,
//! trusted reverse-proxy forward-auth headers, multi-provider OAuth2/OIDC PKCE (Google, GitHub,
//! private OIDC), single-use expiring friend invite links (`/portal/invite/<secret>`), and
//! strictly tenant-scoped group dashboards, capability tokens, group Basic Auth users, soft-delete
//! & trash restore, and read-only `bcachefs` snapshot `FICLONE` restore.

pub mod auth;
pub mod handlers;
pub mod invite;
pub mod oauth;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use tokio::sync::Notify;

use crate::config::Config;
use crate::config_store::ConfigStore;
use crate::http::handlers::{AppState, UiBoxFuture, UiRouter};
use crate::http::telemetry::{ListenerPolicy, PeerInfo};
use crate::ui::sse::SseTimings;

pub use auth::{
    PORTAL_FLASH_COOKIE_NAME, PORTAL_OAUTH_STATE_COOKIE_NAME, PORTAL_SESSION_COOKIE_NAME,
    PortalAuthManager, PortalFlashStore, PortalLoginOutcome, PortalSession, PortalSessionCheck,
};
pub use oauth::OAuthEndpointOverrides;

use handlers::PortalHandlerRef;
use oauth::OAuthClient;

/// Initializes the standalone Portal handler and derives its domain-separated session signing key.
pub async fn setup_portal(
    cfg: &Config,
    config_store: &Arc<ConfigStore>,
) -> Result<Arc<PortalHandler>, String> {
    let raw_secret = match &cfg.portal.session_secret {
        Some(s) if !s.is_empty() => Some(s.clone()),
        _ => match &cfg.ui.session_secret {
            Some(s) if !s.is_empty() => Some(s.clone()),
            _ => config_store
                .ensure_shared_ui_session_secret()
                .await
                .map_err(|e| format!("shared portal session secret setup failed: {e}"))?,
        },
    };

    tracing::info!(
        portal_on_main = cfg.portal.enabled,
        dedicated_http = cfg.portal.listen_http.len(),
        dedicated_unix = cfg.portal.listen_unix.len(),
        proxy_auth = cfg.portal.proxy_auth_enabled,
        "initialized User Portal router"
    );

    Ok(Arc::new(PortalHandler::new(
        raw_secret.as_deref(),
        cfg.portal.session_ttl,
    )))
}

pub struct PortalHandler {
    auth: Arc<PortalAuthManager>,
    oauth: Arc<OAuthClient>,
    portal_notify: Arc<Notify>,
    sse_timings: SseTimings,
}

impl PortalHandler {
    pub fn new(session_secret: Option<&[u8]>, session_ttl: Duration) -> Self {
        Self {
            auth: Arc::new(PortalAuthManager::new(session_secret, session_ttl)),
            oauth: Arc::new(OAuthClient::new(OAuthEndpointOverrides::default())),
            portal_notify: Arc::new(Notify::new()),
            sse_timings: SseTimings::default(),
        }
    }

    pub fn with_oauth_overrides(mut self, overrides: OAuthEndpointOverrides) -> Self {
        self.oauth = Arc::new(OAuthClient::new(overrides));
        self
    }

    pub fn with_sse_timings(mut self, sse_timings: SseTimings) -> Self {
        self.sse_timings = sse_timings;
        self
    }

    pub fn auth_manager(&self) -> &Arc<PortalAuthManager> {
        &self.auth
    }
}

impl UiRouter for PortalHandler {
    fn handle(
        &self,
        state: Arc<AppState>,
        req: Request<Bytes>,
        peer: PeerInfo,
        policy: ListenerPolicy,
        req_id: String,
    ) -> UiBoxFuture<'static> {
        let handler = Arc::new(PortalHandlerRef {
            auth: Arc::clone(&self.auth),
            oauth: Arc::clone(&self.oauth),
            portal_notify: Arc::clone(&self.portal_notify),
            sse_timings: self.sse_timings,
        });
        Box::pin(async move { handler.dispatch(state, req, peer, policy, req_id).await })
    }
}
