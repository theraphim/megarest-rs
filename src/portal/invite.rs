//! Single-use expiring friend invite links (`/portal/invite/{token}`):
//! constant-time SHA-256 lookup, `Referrer-Policy: no-referrer`, and atomic `ConfigStore` CAS
//! redemption with password or OAuth2/OIDC SSO binding.

use std::collections::BTreeSet;
use std::sync::Arc;

use askama::Template;
use bytes::Bytes;
use http::header::REFERRER_POLICY;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use sha2::{Digest, Sha256};

use crate::auth::{
    CompiledAuth, CompiledPortalInvite, PortalUserConfig, normalize_pinned_identity,
    normalize_portal_username,
};
use crate::cli::hash::{DEFAULT_BCRYPT_COST, hash_password_str};
use crate::config_store::ConfigStoreError;
use crate::http::handlers::{AppState, MegaBody};
use crate::storage::unix_now_secs;
use crate::telemetry;
use crate::ui::assets::static_url;
use crate::ui::auth::now_unix_secs;
use crate::ui::handlers::fmt_unix_or_dash;
use crate::ui::proxy::ProxyMeta;

use super::auth::{
    PortalAuthManager, PortalFlashStore, constant_time_eq_bytes, parse_kv_query_or_form,
};
use super::handlers::{
    PortalProviderButtonView, apply_portal_security_headers, error_response,
    portal_redirect_with_headers, render_portal_template,
};
use super::oauth::OAuthClient;

const MIN_PORTAL_PASSWORD_LEN: usize = 8;

pub enum InviteRedeemError {
    Gone,
    ReadOnly(String),
    ConflictOrError(String),
}

#[derive(Template)]
#[template(path = "portal_invite.html")]
struct PortalInviteTemplate {
    bootstrap_css_url: String,
    bootstrap_js_url: String,
    app_css_url: String,
    app_js_url: String,
    username: String,
    groups_joined: String,
    expires_rfc3339: String,
    post_action: String,
    sso_action: String,
    providers: Vec<PortalProviderButtonView>,
    error: Option<String>,
}

fn attach_no_referrer(resp: &mut Response<MegaBody>) {
    apply_portal_security_headers(resp);
    resp.headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
}

fn find_valid_invite(
    auth_snap: &CompiledAuth,
    raw_token: &str,
    now_unix: u64,
) -> Option<(CompiledPortalInvite, [u8; 32], bool)> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
    let mut found: Option<CompiledPortalInvite> = None;
    for inv in &auth_snap.portal_invites {
        if constant_time_eq_bytes(&inv.token_hash, &digest) {
            found = Some(inv.clone());
        }
    }
    let inv = found?;
    let expired = now_unix >= inv.expires_unix;
    Some((inv, digest, expired))
}

fn portal_providers_view(auth_snap: &CompiledAuth) -> Vec<PortalProviderButtonView> {
    auth_snap
        .portal_providers
        .values()
        .map(|p| PortalProviderButtonView {
            id: p.id.clone(),
            display_name: p.display_name.clone(),
            start_url: String::new(),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_invite_request(
    state: &Arc<AppState>,
    auth_mgr: &PortalAuthManager,
    oauth: &OAuthClient,
    req: &Request<Bytes>,
    method: &Method,
    proxy: &ProxyMeta,
    raw_token: &str,
    sub_action: Option<&str>,
) -> Response<MegaBody> {
    let auth_snap = state.auth.snapshot();
    let now_u64 = unix_now_secs();
    let Some((inv, hash_bytes, expired)) = find_valid_invite(&auth_snap, raw_token, now_u64) else {
        telemetry::record_portal_invite("invalid");
        let mut resp = error_response(method, StatusCode::NOT_FOUND, false, "invite not found");
        attach_no_referrer(&mut resp);
        return resp;
    };
    if expired {
        telemetry::record_portal_invite("expired");
        let mut resp = error_response(method, StatusCode::NOT_FOUND, false, "invite expired");
        attach_no_referrer(&mut resp);
        return resp;
    }

    let hash_hex = hex::encode(hash_bytes);

    if sub_action == Some("sso") {
        if *method != Method::POST {
            let mut resp = super::handlers::method_not_allowed("POST");
            attach_no_referrer(&mut resp);
            return resp;
        }
        let body_str = std::str::from_utf8(req.body()).unwrap_or("");
        let form = parse_kv_query_or_form(body_str, true);
        let provider_id = form
            .get("provider_id")
            .and_then(|v| v.first())
            .map(|s| s.trim())
            .unwrap_or("");
        if !auth_snap.portal_providers.contains_key(provider_id) {
            let mut resp = error_response(
                method,
                StatusCode::BAD_REQUEST,
                false,
                "unknown SSO provider",
            );
            attach_no_referrer(&mut resp);
            return resp;
        }
        let mut resp = oauth
            .start_flow(
                state,
                auth_mgr,
                req.headers(),
                method,
                proxy,
                provider_id,
                Some(hash_hex),
                None,
            )
            .await;
        attach_no_referrer(&mut resp);
        return resp;
    }

    if sub_action.is_some() {
        let mut resp = error_response(method, StatusCode::NOT_FOUND, false, "not found");
        attach_no_referrer(&mut resp);
        return resp;
    }

    let render_page = |status: StatusCode, err: Option<String>| -> Response<MegaBody> {
        let mut resp = render_portal_template(
            method,
            status,
            PortalInviteTemplate {
                bootstrap_css_url: static_url(&proxy.base_path, "vendor/bootstrap.min.css"),
                bootstrap_js_url: static_url(&proxy.base_path, "vendor/bootstrap.bundle.min.js"),
                app_css_url: static_url(&proxy.base_path, "app.css"),
                app_js_url: static_url(&proxy.base_path, "app.js"),
                username: inv.username.clone(),
                groups_joined: inv.groups.join(", "),
                expires_rfc3339: fmt_unix_or_dash(inv.expires_unix),
                post_action: proxy.prefixed(&format!("/portal/invite/{}", raw_token.trim())),
                sso_action: proxy.prefixed(&format!("/portal/invite/{}/sso", raw_token.trim())),
                providers: portal_providers_view(&auth_snap),
                error: err,
            },
        );
        attach_no_referrer(&mut resp);
        resp
    };

    if *method == Method::GET || *method == Method::HEAD {
        return render_page(StatusCode::OK, None);
    }

    if *method != Method::POST {
        let mut resp = super::handlers::method_not_allowed("GET, HEAD, POST");
        attach_no_referrer(&mut resp);
        return resp;
    }

    let body_str = std::str::from_utf8(req.body()).unwrap_or("");
    let form = parse_kv_query_or_form(body_str, true);
    let pass = form
        .get("password")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let pass_confirm = form
        .get("password_confirm")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");

    if pass.len() < MIN_PORTAL_PASSWORD_LEN {
        return render_page(
            StatusCode::BAD_REQUEST,
            Some(format!(
                "Password must be at least {MIN_PORTAL_PASSWORD_LEN} characters long."
            )),
        );
    }
    if pass != pass_confirm {
        return render_page(
            StatusCode::BAD_REQUEST,
            Some("Passwords do not match.".to_string()),
        );
    }

    let cost = if cfg!(test) { 4 } else { DEFAULT_BCRYPT_COST };
    let pass_owned = pass.to_string();
    let hash_res = tokio::task::spawn_blocking(move || hash_password_str(&pass_owned, cost)).await;
    let pw_hash = match hash_res {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return render_page(StatusCode::BAD_REQUEST, Some(e)),
        Err(e) => {
            return render_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(format!("password hashing failed: {e}")),
            );
        }
    };

    let hash_hex_c = hash_hex.clone();
    let hash_bytes_c = hash_bytes;
    let pw_hash_c = pw_hash.clone();
    let redeemed_username = Arc::new(parking_lot::Mutex::new(String::new()));
    let redeemed_user_out = Arc::clone(&redeemed_username);

    let res = state
        .config_store()
        .update_auth_config(4, move |doc| {
            let now_inner = unix_now_secs();
            let pos = doc.portal_invites.iter().position(|entry| {
                hex::decode(entry.token_hash.trim())
                    .ok()
                    .filter(|b| b.len() == 32)
                    .is_some_and(|b| constant_time_eq_bytes(&b, &hash_bytes_c))
                    || entry.token_hash.eq_ignore_ascii_case(&hash_hex_c)
            });
            let Some(idx) = pos else {
                return Err(ConfigStoreError::NotFound("invite already redeemed".into()));
            };
            let inv_entry = doc.portal_invites.remove(idx);
            if now_inner >= inv_entry.expires_unix {
                return Err(ConfigStoreError::NotFound("invite expired".into()));
            }
            let valid_groups: Vec<String> = inv_entry
                .groups
                .iter()
                .filter(|g| doc.groups.contains_key(g.as_str()))
                .cloned()
                .collect();
            let canon = normalize_portal_username(&inv_entry.username)
                .map_err(ConfigStoreError::Validation)?;
            upsert_portal_user_password(&mut doc.portal_users, &canon, &valid_groups, &pw_hash_c)?;
            *redeemed_user_out.lock() = canon;
            Ok(())
        })
        .await;

    match res {
        Ok(_) => {
            let final_user = redeemed_username.lock().clone();
            telemetry::record_portal_invite("redeemed");
            telemetry::record_portal_login("password", "ok");
            let tok = auth_mgr.sign_session(&final_user, "password", &[], None, now_unix_secs());
            let mut hdrs = HeaderMap::new();
            auth_mgr.set_session_cookie(&mut hdrs, proxy, &tok);
            PortalFlashStore::set(
                &mut hdrs,
                proxy,
                "success",
                "Account activated. Welcome to the backup portal.",
            );
            let mut resp = portal_redirect_with_headers(&proxy.prefixed("/portal/"), hdrs);
            attach_no_referrer(&mut resp);
            resp
        }
        Err(ConfigStoreError::NotFound(_)) => {
            telemetry::record_portal_invite("invalid");
            let mut resp =
                error_response(method, StatusCode::NOT_FOUND, false, "invite not found");
            attach_no_referrer(&mut resp);
            resp
        }
        Err(err @ ConfigStoreError::ReadOnly(_)) => {
            let mut resp = error_response(method, StatusCode::FORBIDDEN, false, &err.to_string());
            attach_no_referrer(&mut resp);
            resp
        }
        Err(e) => {
            let mut resp = error_response(
                method,
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                &e.to_string(),
            );
            attach_no_referrer(&mut resp);
            resp
        }
    }
}

pub async fn redeem_invite_with_sso(
    state: &AppState,
    invite_hash_hex: &str,
    pinned_id: &str,
) -> Result<(String, Vec<String>, bool), InviteRedeemError> {
    let hash_bytes = hex::decode(invite_hash_hex).map_err(|_| InviteRedeemError::Gone)?;
    if hash_bytes.len() != 32 {
        return Err(InviteRedeemError::Gone);
    }
    let pinned_norm =
        normalize_pinned_identity(pinned_id).map_err(InviteRedeemError::ConflictOrError)?;

    let out_user = Arc::new(parking_lot::Mutex::new((String::new(), Vec::new(), false)));
    let out_c = Arc::clone(&out_user);
    let pinned_c = pinned_norm.clone();
    let hash_bytes_c = hash_bytes.clone();

    let res = state
        .config_store()
        .update_auth_config(4, move |doc| {
            let now_inner = unix_now_secs();
            let pos = doc.portal_invites.iter().position(|entry| {
                hex::decode(entry.token_hash.trim())
                    .ok()
                    .filter(|b| b.len() == 32)
                    .is_some_and(|b| constant_time_eq_bytes(&b, &hash_bytes_c))
            });
            let Some(idx) = pos else {
                return Err(ConfigStoreError::NotFound("invite already redeemed".into()));
            };
            let inv_entry = doc.portal_invites.remove(idx);
            if now_inner >= inv_entry.expires_unix {
                return Err(ConfigStoreError::NotFound("invite expired".into()));
            }
            let canon = normalize_portal_username(&inv_entry.username)
                .map_err(ConfigStoreError::Validation)?;
            if doc.portal_users.iter().any(|u| {
                normalize_portal_username(&u.username).ok().as_deref() != Some(&canon)
                    && u.pinned_identities.iter().any(|p| p == &pinned_c)
            }) {
                return Err(ConfigStoreError::Validation(
                    "this external identity is already linked to a different user".into(),
                ));
            }
            let valid_groups: Vec<String> = inv_entry
                .groups
                .iter()
                .filter(|g| doc.groups.contains_key(g.as_str()))
                .cloned()
                .collect();
            let (eff_groups, has_pw) =
                upsert_portal_user_sso(&mut doc.portal_users, &canon, &valid_groups, &pinned_c)?;
            *out_c.lock() = (canon, eff_groups, has_pw);
            Ok(())
        })
        .await;

    match res {
        Ok(_) => {
            let guard = out_user.lock();
            Ok((guard.0.clone(), guard.1.clone(), guard.2))
        }
        Err(ConfigStoreError::NotFound(_)) => Err(InviteRedeemError::Gone),
        Err(err @ ConfigStoreError::ReadOnly(_)) => {
            Err(InviteRedeemError::ReadOnly(err.to_string()))
        }
        Err(e) => Err(InviteRedeemError::ConflictOrError(e.to_string())),
    }
}

fn merge_group_vec(existing: &[String], added: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for g in existing.iter().chain(added.iter()) {
        set.insert(g.clone());
    }
    set.into_iter().collect()
}

fn upsert_portal_user_password(
    users: &mut Vec<PortalUserConfig>,
    canon: &str,
    groups: &[String],
    pw_hash: &str,
) -> Result<(), ConfigStoreError> {
    if let Some(u) = users
        .iter_mut()
        .find(|u| normalize_portal_username(&u.username).ok().as_deref() == Some(canon))
    {
        u.username = canon.to_string();
        u.groups = merge_group_vec(&u.groups, groups);
        u.password_hash = Some(pw_hash.to_string());
    } else {
        users.push(PortalUserConfig {
            username: canon.to_string(),
            password_hash: Some(pw_hash.to_string()),
            groups: merge_group_vec(&[], groups),
            identities: Vec::new(),
            pinned_identities: Vec::new(),
        });
    }
    users.sort_by(|a, b| a.username.cmp(&b.username));
    Ok(())
}

fn upsert_portal_user_sso(
    users: &mut Vec<PortalUserConfig>,
    canon: &str,
    groups: &[String],
    pinned_id: &str,
) -> Result<(Vec<String>, bool), ConfigStoreError> {
    let (eff_groups, has_pw) = if let Some(u) = users
        .iter_mut()
        .find(|u| normalize_portal_username(&u.username).ok().as_deref() == Some(canon))
    {
        u.username = canon.to_string();
        u.groups = merge_group_vec(&u.groups, groups);
        if !u.pinned_identities.iter().any(|p| p == pinned_id) {
            u.pinned_identities.push(pinned_id.to_string());
            u.pinned_identities.sort();
            u.pinned_identities.dedup();
        }
        (u.groups.clone(), u.password_hash.is_some())
    } else {
        let g = merge_group_vec(&[], groups);
        users.push(PortalUserConfig {
            username: canon.to_string(),
            password_hash: None,
            groups: g.clone(),
            identities: Vec::new(),
            pinned_identities: vec![pinned_id.to_string()],
        });
        (g, false)
    };
    users.sort_by(|a, b| a.username.cmp(&b.username));
    Ok((eff_groups, has_pw))
}
