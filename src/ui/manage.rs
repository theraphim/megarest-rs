//! Admin UI management handlers for groups, users, capability tokens (`mr1_...`),
//! portal users/invites/providers, UI operators, and `bcachefs` group snapshots.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use serde::Serialize;

use crate::auth::{
    AuthConfigFile, BackendKind, CapabilityTokenConfig, CompiledGroup, EffectiveBackend,
    GroupConfig, GroupLocalRole, MAX_PORTAL_INVITE_TTL, PortalInviteConfig, PortalProviderConfig,
    PortalProviderKind, PortalSecretSource, PortalUserConfig, UserConfig,
    generate_capability_token, generate_portal_invite_secret, normalize_pinned_identity,
    normalize_portal_identity, normalize_portal_username, validate_portal_provider_id,
};
use crate::cli::hash::{DEFAULT_BCRYPT_COST, hash_password_str};
use crate::config::{
    parse_bytes, parse_duration, parse_snapshot_retention_spec, validate_pack_target_size,
};
use crate::config_store::{ConfigStoreError, ConfigTarget, ConfigWriteResult};
use crate::http::handlers::{AppState, MegaBody};
use crate::storage::bcachefs::GroupSnapshotStatus;
use crate::storage::{StorageError, unix_now_secs, validate_repo_or_group_name};
use crate::telemetry;
use crate::ui::users::{UiUserFileEntry, normalize_username};

use super::auth::{SessionUser, encode_query_value};
use super::flash::FlashStore;
use super::handlers::{
    UiHandlerRef, error_response, fmt_unix_or_dash, form_confirm, form_first, human_bytes,
    json_response, method_not_allowed, parse_form_urlencoded, redirect_see_other,
};
use super::proxy::ProxyMeta;

pub const CONFIRM_CLEAR_PINS: &str = "CLEAR";

fn ui_bcrypt_cost() -> u32 {
    if cfg!(test) { 4 } else { DEFAULT_BCRYPT_COST }
}

fn parse_form_bool(form: &std::collections::HashMap<String, Vec<String>>, key: &str) -> bool {
    matches!(
        form_first(form, key).map(|s| s.trim().to_ascii_lowercase()).as_deref(),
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
        return Err("token/invite id must be 1..=64 non-empty characters".into());
    }
    if trimmed.chars().any(|c| c.is_ascii_control() || c.is_whitespace() || c == '/') {
        return Err("token/invite id cannot contain whitespace, '/', or control characters".into());
    }
    Ok(trimmed.to_string())
}

fn flash_from_write_result(base_msg: &str, res: &ConfigWriteResult) -> (&'static str, String) {
    if let Some(ref err) = res.peer_push_error {
        (
            "warning",
            format!(
                "{base_msg} (saved config v{}; peer sync deferred: {err})",
                res.snapshot.meta.version
            ),
        )
    } else if res.peer_pushed {
        (
            "success",
            format!(
                "{base_msg} (config v{}; synced to peer).",
                res.snapshot.meta.version
            ),
        )
    } else {
        (
            "success",
            format!("{base_msg} (config v{}).", res.snapshot.meta.version),
        )
    }
}

fn redirect_with_flash(
    proxy: &ProxyMeta,
    path: &str,
    level: &str,
    msg: &str,
) -> Response<MegaBody> {
    let mut resp = redirect_see_other(&proxy.prefixed(path));
    FlashStore::set(resp.headers_mut(), proxy, level, msg);
    resp
}

fn map_config_store_error(
    method: &Method,
    is_json: bool,
    err: ConfigStoreError,
) -> Response<MegaBody> {
    let status = match &err {
        ConfigStoreError::Validation(_) => StatusCode::BAD_REQUEST,
        ConfigStoreError::NotFound(_) => StatusCode::NOT_FOUND,
        ConfigStoreError::PreconditionFailed(_) => StatusCode::CONFLICT,
        ConfigStoreError::ReadOnly(_) => StatusCode::FORBIDDEN,
        ConfigStoreError::NotSupported(_) => StatusCode::BAD_REQUEST,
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

// =============================================================================
// View DTOs embedded into existing Groups / GroupDetail / Tools templates
// =============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct GroupUserRowView {
    pub name: String,
    pub can_delete: bool,
    pub can_delete_repo: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupTokenRowView {
    pub id: String,
    pub can_delete: bool,
    pub can_delete_repo: bool,
    pub repos_display: String,
    pub expires_rfc3339: String,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotRowView {
    pub name: String,
    pub created_unix: u64,
    pub created_rfc3339: String,
    pub exclusive_bytes: u64,
    pub exclusive_human: String,
    pub cumulative_bytes: u64,
    pub cumulative_human: String,
    pub repos_joined: String,
    pub repos: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GroupManageView {
    pub configured: bool,
    pub is_hosted: bool,
    pub config_read_only: bool,
    pub group_read_only: bool,
    pub backend_label: String,
    pub pack_target_size_raw: String,
    pub pack_target_size_placeholder: String,
    pub local_role: String,
    pub replication_profile: String,
    pub active_nodes_csv: String,
    pub passive_nodes_csv: String,
    pub archive_nodes_csv: String,
    pub placement_summary: String,
    pub available_profiles: Vec<String>,
    pub quota_raw: String,
    pub quota_effective_human: String,
    pub logical_used_human: String,
    pub snapshot_schedule_raw: String,
    pub snapshot_retention_raw: String,
    pub users: Vec<GroupUserRowView>,
    pub tokens: Vec<GroupTokenRowView>,
    pub snapshots_enabled: bool,
    pub snapshot_is_subvolume: bool,
    pub snapshot_total_exclusive_human: String,
    pub snapshot_last_success_rfc3339: String,
    pub snapshots: Vec<SnapshotRowView>,
    pub source_repos: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortalUserRowView {
    pub username: String,
    pub has_password: bool,
    pub groups_joined: String,
    pub identities_joined: String,
    pub pinned_joined: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortalInviteRowView {
    pub id: String,
    pub username: String,
    pub groups_joined: String,
    pub expires_unix: u64,
    pub expires_rfc3339: String,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortalProviderRowView {
    pub id: String,
    pub kind: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub secret_source_kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupPolicyRowView {
    pub group: String,
    pub detail_url: String,
    pub backend: String,
    pub local_role: String,
    pub replication_profile: String,
    pub active_nodes_csv: String,
    pub passive_nodes_csv: String,
    pub archive_nodes_csv: String,
    pub placement_summary: String,
    pub used_human: String,
    pub quota_human: String,
    pub snapshot_schedule: String,
    pub snapshot_retention: String,
}

fn not_hosted_backend_label(configured: BackendKind) -> String {
    match configured {
        BackendKind::Local => "not-hosted (local)".to_string(),
        BackendKind::S3 => "not-hosted (s3)".to_string(),
    }
}

fn format_placement_summary(g: &CompiledGroup) -> String {
    if !g.is_hosted() {
        return "not hosted".to_string();
    }
    if let Some(ref prof) = g.replication_profile {
        return format!("profile: {prof}");
    }
    let mut parts = Vec::new();
    if !g.active_nodes.is_empty() {
        parts.push(format!("active: {}", g.active_nodes.join(", ")));
    }
    if !g.passive_nodes.is_empty() {
        parts.push(format!("passive: {}", g.passive_nodes.join(", ")));
    }
    if !g.archive_nodes.is_empty() {
        parts.push(format!("archive: {}", g.archive_nodes.join(", ")));
    }
    if parts.is_empty() {
        "local-only".to_string()
    } else {
        parts.join(" | ")
    }
}

pub async fn load_available_profiles(state: &AppState) -> Vec<String> {
    state
        .config_store()
        .load(ConfigTarget::Config)
        .await
        .ok()
        .and_then(|s| AuthConfigFile::parse(&s.raw_toml).ok())
        .map(|doc| doc.replication_profiles.into_keys().collect())
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct ToolsManageView {
    pub config_backend: String,
    pub config_read_only: bool,
    pub global_users: Vec<GroupUserRowView>,
    pub portal_users: Vec<PortalUserRowView>,
    pub portal_invites: Vec<PortalInviteRowView>,
    pub portal_providers: Vec<PortalProviderRowView>,
    pub available_groups: Vec<String>,
    pub available_providers: Vec<String>,
}

pub fn build_groups_policy_view(state: &AppState, proxy: &ProxyMeta) -> Vec<GroupPolicyRowView> {
    let auth_snap = state.auth.snapshot();
    auth_snap
        .groups
        .values()
        .map(|g| {
            let backend = match g.backend {
                EffectiveBackend::Local { .. } => "local".to_string(),
                EffectiveBackend::S3(_) => "s3".to_string(),
                EffectiveBackend::NotHosted { configured } => not_hosted_backend_label(configured),
            };
            let sched = g
                .snapshot_schedule
                .map(|d| format!("{}s", d.as_secs()))
                .unwrap_or_else(|| "-".to_string());
            let ret = g
                .snapshot_retention
                .clone()
                .unwrap_or_else(|| "-".to_string());
            let used_human = if g.is_hosted() {
                human_bytes(state.storage.group_logical_bytes(&g.name))
            } else {
                "-".to_string()
            };
            GroupPolicyRowView {
                detail_url: proxy.prefixed(&format!("/groups/{}", encode_query_value(&g.name))),
                group: g.name.clone(),
                backend,
                local_role: g.local_role.as_str().to_string(),
                replication_profile: g.replication_profile.clone().unwrap_or_default(),
                active_nodes_csv: g.active_nodes.join(","),
                passive_nodes_csv: g.passive_nodes.join(","),
                archive_nodes_csv: g.archive_nodes.join(","),
                placement_summary: format_placement_summary(g),
                used_human,
                quota_human: g
                    .quota_bytes
                    .map(human_bytes)
                    .unwrap_or_else(|| "unlimited".to_string()),
                snapshot_schedule: sched,
                snapshot_retention: ret,
            }
        })
        .collect()
}

pub async fn build_group_manage_view(
    state: &AppState,
    group: &str,
    is_s3: bool,
    pack_target_bytes: u64,
    current_repos: &[String],
) -> GroupManageView {
    let auth_snap = state.auth.snapshot();
    let raw_file = state
        .config_store()
        .load(ConfigTarget::Config)
        .await
        .ok()
        .and_then(|s| AuthConfigFile::parse(&s.raw_toml).ok())
        .unwrap_or_default();
    let raw_group = raw_file.groups.get(group);
    let compiled_group = auth_snap.groups.get(group);
    let now = unix_now_secs();

    let configured = compiled_group.is_some();
    let is_hosted = compiled_group.map(|g| g.is_hosted()).unwrap_or(true);
    let config_read_only = state.config_store().is_read_only();
    let group_read_only = matches!(
        compiled_group.map(|g| g.local_role),
        Some(GroupLocalRole::Passive | GroupLocalRole::Archive)
    );
    let backend_label = match compiled_group.map(|g| &g.backend) {
        Some(EffectiveBackend::NotHosted { configured }) => not_hosted_backend_label(*configured),
        _ if is_s3 => "s3".to_string(),
        _ if raw_group.and_then(|g| g.backend).is_some() => "local".to_string(),
        _ => "default(local)".to_string(),
    };
    let local_role = compiled_group
        .map(|g| g.local_role.as_str())
        .unwrap_or("active")
        .to_string();
    let replication_profile = raw_group
        .and_then(|g| g.replication_profile.clone())
        .unwrap_or_default();
    let active_nodes_csv = raw_group
        .and_then(|g| g.active.as_ref())
        .map(|v| v.join(","))
        .unwrap_or_default();
    let passive_nodes_csv = raw_group
        .and_then(|g| g.passive.as_ref())
        .map(|v| v.join(","))
        .unwrap_or_default();
    let archive_nodes_csv = raw_group
        .and_then(|g| g.archive.as_ref())
        .map(|v| v.join(","))
        .unwrap_or_default();
    let placement_summary = compiled_group
        .map(format_placement_summary)
        .unwrap_or_else(|| "local-only".to_string());
    let available_profiles: Vec<String> = raw_file.replication_profiles.keys().cloned().collect();
    let quota_raw = raw_group
        .and_then(|g| g.quota.clone())
        .unwrap_or_default();
    let quota_effective_human = compiled_group
        .and_then(|g| g.quota_bytes)
        .map(human_bytes)
        .unwrap_or_else(|| "unlimited".to_string());
    let logical_used_human = if is_hosted {
        human_bytes(state.storage.group_logical_bytes(group))
    } else {
        "-".to_string()
    };
    let pack_target_size_raw = raw_group
        .and_then(|g| g.pack_target_size.clone())
        .unwrap_or_default();
    let pack_target_size_placeholder = if pack_target_bytes > 0 {
        format!("inherit ({})", human_bytes(pack_target_bytes))
    } else {
        "inherit".to_string()
    };
    let snapshot_schedule_raw = raw_group
        .and_then(|g| g.snapshot_schedule.clone())
        .unwrap_or_default();
    let snapshot_retention_raw = raw_group
        .and_then(|g| g.snapshot_retention.clone())
        .unwrap_or_default();

    let mut users: Vec<GroupUserRowView> = compiled_group
        .map(|g| {
            g.users
                .values()
                .map(|u| GroupUserRowView {
                    name: u.name.clone(),
                    can_delete: u.can_delete,
                    can_delete_repo: u.can_delete_repo,
                })
                .collect()
        })
        .unwrap_or_default();
    users.sort_by(|a, b| a.name.cmp(&b.name));

    let mut tokens: Vec<GroupTokenRowView> = compiled_group
        .map(|g| {
            g.tokens
                .iter()
                .map(|t| {
                    let mut repo_list: Vec<String> = t
                        .repos
                        .as_ref()
                        .map(|s| s.iter().cloned().collect())
                        .unwrap_or_default();
                    repo_list.sort();
                    let repos_display = if repo_list.is_empty() {
                        "all repos".to_string()
                    } else {
                        repo_list.join(", ")
                    };
                    GroupTokenRowView {
                        id: t.id.clone(),
                        can_delete: t.can_delete,
                        can_delete_repo: t.can_delete_repo,
                        repos_display,
                        expires_rfc3339: t
                            .expires_unix
                            .map(fmt_unix_or_dash)
                            .unwrap_or_else(|| "never".to_string()),
                        expired: t.expires_unix.is_some_and(|exp| exp <= now),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    tokens.sort_by(|a, b| a.id.cmp(&b.id));

    let snaps_mgr = state.storage.snapshots();
    let snapshots_enabled = snaps_mgr.is_enabled() && !is_s3 && is_hosted;
    let cached_snap = if snapshots_enabled {
        snaps_mgr.list_group_snapshots(group).await.ok()
    } else {
        None
    };
    let mut source_repo_set: HashSet<String> = current_repos.iter().cloned().collect();
    let (snapshot_is_subvolume, snapshot_total_exclusive_human, snapshot_last_success_rfc3339, snapshots) =
        match cached_snap {
            Some(st) => {
                let rows: Vec<SnapshotRowView> = st
                    .snapshots
                    .iter()
                    .map(|s| {
                        for r in &s.repos {
                            source_repo_set.insert(r.clone());
                        }
                        SnapshotRowView {
                            name: s.name.clone(),
                            created_unix: s.created_unix,
                            created_rfc3339: fmt_unix_or_dash(s.created_unix),
                            exclusive_bytes: s.exclusive_bytes,
                            exclusive_human: human_bytes(s.exclusive_bytes),
                            cumulative_bytes: s.cumulative_bytes,
                            cumulative_human: human_bytes(s.cumulative_bytes),
                            repos_joined: if s.repos.is_empty() {
                                "-".to_string()
                            } else {
                                s.repos.join(", ")
                            },
                            repos: s.repos.clone(),
                        }
                    })
                    .collect();
                (
                    st.is_subvolume,
                    human_bytes(st.total_exclusive_bytes),
                    fmt_unix_or_dash(st.last_success_unix),
                    rows,
                )
            }
            None => (false, human_bytes(0), "-".to_string(), Vec::new()),
        };

    let mut source_repos: Vec<String> = source_repo_set.into_iter().collect();
    source_repos.sort();

    GroupManageView {
        configured,
        is_hosted,
        config_read_only,
        group_read_only,
        backend_label,
        pack_target_size_raw,
        pack_target_size_placeholder,
        local_role,
        replication_profile,
        active_nodes_csv,
        passive_nodes_csv,
        archive_nodes_csv,
        placement_summary,
        available_profiles,
        quota_raw,
        quota_effective_human,
        logical_used_human,
        snapshot_schedule_raw,
        snapshot_retention_raw,
        users,
        tokens,
        snapshots_enabled,
        snapshot_is_subvolume,
        snapshot_total_exclusive_human,
        snapshot_last_success_rfc3339,
        snapshots,
        source_repos,
    }
}

pub fn build_tools_manage_view(state: &AppState) -> ToolsManageView {
    let auth_snap = state.auth.snapshot();
    let now = unix_now_secs();

    let mut global_users: Vec<GroupUserRowView> = auth_snap
        .global_users
        .values()
        .map(|u| GroupUserRowView {
            name: u.name.clone(),
            can_delete: u.can_delete,
            can_delete_repo: u.can_delete_repo,
        })
        .collect();
    global_users.sort_by(|a, b| a.name.cmp(&b.name));

    let portal_users: Vec<PortalUserRowView> = auth_snap
        .portal_users
        .values()
        .map(|u| PortalUserRowView {
            username: u.username.clone(),
            has_password: u.password_hash.is_some(),
            groups_joined: u.groups.join(", "),
            identities_joined: u.identities.join(", "),
            pinned_joined: u.pinned_identities.join(", "),
        })
        .collect();

    let mut portal_invites: Vec<PortalInviteRowView> = auth_snap
        .portal_invites
        .iter()
        .map(|inv| PortalInviteRowView {
            id: inv.id.clone(),
            username: inv.username.clone(),
            groups_joined: inv.groups.join(", "),
            expires_unix: inv.expires_unix,
            expires_rfc3339: fmt_unix_or_dash(inv.expires_unix),
            expired: inv.expires_unix <= now,
        })
        .collect();
    portal_invites.sort_by(|a, b| a.id.cmp(&b.id));

    let portal_providers: Vec<PortalProviderRowView> = auth_snap
        .portal_providers
        .values()
        .map(|p| PortalProviderRowView {
            id: p.id.clone(),
            kind: p.kind.as_str().to_string(),
            display_name: p.display_name.clone(),
            issuer: p.issuer.clone().unwrap_or_else(|| "-".to_string()),
            client_id: p.client_id.clone(),
            secret_source_kind: match &p.secret_source {
                PortalSecretSource::None => "none".to_string(),
                PortalSecretSource::Inline(_) => "inline(redacted)".to_string(),
                PortalSecretSource::File(path) => format!("file:{}", path.display()),
                PortalSecretSource::Env(var) => format!("env:${var}"),
            },
        })
        .collect();

    let available_groups: Vec<String> = auth_snap.groups.keys().cloned().collect();
    let available_providers: Vec<String> = auth_snap.portal_providers.keys().cloned().collect();

    ToolsManageView {
        config_backend: state.config_store().backend_kind().as_str().to_string(),
        config_read_only: state.config_store().is_read_only(),
        global_users,
        portal_users,
        portal_invites,
        portal_providers,
        available_groups,
        available_providers,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_group_fields(
    g: &mut GroupConfig,
    pack_target_size: Option<Option<String>>,
    replication_profile: Option<Option<String>>,
    active: Option<Option<Vec<String>>>,
    passive: Option<Option<Vec<String>>>,
    archive: Option<Option<Vec<String>>>,
    quota: Option<Option<String>>,
    snapshot_schedule: Option<Option<String>>,
    snapshot_retention: Option<Option<String>>,
) -> Result<(), ConfigStoreError> {
    if let Some(pts) = pack_target_size {
        if let Some(ref s) = pts {
            let b = parse_bytes(s).map_err(ConfigStoreError::Validation)?;
            validate_pack_target_size(b).map_err(ConfigStoreError::Validation)?;
        }
        g.pack_target_size = pts;
    }
    let setting_profile = matches!(&replication_profile, Some(Some(_)));
    let setting_inline = matches!(&active, Some(Some(_)))
        || matches!(&passive, Some(Some(_)))
        || matches!(&archive, Some(Some(_)));
    if setting_profile && setting_inline {
        return Err(ConfigStoreError::Validation(
            "replication_profile and inline active/passive/archive are mutually exclusive".into(),
        ));
    }
    if let Some(prof) = replication_profile {
        g.replication_profile = prof;
    }
    if let Some(a) = active {
        g.active = a;
    }
    if let Some(p) = passive {
        g.passive = p;
    }
    if let Some(ar) = archive {
        g.archive = ar;
    }
    if g.replication_profile.is_some()
        && (g.active.is_some() || g.passive.is_some() || g.archive.is_some())
    {
        return Err(ConfigStoreError::Validation(
            "replication_profile and inline active/passive/archive are mutually exclusive".into(),
        ));
    }
    if let Some(q) = quota {
        if let Some(ref s) = q {
            let _ = parse_bytes(s).map_err(ConfigStoreError::Validation)?;
        }
        g.quota = q;
    }
    if let Some(sched) = snapshot_schedule {
        if let Some(ref s) = sched
            && !s.eq_ignore_ascii_case("off")
        {
            let d = parse_duration(s).map_err(ConfigStoreError::Validation)?;
            if d.is_zero() {
                return Err(ConfigStoreError::Validation(
                    "snapshot_schedule must be greater than zero or 'off'".into(),
                ));
            }
        }
        g.snapshot_schedule = sched;
    }
    if let Some(ret) = snapshot_retention {
        if let Some(ref s) = ret {
            let _ = parse_snapshot_retention_spec(s).map_err(ConfigStoreError::Validation)?;
        }
        g.snapshot_retention = ret;
    }
    Ok(())
}

fn opt_clearable_field(
    form: &std::collections::HashMap<String, Vec<String>>,
    key: &str,
    clear_words: &[&str],
) -> Option<Option<String>> {
    form_first(form, key).map(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || clear_words.iter().any(|w| trimmed.eq_ignore_ascii_case(w)) {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn opt_clearable_csv_field(
    form: &std::collections::HashMap<String, Vec<String>>,
    key: &str,
    clear_words: &[&str],
) -> Option<Option<Vec<String>>> {
    form_first(form, key).map(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || clear_words.iter().any(|w| trimmed.eq_ignore_ascii_case(w)) {
            None
        } else {
            let items = parse_csv_list(Some(trimmed));
            if items.is_empty() { None } else { Some(items) }
        }
    })
}

fn normalize_provider_list_err<F>(
    raw: Option<&str>,
    norm: F,
) -> Result<Vec<String>, String>
where
    F: Fn(&str) -> Result<String, String>,
{
    let items = parse_csv_list(raw);
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let normalized = norm(&item)?;
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn validate_groups_exist(doc: &AuthConfigFile, groups: &[String]) -> Result<Vec<String>, ConfigStoreError> {
    let mut out = Vec::with_capacity(groups.len());
    let mut seen = HashSet::new();
    for g in groups {
        validate_repo_or_group_name(g).map_err(ConfigStoreError::Validation)?;
        if !doc.groups.contains_key(g) {
            return Err(ConfigStoreError::Validation(format!(
                "unknown group {g:?}"
            )));
        }
        if seen.insert(g.clone()) {
            out.push(g.clone());
        }
    }
    Ok(out)
}

impl UiHandlerRef {
    // -------------------------------------------------------------------------
    // Group Create / Settings / Delete
    // -------------------------------------------------------------------------

    pub(super) async fn handle_group_create(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let name = form_first(&form, "name").unwrap_or("").trim().to_string();
        if let Err(e) = validate_repo_or_group_name(&name) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }

        let backend = match form_first(&form, "backend").map(str::trim).unwrap_or("inherit") {
            "" | "inherit" | "default" => None,
            "local" => Some(BackendKind::Local),
            "s3" => Some(BackendKind::S3),
            other => {
                return error_response(
                    method,
                    StatusCode::BAD_REQUEST,
                    is_json,
                    &format!("invalid backend {other:?} (expected inherit, local, or s3)"),
                );
            }
        };
        let replication_profile =
            opt_clearable_field(&form, "replication_profile", &["none", "inherit", "default"]);
        let active = opt_clearable_csv_field(&form, "active", &["none", "inherit", "default"]);
        let passive = opt_clearable_csv_field(&form, "passive", &["none", "inherit", "default"]);
        let archive = opt_clearable_csv_field(&form, "archive", &["none", "inherit", "default"]);
        let pack_target_size = opt_clearable_field(&form, "pack_target_size", &["inherit", "default"]);
        let quota = opt_clearable_field(&form, "quota", &["none", "unlimited", "off"]);
        let snapshot_schedule = opt_clearable_field(&form, "snapshot_schedule", &["inherit"]);
        let snapshot_retention = opt_clearable_field(&form, "snapshot_retention", &["inherit"]);
        let s3_bucket = opt_clearable_field(&form, "s3_bucket", &[]).flatten();
        let s3_prefix = opt_clearable_field(&form, "s3_prefix", &[]).flatten();
        let s3_endpoint = opt_clearable_field(&form, "s3_endpoint", &[]).flatten();
        let s3_region = opt_clearable_field(&form, "s3_region", &[]).flatten();
        let s3_access_key = opt_clearable_field(&form, "s3_access_key", &[]).flatten();
        let s3_secret_key = opt_clearable_field(&form, "s3_secret_key", &[]).flatten();

        let name_c = name.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                if doc.groups.contains_key(&name_c) {
                    return Err(ConfigStoreError::Validation(format!(
                        "group {name_c:?} already exists"
                    )));
                }
                let mut g = GroupConfig {
                    backend,
                    s3_bucket: s3_bucket.clone(),
                    s3_prefix: s3_prefix.clone(),
                    s3_endpoint: s3_endpoint.clone(),
                    s3_region: s3_region.clone(),
                    s3_access_key: s3_access_key.clone(),
                    s3_secret_key: s3_secret_key.clone(),
                    ..GroupConfig::default()
                };
                apply_group_fields(
                    &mut g,
                    pack_target_size.clone(),
                    replication_profile.clone(),
                    active.clone(),
                    passive.clone(),
                    archive.clone(),
                    quota.clone(),
                    snapshot_schedule.clone(),
                    snapshot_retention.clone(),
                )?;
                doc.groups.insert(name_c.clone(), g);
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "group_create",
                    group = %name,
                    "Admin UI created group"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": name,
                            "version": wres.snapshot.meta.version,
                            "peer_pushed": wres.peer_pushed,
                            "peer_push_error": wres.peer_push_error,
                        }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Created group {name}"), &wres);
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}", encode_query_value(&name)),
                    lvl,
                    &msg,
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_settings(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let replication_profile =
            opt_clearable_field(&form, "replication_profile", &["none", "inherit", "default"]);
        let active = opt_clearable_csv_field(&form, "active", &["none", "inherit", "default"]);
        let passive = opt_clearable_csv_field(&form, "passive", &["none", "inherit", "default"]);
        let archive = opt_clearable_csv_field(&form, "archive", &["none", "inherit", "default"]);
        let pack_target_size = opt_clearable_field(&form, "pack_target_size", &["inherit", "default"]);
        let quota = opt_clearable_field(&form, "quota", &["none", "unlimited", "off"]);
        let snapshot_schedule = opt_clearable_field(&form, "snapshot_schedule", &["inherit"]);
        let snapshot_retention = opt_clearable_field(&form, "snapshot_retention", &["inherit"]);

        let g_name = group.to_string();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(g) = doc.groups.get_mut(&g_name) else {
                    return Err(ConfigStoreError::NotFound(format!(
                        "group {g_name:?} not found"
                    )));
                };
                apply_group_fields(
                    g,
                    pack_target_size.clone(),
                    replication_profile.clone(),
                    active.clone(),
                    passive.clone(),
                    archive.clone(),
                    quota.clone(),
                    snapshot_schedule.clone(),
                    snapshot_retention.clone(),
                )
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "group_settings",
                    group = %group,
                    "Admin UI updated group settings"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "version": wres.snapshot.meta.version,
                            "peer_pushed": wres.peer_pushed,
                            "peer_push_error": wres.peer_push_error,
                        }),
                    );
                }
                let (lvl, msg) =
                    flash_from_write_result(&format!("Updated settings for group {group}"), &wres);
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}", encode_query_value(group)),
                    lvl,
                    &msg,
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_delete(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        if form_confirm(&form) != group {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {group:?}"),
            );
        }

        let g_name = group.to_string();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                if doc.groups.remove(&g_name).is_none() {
                    return Err(ConfigStoreError::NotFound(format!(
                        "group {g_name:?} not found"
                    )));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "group_delete",
                    group = %group,
                    "Admin UI removed group from configuration"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "removed": group,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(
                    &format!("Removed group {group} from config (data on disk preserved)"),
                    &wres,
                );
                redirect_with_flash(proxy, "/groups", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    // -------------------------------------------------------------------------
    // Group Users & Capability Tokens
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_user_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        self.mutate_user_add(state, req, method, Some(group), is_json, proxy, session)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_user_passwd(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        self.mutate_user_passwd(state, req, method, Some(group), is_json, proxy, session)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_user_remove(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        self.mutate_user_remove(state, req, method, Some(group), is_json, proxy, session)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn mutate_user_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group_opt: Option<&str>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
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
        let hash = match hash_password_str(password, ui_bcrypt_cost()) {
            Ok(h) => h,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };

        let g_owned = group_opt.map(ToString::to_string);
        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let users_vec = match &g_owned {
                    Some(g) => {
                        let Some(grp) = doc.groups.get_mut(g) else {
                            return Err(ConfigStoreError::NotFound(format!("group {g:?} not found")));
                        };
                        &mut grp.users
                    }
                    None => &mut doc.users,
                };
                if users_vec.iter().any(|u| u.name == u_owned) {
                    return Err(ConfigStoreError::Validation(format!(
                        "user {u_owned:?} already exists"
                    )));
                }
                users_vec.push(UserConfig {
                    name: u_owned.clone(),
                    password_hash: hash.clone(),
                    can_delete,
                    can_delete_repo,
                });
                users_vec.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "backup_user_add",
                    group = ?group_opt,
                    user = %username,
                    "Admin UI added backup user"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "username": username,
                            "group": group_opt,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let dest = group_opt
                    .map(|g| format!("/groups/{}", encode_query_value(g)))
                    .unwrap_or_else(|| "/tools".to_string());
                let (lvl, msg) = flash_from_write_result(&format!("Added backup user {username}"), &wres);
                redirect_with_flash(proxy, &dest, lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn mutate_user_passwd(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group_opt: Option<&str>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let raw_user = form_first(&form, "username").unwrap_or("");
        let username = match validate_basic_username(raw_user) {
            Ok(u) => u,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let password = form_first(&form, "password").unwrap_or("");
        let new_hash = if password.is_empty() {
            None
        } else {
            match hash_password_str(password, ui_bcrypt_cost()) {
                Ok(h) => Some(h),
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            }
        };
        let update_perms = parse_form_bool(&form, "update_perms");
        let can_delete = parse_form_bool(&form, "can_delete");
        let can_delete_repo = parse_form_bool(&form, "can_delete_repo");
        if new_hash.is_none() && !update_perms {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "password must not be empty unless updating permissions",
            );
        }

        let g_owned = group_opt.map(ToString::to_string);
        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let users_vec = match &g_owned {
                    Some(g) => {
                        let Some(grp) = doc.groups.get_mut(g) else {
                            return Err(ConfigStoreError::NotFound(format!("group {g:?} not found")));
                        };
                        &mut grp.users
                    }
                    None => &mut doc.users,
                };
                let Some(entry) = users_vec.iter_mut().find(|u| u.name == u_owned) else {
                    return Err(ConfigStoreError::NotFound(format!("user {u_owned:?} not found")));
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
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "backup_user_update",
                    group = ?group_opt,
                    user = %username,
                    "Admin UI updated backup user"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "username": username,
                            "group": group_opt,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let dest = group_opt
                    .map(|g| format!("/groups/{}", encode_query_value(g)))
                    .unwrap_or_else(|| "/tools".to_string());
                let (lvl, msg) = flash_from_write_result(&format!("Updated backup user {username}"), &wres);
                redirect_with_flash(proxy, &dest, lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn mutate_user_remove(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group_opt: Option<&str>,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let username = form_first(&form, "username").unwrap_or("").trim().to_string();
        if username.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "username is required",
            );
        }
        if form_confirm(&form) != username {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {username:?}"),
            );
        }

        let g_owned = group_opt.map(ToString::to_string);
        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let users_vec = match &g_owned {
                    Some(g) => {
                        let Some(grp) = doc.groups.get_mut(g) else {
                            return Err(ConfigStoreError::NotFound(format!("group {g:?} not found")));
                        };
                        &mut grp.users
                    }
                    None => &mut doc.users,
                };
                let prev = users_vec.len();
                users_vec.retain(|u| u.name != u_owned);
                if users_vec.len() == prev {
                    return Err(ConfigStoreError::NotFound(format!("user {u_owned:?} not found")));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "backup_user_remove",
                    group = ?group_opt,
                    user = %username,
                    "Admin UI removed backup user"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "removed": username,
                            "group": group_opt,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let dest = group_opt
                    .map(|g| format!("/groups/{}", encode_query_value(g)))
                    .unwrap_or_else(|| "/tools".to_string());
                let (lvl, msg) = flash_from_write_result(&format!("Removed backup user {username}"), &wres);
                redirect_with_flash(proxy, &dest, lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_token_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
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

        // Pre-generate capability token BEFORE CAS loop so retries keep the exact secret shown once.
        let (secret_token, token_hash_hex) = generate_capability_token();

        let g_owned = group.to_string();
        let id_owned = token_id.clone();
        let hash_owned = token_hash_hex.clone();
        let repos_owned = repos.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(grp) = doc.groups.get_mut(&g_owned) else {
                    return Err(ConfigStoreError::NotFound(format!(
                        "group {g_owned:?} not found"
                    )));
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
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "group_token_add",
                    group = %group,
                    token_id = %token_id,
                    "Admin UI generated capability token"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "group": group,
                            "id": token_id,
                            "token": secret_token,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, _) = flash_from_write_result("Created token", &wres);
                let msg = format!(
                    "Created capability token '{token_id}' — SAVE THIS SECRET NOW (shown once): {secret_token} (endpoint prefix /t/{secret_token}/{{repo}}/)"
                );
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}", encode_query_value(group)),
                    lvl,
                    &msg,
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_token_revoke(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let token_id = form_first(&form, "id").unwrap_or("").trim().to_string();
        if token_id.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "token id is required",
            );
        }
        if form_confirm(&form) != token_id {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {token_id:?}"),
            );
        }

        let g_owned = group.to_string();
        let id_owned = token_id.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let Some(grp) = doc.groups.get_mut(&g_owned) else {
                    return Err(ConfigStoreError::NotFound(format!(
                        "group {g_owned:?} not found"
                    )));
                };
                let prev = grp.tokens.len();
                grp.tokens.retain(|t| t.id != id_owned);
                if grp.tokens.len() == prev {
                    return Err(ConfigStoreError::NotFound(format!(
                        "token {id_owned:?} not found in group {g_owned}"
                    )));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "group_token_revoke",
                    group = %group,
                    token_id = %token_id,
                    "Admin UI revoked capability token"
                );
                self.notify_ui();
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
                let (lvl, msg) =
                    flash_from_write_result(&format!("Revoked capability token {token_id}"), &wres);
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}", encode_query_value(group)),
                    lvl,
                    &msg,
                )
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    // -------------------------------------------------------------------------
    // bcachefs Group Snapshots
    // -------------------------------------------------------------------------

    pub(super) async fn handle_group_snapshots(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
    ) -> Response<MegaBody> {
        if *method != Method::GET && *method != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        let Some((is_s3, _)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
        if !is_json {
            return redirect_see_other(&proxy.prefixed(&format!(
                "/groups/{}#snapshots",
                encode_query_value(group)
            )));
        }
        let mgr = state.storage.snapshots();
        if is_s3 || !mgr.is_enabled() {
            return json_response(
                method,
                StatusCode::OK,
                &serde_json::json!({
                    "group": group,
                    "enabled": false,
                    "is_subvolume": false,
                    "snapshots": [],
                    "total_exclusive_bytes": 0,
                    "last_success_unix": 0,
                    "accounting_updated_unix": 0,
                }),
            );
        }
        match mgr.list_group_snapshots(group).await {
            Ok(status) => {
                #[derive(Serialize)]
                struct SnapStatusOut {
                    enabled: bool,
                    #[serde(flatten)]
                    inner: GroupSnapshotStatus,
                }
                json_response(
                    method,
                    StatusCode::OK,
                    &SnapStatusOut {
                        enabled: true,
                        inner: status,
                    },
                )
            }
            Err(e) => map_storage_error(method, true, e),
        }
    }

    pub(super) async fn handle_group_snapshot_init(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some((is_s3, _)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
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

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "snapshot_init_group",
            group = %group,
            "Admin UI initialized group bcachefs subvolume"
        );

        match mgr.init_group_subvolume(group, state.storage.local()).await {
            Ok(outcome) => {
                self.notify_ui();
                if is_json {
                    return json_response(method, StatusCode::OK, &outcome);
                }
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}#snapshots", encode_query_value(group)),
                    "success",
                    &format!("Initialized bcachefs subvolume for group {group}: {outcome:?}"),
                )
            }
            Err(e) => map_storage_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_group_snapshot_create(
        &self,
        state: &Arc<AppState>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some((is_s3, _)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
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

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "snapshot_create",
            group = %group,
            "Admin UI triggered group bcachefs snapshot"
        );

        match mgr.take_snapshot(group, Some(state.storage.local())).await {
            Ok(entry) => {
                self.notify_ui();
                if is_json {
                    return json_response(method, StatusCode::OK, &entry);
                }
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}#snapshots", encode_query_value(group)),
                    "success",
                    &format!("Created snapshot {group}/{}", entry.name),
                )
            }
            Err(e) => map_storage_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_snapshot_restore(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        {
            let auth_snap = state.auth.snapshot();
            if let Some(g) = auth_snap.groups.get(group) {
                match g.local_role {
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
                            "bcachefs snapshot restore is disabled on passive/archive read-only replicas",
                        );
                    }
                    GroupLocalRole::Active => {}
                }
            }
        }
        let Some((is_s3, pack_target_size)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
        if is_s3 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "bcachefs snapshot restore is not supported for S3-backed groups",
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

        let form = parse_form_urlencoded(req.body());
        let snapshot = form_first(&form, "snapshot").unwrap_or("").trim().to_string();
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

        if snapshot.is_empty() || source_repo.is_empty() || target_repo.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "snapshot, source_repo, and target_repo are required",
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

        let (quota_bytes, group_replicated) = state
            .auth
            .snapshot()
            .groups
            .get(group)
            .map(|g| (g.quota_bytes, g.has_any_replication() && g.is_writable()))
            .unwrap_or((None, false));

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "snapshot_restore",
            group = %group,
            snapshot = %snapshot,
            source_repo = %source_repo,
            target_repo = %target_repo,
            "Admin UI restoring repository from bcachefs snapshot"
        );

        match mgr
            .restore_repo_from_snapshot(
                &state.storage,
                group,
                &snapshot,
                &source_repo,
                &target_repo,
                eff_pts,
                quota_bytes,
                group_replicated,
                state.peer_replicator.as_deref(),
            )
            .await
        {
            Ok(outcome) => {
                self.notify_ui();
                if is_json {
                    return json_response(method, StatusCode::OK, &outcome);
                }
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}#snapshots", encode_query_value(group)),
                    "success",
                    &format!(
                        "Restored {group}/{snapshot}/{source_repo} -> {group}/{target_repo} ({} reflinked, {} copied, {})",
                        outcome.files_reflinked,
                        outcome.files_copied,
                        human_bytes(outcome.total_bytes),
                    ),
                )
            }
            Err(e) => map_storage_error(method, is_json, e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_group_snapshot_delete(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        group: &str,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let Some((is_s3, _)) = self.resolve_group_kind(state, group).await else {
            return error_response(method, StatusCode::NOT_FOUND, is_json, "group not found");
        };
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

        let form = parse_form_urlencoded(req.body());
        let snapshot = form_first(&form, "snapshot").unwrap_or("").trim().to_string();
        if snapshot.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "snapshot name is required",
            );
        }
        if form_confirm(&form) != snapshot {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {snapshot:?}"),
            );
        }

        tracing::warn!(
            actor = %session.username,
            client_ip = %proxy.client_ip,
            action = "snapshot_delete",
            group = %group,
            snapshot = %snapshot,
            "Admin UI deleting bcachefs snapshot"
        );

        match mgr.delete_snapshot(group, &snapshot).await {
            Ok(()) => {
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "deleted": format!("{group}/{snapshot}") }),
                    );
                }
                redirect_with_flash(
                    proxy,
                    &format!("/groups/{}#snapshots", encode_query_value(group)),
                    "success",
                    &format!("Deleted snapshot {group}/{snapshot}."),
                )
            }
            Err(e) => map_storage_error(method, is_json, e),
        }
    }

    // -------------------------------------------------------------------------
    // Global Users, Portal Users / Invites / Providers, and UI Operators (/tools/...)
    // -------------------------------------------------------------------------

    pub(super) async fn handle_tools_user_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        self.mutate_user_add(state, req, method, None, is_json, proxy, session)
            .await
    }

    pub(super) async fn handle_tools_user_passwd(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        self.mutate_user_passwd(state, req, method, None, is_json, proxy, session)
            .await
    }

    pub(super) async fn handle_tools_user_remove(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        self.mutate_user_remove(state, req, method, None, is_json, proxy, session)
            .await
    }

    pub(super) async fn handle_tools_portal_user_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let username = match normalize_portal_username(form_first(&form, "username").unwrap_or("")) {
            Ok(u) => u,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let password_hash = match form_first(&form, "password").filter(|p| !p.is_empty()) {
            None => None,
            Some(pw) => match hash_password_str(pw, ui_bcrypt_cost()) {
                Ok(h) => Some(h),
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            },
        };
        let groups = parse_csv_list(form_first(&form, "groups"));
        let identities = match normalize_provider_list_err(
            form_first(&form, "identities"),
            normalize_portal_identity,
        ) {
            Ok(v) => v,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };

        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                if doc
                    .portal_users
                    .iter()
                    .any(|u| normalize_portal_username(&u.username).ok().as_deref() == Some(u_owned.as_str()))
                {
                    return Err(ConfigStoreError::Validation(format!(
                        "portal user {u_owned:?} already exists"
                    )));
                }
                let valid_groups = validate_groups_exist(doc, &groups)?;
                doc.portal_users.push(PortalUserConfig {
                    username: u_owned.clone(),
                    password_hash: password_hash.clone(),
                    groups: valid_groups,
                    identities: identities.clone(),
                    pinned_identities: Vec::new(),
                });
                doc.portal_users.sort_by(|a, b| a.username.cmp(&b.username));
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "portal_user_add",
                    portal_user = %username,
                    "Admin UI created portal user"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "username": username,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Added portal user {username}"), &wres);
                redirect_with_flash(proxy, "/tools#portal", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_portal_user_update(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let username = match normalize_portal_username(form_first(&form, "username").unwrap_or("")) {
            Ok(u) => u,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let password_update = match form_first(&form, "password") {
            None => None,
            Some("") => {
                if parse_form_bool(&form, "clear_password") {
                    Some(None)
                } else {
                    None
                }
            }
            Some(pw) => match hash_password_str(pw, ui_bcrypt_cost()) {
                Ok(h) => Some(Some(h)),
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            },
        };
        let groups_opt = form_first(&form, "groups").map(|s| parse_csv_list(Some(s)));
        let identities_opt = if form.contains_key("identities") {
            match normalize_provider_list_err(
                form_first(&form, "identities"),
                normalize_portal_identity,
            ) {
                Ok(v) => Some(v),
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            }
        } else {
            None
        };
        let pinned_opt = if form.contains_key("pinned_identities") {
            match normalize_provider_list_err(
                form_first(&form, "pinned_identities"),
                normalize_pinned_identity,
            ) {
                Ok(v) => Some(v),
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            }
        } else if parse_form_bool(&form, "clear_pins") {
            Some(Vec::new())
        } else {
            None
        };

        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let valid_groups_opt = match &groups_opt {
                    Some(gs) => Some(validate_groups_exist(doc, gs)?),
                    None => None,
                };
                let Some(entry) = doc.portal_users.iter_mut().find(|u| {
                    normalize_portal_username(&u.username).ok().as_deref() == Some(u_owned.as_str())
                }) else {
                    return Err(ConfigStoreError::NotFound(format!(
                        "portal user {u_owned:?} not found"
                    )));
                };
                if let Some(ref pw_opt) = password_update {
                    entry.password_hash = pw_opt.clone();
                }
                if let Some(gs) = valid_groups_opt {
                    entry.groups = gs;
                }
                if let Some(ref ids) = identities_opt {
                    entry.identities = ids.clone();
                }
                if let Some(ref pins) = pinned_opt {
                    entry.pinned_identities = pins.clone();
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "portal_user_update",
                    portal_user = %username,
                    "Admin UI updated portal user"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "username": username,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Updated portal user {username}"), &wres);
                redirect_with_flash(proxy, "/tools#portal", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_portal_user_remove(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let username = match normalize_portal_username(form_first(&form, "username").unwrap_or("")) {
            Ok(u) => u,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        if normalize_username(form_confirm(&form)) != username {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {username:?}"),
            );
        }

        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let prev = doc.portal_users.len();
                doc.portal_users.retain(|u| {
                    normalize_portal_username(&u.username).ok().as_deref() != Some(u_owned.as_str())
                });
                if doc.portal_users.len() == prev {
                    return Err(ConfigStoreError::NotFound(format!(
                        "portal user {u_owned:?} not found"
                    )));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "portal_user_remove",
                    portal_user = %username,
                    "Admin UI removed portal user"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "removed": username }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Removed portal user {username}"), &wres);
                redirect_with_flash(proxy, "/tools#portal", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_portal_invite_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let id = match form_first(&form, "id").map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match validate_token_id(raw) {
                Ok(v) => v,
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            },
            None => format!("inv_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        };
        let username = match normalize_portal_username(form_first(&form, "username").unwrap_or("")) {
            Ok(u) => u,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let groups = parse_csv_list(form_first(&form, "groups"));
        let ttl = match form_first(&form, "ttl")
            .or_else(|| form_first(&form, "expires_in"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => state.portal_config.invite_default_ttl,
            Some(raw) => match parse_duration(raw) {
                Ok(d) if !d.is_zero() && d <= MAX_PORTAL_INVITE_TTL => d,
                Ok(d) if d.is_zero() => {
                    return error_response(
                        method,
                        StatusCode::BAD_REQUEST,
                        is_json,
                        "invite ttl must be greater than 0s",
                    );
                }
                Ok(_) => {
                    return error_response(
                        method,
                        StatusCode::BAD_REQUEST,
                        is_json,
                        "invite ttl exceeds maximum allowed 30d",
                    );
                }
                Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
            },
        };
        let expires_unix = unix_now_secs().saturating_add(ttl.as_secs());

        // Pre-generate secret BEFORE CAS loop so retries match what the flash displays.
        let (invite_secret, invite_hash_hex) = generate_portal_invite_secret();

        let id_c = id.clone();
        let hash_c = invite_hash_hex.clone();
        let user_c = username.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                if doc.portal_invites.iter().any(|i| i.id == id_c) {
                    return Err(ConfigStoreError::Validation(format!(
                        "portal invite id {id_c:?} already exists"
                    )));
                }
                let valid_groups = validate_groups_exist(doc, &groups)?;
                doc.portal_invites.push(PortalInviteConfig {
                    id: id_c.clone(),
                    token_hash: hash_c.clone(),
                    username: user_c.clone(),
                    groups: valid_groups,
                    expires_unix,
                });
                doc.portal_invites.sort_by(|a, b| a.id.cmp(&b.id));
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                telemetry::record_portal_invite("created");
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "portal_invite_add",
                    invite_id = %id,
                    portal_user = %username,
                    "Admin UI generated portal invite"
                );
                self.notify_ui();
                let invite_url = match state.portal_config.public_url.as_deref() {
                    Some(base) => format!("{base}/portal/invite/{invite_secret}"),
                    None => proxy.prefixed(&format!("/portal/invite/{invite_secret}")),
                };
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "id": id,
                            "username": username,
                            "invite": invite_secret,
                            "invite_url": invite_url,
                            "expires_unix": expires_unix,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, _) = flash_from_write_result("Created invite", &wres);
                let msg = format!(
                    "Created portal invite '{id}' for {username} — SAVE THIS LINK NOW (shown once): {invite_url}"
                );
                redirect_with_flash(proxy, "/tools#portal", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_portal_invite_revoke(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let id = form_first(&form, "id").unwrap_or("").trim().to_string();
        if id.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "invite id is required",
            );
        }
        if form_confirm(&form) != id {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {id:?}"),
            );
        }

        let id_c = id.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let prev = doc.portal_invites.len();
                doc.portal_invites.retain(|i| i.id != id_c);
                if doc.portal_invites.len() == prev {
                    return Err(ConfigStoreError::NotFound(format!(
                        "portal invite {id_c:?} not found"
                    )));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                telemetry::record_portal_invite("revoked");
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "portal_invite_revoke",
                    invite_id = %id,
                    "Admin UI revoked portal invite"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "revoked": id }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Revoked portal invite {id}"), &wres);
                redirect_with_flash(proxy, "/tools#portal", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_portal_provider_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let id = form_first(&form, "id").unwrap_or("").trim().to_ascii_lowercase();
        if let Err(e) = validate_portal_provider_id(&id) {
            return error_response(method, StatusCode::BAD_REQUEST, is_json, &e);
        }
        let kind: PortalProviderKind = match form_first(&form, "kind").unwrap_or("").parse() {
            Ok(k) => k,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };
        let display_name = opt_clearable_field(&form, "display_name", &[]).flatten();
        let issuer = opt_clearable_field(&form, "issuer", &[]).flatten();
        if kind == PortalProviderKind::Oidc && issuer.is_none() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "issuer URL is required for OIDC providers",
            );
        }
        let client_id = form_first(&form, "client_id").unwrap_or("").trim().to_string();
        if client_id.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "client_id is required",
            );
        }
        let client_secret = opt_clearable_field(&form, "client_secret", &[]).flatten();
        let client_secret_file = opt_clearable_field(&form, "client_secret_file", &[])
            .flatten()
            .map(PathBuf::from);
        let client_secret_env = opt_clearable_field(&form, "client_secret_env", &[]).flatten();
        let secret_sources_count = [
            client_secret.is_some(),
            client_secret_file.is_some(),
            client_secret_env.is_some(),
        ]
        .into_iter()
        .filter(|&b| b)
        .count();
        if secret_sources_count > 1 {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "specify at most one of client_secret, client_secret_file, or client_secret_env",
            );
        }
        let groups_claim = opt_clearable_field(&form, "groups_claim", &[]).flatten();
        let group_prefix = opt_clearable_field(&form, "group_prefix", &[]).flatten();

        let id_c = id.clone();
        let prov = PortalProviderConfig {
            id: id.clone(),
            kind,
            display_name,
            issuer,
            client_id,
            client_secret,
            client_secret_file,
            client_secret_env,
            groups_claim,
            group_prefix,
        };
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                if doc.portal_providers.iter().any(|p| p.id == id_c) {
                    return Err(ConfigStoreError::Validation(format!(
                        "portal provider {id_c:?} already exists"
                    )));
                }
                doc.portal_providers.push(prov.clone());
                doc.portal_providers.sort_by(|a, b| a.id.cmp(&b.id));
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "portal_provider_add",
                    provider_id = %id,
                    "Admin UI added portal identity provider"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "id": id,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Added portal provider {id}"), &wres);
                redirect_with_flash(proxy, "/tools#portal", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_portal_provider_remove(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let id = form_first(&form, "id").unwrap_or("").trim().to_ascii_lowercase();
        if id.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "provider id is required",
            );
        }
        if form_confirm(&form) != id {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {id:?}"),
            );
        }

        let id_c = id.clone();
        let res = state
            .config_store()
            .update_auth_config(3, move |doc| {
                let prev = doc.portal_providers.len();
                doc.portal_providers.retain(|p| p.id != id_c);
                if doc.portal_providers.len() == prev {
                    return Err(ConfigStoreError::NotFound(format!(
                        "portal provider {id_c:?} not found"
                    )));
                }
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "portal_provider_remove",
                    provider_id = %id,
                    "Admin UI removed portal identity provider"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "removed": id }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Removed portal provider {id}"), &wres);
                redirect_with_flash(proxy, "/tools#portal", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_ui_user_add(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let username = match validate_basic_username(form_first(&form, "username").unwrap_or("")) {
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
        let hash = match hash_password_str(password, ui_bcrypt_cost()) {
            Ok(h) => h,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };

        let u_owned = username.clone();
        let canon = normalize_username(&username);
        let res = state
            .config_store()
            .update_ui_users(3, move |doc| {
                if doc
                    .users
                    .iter()
                    .any(|u| normalize_username(&u.username) == canon)
                {
                    return Err(ConfigStoreError::Validation(format!(
                        "UI operator {u_owned:?} already exists"
                    )));
                }
                doc.users.push(UiUserFileEntry {
                    username: u_owned.clone(),
                    password_hash: hash.clone(),
                });
                doc.users
                    .sort_by_key(|u| normalize_username(&u.username));
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "ui_user_add",
                    target = %username,
                    "Admin UI added UI operator"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "username": username,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Added UI operator {username}"), &wres);
                redirect_with_flash(proxy, "/tools#ui-users", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_ui_user_passwd(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let username = match validate_basic_username(form_first(&form, "username").unwrap_or("")) {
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
        let hash = match hash_password_str(password, ui_bcrypt_cost()) {
            Ok(h) => h,
            Err(e) => return error_response(method, StatusCode::BAD_REQUEST, is_json, &e),
        };

        let u_owned = username.clone();
        let canon = normalize_username(&username);
        let res = state
            .config_store()
            .update_ui_users(3, move |doc| {
                let Some(entry) = doc
                    .users
                    .iter_mut()
                    .find(|u| normalize_username(&u.username) == canon)
                else {
                    return Err(ConfigStoreError::NotFound(format!(
                        "UI operator {u_owned:?} not found"
                    )));
                };
                entry.password_hash = hash.clone();
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "ui_user_passwd",
                    target = %username,
                    "Admin UI updated UI operator password"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "username": username,
                            "version": wres.snapshot.meta.version,
                        }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(
                    &format!("Updated password for UI operator {username}"),
                    &wres,
                );
                redirect_with_flash(proxy, "/tools#ui-users", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }

    pub(super) async fn handle_tools_ui_user_remove(
        &self,
        state: &Arc<AppState>,
        req: &Request<Bytes>,
        method: &Method,
        is_json: bool,
        proxy: &ProxyMeta,
        session: &SessionUser,
    ) -> Response<MegaBody> {
        if *method != Method::POST {
            return method_not_allowed("POST");
        }
        let form = parse_form_urlencoded(req.body());
        let username = form_first(&form, "username").unwrap_or("").trim().to_string();
        if username.is_empty() {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                "username is required",
            );
        }
        let canon = normalize_username(&username);
        if normalize_username(form_confirm(&form)) != canon {
            return error_response(
                method,
                StatusCode::BAD_REQUEST,
                is_json,
                &format!("typed confirmation mismatch: expected {username:?}"),
            );
        }

        let u_owned = username.clone();
        let res = state
            .config_store()
            .update_ui_users(3, move |doc| {
                if !doc
                    .users
                    .iter()
                    .any(|u| normalize_username(&u.username) == canon)
                {
                    return Err(ConfigStoreError::NotFound(format!(
                        "UI operator {u_owned:?} not found"
                    )));
                }
                if doc.users.len() <= 1 {
                    return Err(ConfigStoreError::Validation(
                        "cannot remove the last UI operator".to_string(),
                    ));
                }
                doc.users.retain(|u| normalize_username(&u.username) != canon);
                Ok(())
            })
            .await;

        match res {
            Ok(wres) => {
                tracing::warn!(
                    actor = %session.username,
                    client_ip = %proxy.client_ip,
                    action = "ui_user_remove",
                    target = %username,
                    "Admin UI removed UI operator"
                );
                self.notify_ui();
                if is_json {
                    return json_response(
                        method,
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "removed": username }),
                    );
                }
                let (lvl, msg) = flash_from_write_result(&format!("Removed UI operator {username}"), &wres);
                redirect_with_flash(proxy, "/tools#ui-users", lvl, &msg)
            }
            Err(e) => map_config_store_error(method, is_json, e),
        }
    }
}
