//! One-shot converter from legacy Go `megarest` PascalCase `config.toml` to snake_case TOML.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{
    validate_bcrypt_hash, AuthConfigFile, BackendKind, DefaultConfig, GroupConfig, UserConfig,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GoUser {
    name: String,
    password_hash: String,
    #[serde(default)]
    can_delete: bool,
    #[serde(default)]
    can_delete_repo: bool,
}

#[derive(Debug, Default, Deserialize)]
struct GoGroup {
    #[serde(rename = "Users", default)]
    users: Vec<GoUser>,
    #[serde(rename = "Backend", default)]
    backend: String,
    #[serde(rename = "S3Endpoint", default)]
    s3_endpoint: String,
    #[serde(rename = "S3Bucket", default)]
    s3_bucket: String,
    #[serde(rename = "S3AccessKey", default)]
    s3_access_key: String,
    #[serde(rename = "S3SecretKey", default)]
    s3_secret_key: String,
    #[serde(rename = "S3Region", default)]
    s3_region: String,
    #[serde(rename = "S3Prefix", default)]
    s3_prefix: String,
    #[serde(rename = "S3UseSSL", default)]
    s3_use_ssl: bool,
}

#[derive(Debug, Default, Deserialize)]
struct GoConfig {
    #[serde(rename = "Users", default)]
    users: Vec<GoUser>,
    #[serde(rename = "Default", default)]
    default: Option<GoGroup>,
    #[serde(rename = "Group", default)]
    group: BTreeMap<String, GoGroup>,
}

#[derive(Debug, Clone)]
pub struct MigrationReport {
    pub config: AuthConfigFile,
    pub sha1_users: Vec<String>,
    pub warnings: Vec<String>,
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn convert_backend(raw: &str) -> Result<Option<BackendKind>, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "efstore" | "local" => Ok(Some(BackendKind::Local)),
        "s3" => Ok(Some(BackendKind::S3)),
        other => Err(format!("unrecognized Go Backend {other:?}")),
    }
}

fn convert_users(
    scope: &str,
    users: &[GoUser],
    sha1_users: &mut Vec<String>,
) -> Vec<UserConfig> {
    let mut out = Vec::new();
    for u in users {
        let name = u.name.trim().to_string();
        let hash = u.password_hash.trim();
        if validate_bcrypt_hash(hash).is_ok() {
            out.push(UserConfig {
                name,
                password_hash: hash.to_string(),
                can_delete: u.can_delete,
                can_delete_repo: u.can_delete_repo,
            });
        } else {
            sha1_users.push(format!("{scope}:{name}"));
        }
    }
    out
}

/// Migrates legacy Go `config.toml` contents into the snake_case `AuthConfigFile`.
///
/// Legacy SHA-1 user hashes are omitted from the emitted bcrypt-only config and recorded in
/// `MigrationReport::sha1_users` so operators know which accounts need password resets.
pub fn migrate_go_config(go_toml: &str) -> Result<MigrationReport, String> {
    let go_cfg: GoConfig =
        toml::from_str(go_toml).map_err(|e| format!("parse legacy Go config.toml: {e}"))?;

    let mut sha1_users = Vec::new();
    let mut warnings = Vec::new();

    let users = convert_users("global", &go_cfg.users, &mut sha1_users);

    let default = if let Some(d) = go_cfg.default.as_ref() {
        if !d.users.is_empty() {
            warnings.push("[Default].Users was ignored (matching Go megarest behavior)".to_string());
        }
        if !d.s3_prefix.trim().is_empty() {
            warnings.push("[Default].S3Prefix was ignored (prefix is never inherited)".to_string());
        }
        Some(DefaultConfig {
            backend: convert_backend(&d.backend)?,
            pack_target_size: None,
            replication_profile: None,
            active: None,
            passive: None,
            archive: None,
            quota: None,
            snapshot_schedule: None,
            snapshot_retention: None,
            s3_endpoint: non_empty(&d.s3_endpoint),
            s3_bucket: non_empty(&d.s3_bucket),
            s3_access_key: non_empty(&d.s3_access_key),
            s3_secret_key: non_empty(&d.s3_secret_key),
            s3_secret_key_file: None,
            s3_region: non_empty(&d.s3_region),
            s3_use_ssl: Some(d.s3_use_ssl),
            s3_path_style: None,
            s3_ca_file: None,
        })
    } else {
        None
    };

    let def_ssl = go_cfg.default.as_ref().is_some_and(|d| d.s3_use_ssl);
    let mut groups = BTreeMap::new();
    for (name, g) in &go_cfg.group {
        let converted_users = convert_users(&format!("group:{name}"), &g.users, &mut sha1_users);
        let endpoint = non_empty(&g.s3_endpoint);
        let backend = convert_backend(&g.backend)?;

        // Match Go authconf.Effective S3UseSSL semantics:
        // - If group omits S3Endpoint and [Default] had S3UseSSL = true, inherit via None.
        // - If group sets its own S3Endpoint, preserve explicit g.s3_use_ssl.
        let s3_use_ssl = if endpoint.is_none() && def_ssl {
            None
        } else if g.s3_use_ssl || endpoint.is_some() {
            Some(g.s3_use_ssl)
        } else {
            None
        };

        groups.insert(
            name.clone(),
            GroupConfig {
                backend,
                pack_target_size: None,
                replication_profile: None,
                active: None,
                passive: None,
                archive: None,
                quota: None,
                snapshot_schedule: None,
                snapshot_retention: None,
                s3_endpoint: endpoint,
                s3_bucket: non_empty(&g.s3_bucket),
                s3_prefix: non_empty(&g.s3_prefix),
                s3_access_key: non_empty(&g.s3_access_key),
                s3_secret_key: non_empty(&g.s3_secret_key),
                s3_secret_key_file: None,
                s3_region: non_empty(&g.s3_region),
                s3_use_ssl,
                s3_path_style: None,
                s3_ca_file: None,
                users: converted_users,
                tokens: Vec::new(),
            },
        );
    }

    Ok(MigrationReport {
        config: AuthConfigFile {
            meta: None,
            users,
            portal_users: Vec::new(),
            portal_providers: Vec::new(),
            portal_invites: Vec::new(),
            replication_profiles: BTreeMap::new(),
            default,
            groups,
        },
        sha1_users,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::CompiledAuth;
    use crate::config::DEFAULT_PACK_TARGET_SIZE;

    #[test]
    fn migrates_go_config_and_flags_sha1_users() {
        let bcrypt_pw = bcrypt::hash("secret", 4).unwrap();
        let go_toml = format!(
            r#"
[[Users]]
Name = "alice"
PasswordHash = "{bcrypt_pw}"
CanDelete = true
CanDeleteRepo = true

[[Users]]
Name = "bob"
PasswordHash = "adc83b19e793491b1c6ea0fd8b46cd9f32e592fc"
CanDelete = false

[Default]
Backend = "s3"
S3Endpoint = "ceph:7480"
S3Bucket = "backups"
S3AccessKey = "AKID"
S3SecretKey = "SECRET"
S3UseSSL = true

[Group.foo]

[Group.legacy]
Backend = "efstore"

[[Group.legacy.Users]]
Name = "charlie"
PasswordHash = "0123456789abcdef0123456789abcdef01234567"

[Group.custom]
S3Endpoint = "http://local-minio:9000"
S3UseSSL = false
S3Prefix = "custom-pfx"
"#
        );

        let report = migrate_go_config(&go_toml).unwrap();
        assert_eq!(report.sha1_users, vec!["global:bob", "group:legacy:charlie"]);
        assert_eq!(report.config.users.len(), 1);
        assert_eq!(report.config.users[0].name, "alice");
        assert_eq!(report.config.groups["legacy"].backend, Some(BackendKind::Local));
        assert_eq!(report.config.groups["foo"].s3_use_ssl, None);
        assert_eq!(report.config.groups["custom"].s3_use_ssl, Some(false));

        // Emitted snake_case TOML round-trips cleanly through CompiledAuth!
        let serialized = toml::to_string_pretty(&report.config).unwrap();
        let reparsed = AuthConfigFile::parse(&serialized).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let compiled =
            CompiledAuth::from_file_doc(&reparsed, dir.path(), DEFAULT_PACK_TARGET_SIZE).unwrap();
        assert!(compiled.groups.contains_key("foo"));
        assert!(compiled.groups.contains_key("legacy"));
        assert!(compiled.groups.contains_key("custom"));
    }
}
