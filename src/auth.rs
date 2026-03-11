use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use sha1::{Digest, Sha1};

/// TOML config structure.
#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    users: Vec<UserConfig>,
    #[serde(default)]
    group: HashMap<String, GroupConfig>,
}

#[derive(Deserialize)]
struct UserConfig {
    name: String,
    password_hash: String,
    #[serde(default)]
    can_delete: bool,
}

#[derive(Deserialize)]
struct GroupConfig {
    #[serde(default)]
    users: Vec<UserConfig>,
}

/// Parsed user entry.
struct UserProps {
    password_hash: Vec<u8>,
    can_delete: bool,
}

type UserMap = HashMap<String, UserProps>;

fn check_user_map(map: &UserMap, username: &str, password_hash: &[u8]) -> (bool, bool) {
    match map.get(username) {
        Some(props) if props.password_hash == password_hash => (true, props.can_delete),
        _ => (false, false),
    }
}

/// Loaded auth configuration.
pub struct AuthConfig {
    global: UserMap,
    groups: HashMap<String, UserMap>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum AuthResult {
    Ok,
    NotFound,
    Forbidden,
    Unauthorized,
}

impl AuthConfig {
    /// Load auth config from a TOML file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read auth config: {e}"))?;
        let config: Config =
            toml::from_str(&content).map_err(|e| format!("failed to parse auth config: {e}"))?;

        let mut global = UserMap::new();
        for u in &config.users {
            let hash = hex::decode(&u.password_hash)
                .map_err(|e| format!("bad password hash for {}: {e}", u.name))?;
            global.insert(
                u.name.clone(),
                UserProps {
                    password_hash: hash,
                    can_delete: u.can_delete,
                },
            );
        }

        let mut groups = HashMap::new();
        for (name, g) in &config.group {
            let mut gmap = UserMap::new();
            for u in &g.users {
                let hash = hex::decode(&u.password_hash)
                    .map_err(|e| format!("bad password hash for {}: {e}", u.name))?;
                gmap.insert(
                    u.name.clone(),
                    UserProps {
                        password_hash: hash,
                        can_delete: u.can_delete,
                    },
                );
            }
            groups.insert(name.clone(), gmap);
        }

        Ok(Self { global, groups })
    }

    /// Check if a request is authorized.
    /// `remove` should be true for DELETE operations (except lock deletes).
    pub fn check_auth(
        &self,
        group: &str,
        username: &str,
        password_hash: &[u8],
        remove: bool,
    ) -> AuthResult {
        // Check global users.
        let (found, can_delete) = check_user_map(&self.global, username, password_hash);

        // Group must exist.
        let group_map = match self.groups.get(group) {
            Some(g) => g,
            None => return AuthResult::NotFound,
        };

        if found && (!remove || can_delete) {
            return AuthResult::Ok;
        }

        // Check group-specific users.
        let (found, can_delete) = check_user_map(group_map, username, password_hash);
        if found && (!remove || can_delete) {
            return AuthResult::Ok;
        }

        AuthResult::Forbidden
    }

    /// Check if credentials match a global user (for admin endpoints).
    #[allow(dead_code)]
    pub fn check_global(&self, username: &str, password_hash: &[u8]) -> bool {
        let (found, _) = check_user_map(&self.global, username, password_hash);
        found
    }
}

/// Hash a password with SHA1 (matching the Go implementation).
pub fn hash_password(password: &str) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    hasher.finalize().to_vec()
}
