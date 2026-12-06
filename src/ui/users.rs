//! Multi-user Admin UI operator credential store backed by `ui-users.toml` and `ArcSwap`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use base64::Engine as _;
use serde::Deserialize;

static DUMMY_BCRYPT_HASH: OnceLock<String> = OnceLock::new();

fn dummy_bcrypt_hash() -> &'static str {
    DUMMY_BCRYPT_HASH
        .get_or_init(|| {
            bcrypt::hash("megarest-constant-time-dummy-password", 12)
                .expect("precompute dummy cost-12 bcrypt hash")
        })
        .as_str()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsersFileDoc {
    #[serde(default)]
    users: Vec<UserFileEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserFileEntry {
    username: String,
    password_hash: String,
}

#[derive(Debug, Clone)]
pub struct UiUserRecord {
    pub username: String,
    pub canonical: String,
    pub password_hash: String,
}

#[derive(Debug, Default, Clone)]
pub struct UiUsersTable {
    by_canonical: HashMap<String, UiUserRecord>,
}

pub fn normalize_username(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn validate_bcrypt_hash(hash: &str) -> Result<(), String> {
    let version = if hash.starts_with("$2a$") {
        bcrypt::Version::TwoA
    } else if hash.starts_with("$2b$") {
        bcrypt::Version::TwoB
    } else if hash.starts_with("$2y$") {
        bcrypt::Version::TwoY
    } else {
        return Err("password_hash must start with $2a$, $2b$, or $2y$".to_string());
    };

    let parts: bcrypt::HashParts = hash
        .parse()
        .map_err(|e| format!("invalid bcrypt password_hash: {e}"))?;
    let cost = parts.get_cost();
    if !(4..=31).contains(&cost) {
        return Err(format!("invalid bcrypt cost {cost} (expected 4..=31)"));
    }

    let salt_bytes = bcrypt::BASE_64
        .decode(parts.get_salt())
        .map_err(|e| format!("invalid bcrypt salt encoding: {e}"))?;
    if salt_bytes.len() != 16 {
        return Err("invalid bcrypt salt length".to_string());
    }

    if parts.format_for_version(version) != hash {
        return Err("malformed bcrypt hash formatting".to_string());
    }

    let tail = hash
        .rsplit('$')
        .next()
        .and_then(|rest| rest.get(22..))
        .ok_or_else(|| "missing bcrypt digest body".to_string())?;
    let digest_bytes = bcrypt::BASE_64
        .decode(tail)
        .map_err(|e| format!("invalid bcrypt digest encoding: {e}"))?;
    if digest_bytes.len() != 23 {
        return Err("invalid bcrypt digest length".to_string());
    }
    Ok(())
}

impl UiUsersTable {
    pub fn parse(toml_text: &str) -> Result<Self, String> {
        let doc: UsersFileDoc =
            toml::from_str(toml_text).map_err(|e| format!("ui-users file: {e}"))?;
        let mut by_canonical = HashMap::with_capacity(doc.users.len());
        for entry in doc.users {
            let trimmed = entry.username.trim();
            if trimmed.is_empty() {
                return Err("ui-users entry has empty username".to_string());
            }
            if trimmed.chars().any(|c| c.is_ascii_control()) {
                return Err(format!(
                    "ui-users username {trimmed:?} contains control characters"
                ));
            }
            let canonical = trimmed.to_ascii_lowercase();
            if by_canonical.contains_key(&canonical) {
                return Err(format!(
                    "duplicate normalized username {canonical:?} in ui-users file"
                ));
            }
            let hash = entry.password_hash.trim();
            validate_bcrypt_hash(hash).map_err(|e| format!("user {trimmed:?}: {e}"))?;
            by_canonical.insert(
                canonical.clone(),
                UiUserRecord {
                    username: trimmed.to_string(),
                    canonical,
                    password_hash: hash.to_string(),
                },
            );
        }
        Ok(Self { by_canonical })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::warn!(
                    path = %path.display(),
                    "UI users file not found; starting with empty UI users table"
                );
                Ok(Self::default())
            }
            Err(e) => Err(format!("read {}: {e}", path.display())),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.by_canonical.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_canonical.len()
    }

    pub fn contains(&self, username: &str) -> bool {
        let key = normalize_username(username);
        !key.is_empty() && self.by_canonical.contains_key(&key)
    }

    pub fn get(&self, username: &str) -> Option<&UiUserRecord> {
        let key = normalize_username(username);
        if key.is_empty() {
            None
        } else {
            self.by_canonical.get(&key)
        }
    }

    pub fn usernames(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .by_canonical
            .values()
            .map(|r| r.username.clone())
            .collect();
        names.sort();
        names
    }
}

pub struct UiUsersStore {
    inner: ArcSwap<UiUsersTable>,
}

impl Default for UiUsersStore {
    fn default() -> Self {
        Self::new(UiUsersTable::default())
    }
}

impl UiUsersStore {
    pub fn new(table: UiUsersTable) -> Self {
        Self {
            inner: ArcSwap::from_pointee(table),
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        Ok(Self::new(UiUsersTable::load(path)?))
    }

    pub fn snapshot(&self) -> Arc<UiUsersTable> {
        self.inner.load_full()
    }

    pub fn reload(&self, path: &Path) -> Result<usize, String> {
        let table = UiUsersTable::load(path)?;
        let count = table.len();
        self.inner.store(Arc::new(table));
        Ok(count)
    }

    pub async fn verify(&self, username: &str, password: &str) -> Result<Option<String>, String> {
        let table = self.inner.load();
        let rec = table.get(username).cloned();
        let pw = password.to_string();

        tokio::task::spawn_blocking(move || {
            let (display_opt, hash_ref) = match rec {
                Some(r) => (Some(r.username), r.password_hash),
                None => (None, dummy_bcrypt_hash().to_string()),
            };
            let ok = bcrypt::verify(&pw, &hash_ref).unwrap_or(false);
            if ok { Ok(display_opt) } else { Ok(None) }
        })
        .await
        .map_err(|e| format!("bcrypt verify task panicked: {e}"))?
    }
}
