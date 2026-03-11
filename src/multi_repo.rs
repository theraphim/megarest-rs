use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;
use tokio::time::{Duration, Instant};
use tracing::{error, info};

use crate::store::{Repo, StoreResult};

/// Repository identifier: group + repo name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RepoKey {
    pub group: String,
    pub repo: String,
}

impl std::fmt::Display for RepoKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.group, self.repo)
    }
}

struct RepoEntry {
    repo: Arc<Repo>,
    ref_count: u32,
    last_used: Instant,
}

/// Manages multiple repositories with lazy opening and eviction.
pub struct MultiRepo {
    base_path: PathBuf,
    repos: Mutex<HashMap<RepoKey, RepoEntry>>,
}

impl MultiRepo {
    pub fn new(base_path: PathBuf) -> Self {
        Self {
            base_path,
            repos: Mutex::new(HashMap::new()),
        }
    }

    /// Get or open a repository. Returns a shared reference.
    /// Caller must call `put_repo` when done.
    pub async fn get_repo(&self, key: &RepoKey) -> StoreResult<Arc<Repo>> {
        let mut repos = self.repos.lock().await;
        if let Some(entry) = repos.get_mut(key) {
            entry.ref_count += 1;
            return Ok(entry.repo.clone());
        }
        drop(repos);

        // Open the repo.
        let basedir = self.base_path.join(&key.group).join(&key.repo);
        let repo = Repo::open(basedir).await?;
        let repo = Arc::new(repo);

        let mut repos = self.repos.lock().await;
        // Double-check: another task may have opened it.
        if let Some(entry) = repos.get_mut(key) {
            entry.ref_count += 1;
            return Ok(entry.repo.clone());
        }

        repos.insert(
            key.clone(),
            RepoEntry {
                repo: repo.clone(),
                ref_count: 1,
                last_used: Instant::now(),
            },
        );
        Ok(repo)
    }

    /// Release a repo reference.
    pub async fn put_repo(&self, key: &RepoKey) {
        let mut repos = self.repos.lock().await;
        if let Some(entry) = repos.get_mut(key) {
            if entry.ref_count > 0 {
                entry.ref_count -= 1;
            }
            if entry.ref_count == 0 {
                entry.last_used = Instant::now();
            }
        }
    }

    /// Create a new repository directory structure.
    pub async fn create(&self, key: &RepoKey) -> StoreResult<()> {
        let basedir = self.base_path.join(&key.group).join(&key.repo);
        Repo::create(&basedir).await
    }

    /// Evict idle repos (ref_count == 0 for > 1 minute).
    pub async fn evict_idle(&self) {
        let now = Instant::now();
        let mut repos = self.repos.lock().await;
        let mut to_remove = Vec::new();

        for (key, entry) in repos.iter() {
            if entry.ref_count == 0 && now.duration_since(entry.last_used) > Duration::from_secs(60)
            {
                to_remove.push(key.clone());
            }
        }

        for key in &to_remove {
            if let Some(entry) = repos.remove(key) {
                info!(%key, "evicting idle repo");
                if let Err(e) = entry.repo.close().await {
                    error!(%key, error = %e, "error closing evicted repo");
                }
            }
        }
    }

    /// List all repositories by scanning the filesystem.
    #[allow(dead_code)]
    pub fn list_repos(&self) -> StoreResult<Vec<RepoKey>> {
        let mut repos = Vec::new();
        let Ok(groups) = std::fs::read_dir(&self.base_path) else {
            return Ok(repos);
        };

        for group_entry in groups.flatten() {
            if !group_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let group = group_entry.file_name().to_string_lossy().to_string();
            let group_path = group_entry.path();

            let Ok(repo_entries) = std::fs::read_dir(&group_path) else {
                continue;
            };

            for repo_entry in repo_entries.flatten() {
                if !repo_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let repo_name = repo_entry.file_name().to_string_lossy().to_string();
                let volumes_dir = repo_entry.path().join("volumes");
                if volumes_dir.is_dir() {
                    repos.push(RepoKey {
                        group: group.clone(),
                        repo: repo_name,
                    });
                }
            }
        }
        Ok(repos)
    }

    /// Close all repos.
    pub async fn close(&self) {
        let mut repos = self.repos.lock().await;
        for (key, entry) in repos.drain() {
            if let Err(e) = entry.repo.close().await {
                error!(%key, error = %e, "error closing repo");
            }
        }
    }
}
