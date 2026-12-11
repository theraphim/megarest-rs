//! Embedded 6-tab Troubleshooting & Admin Web UI (`megarest::ui`).

pub mod assets;
pub mod auth;
pub mod csrf;
pub mod flash;
pub mod handlers;
pub mod limiter;
pub mod manage;
pub mod peer;
pub mod proxy;
pub mod sse;
pub mod users;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use crate::config::Config;
use crate::config_store::{ConfigStore, ConfigStoreError, ConfigTarget};
use crate::reload::AsyncReloadHookFn;
use crate::server::{UiSetupBundle, UiSetupFuture};

pub use handlers::UiHandler;
pub use users::{UiUserRecord, UiUsersFileDoc, UiUsersStore, UiUsersTable};

/// Initializes `UiUsersStore`, `UiHandler`, shared S3 session secret (when unset), and async reload hook.
pub fn setup_ui(cfg: &Config, config_store: &Arc<ConfigStore>) -> UiSetupFuture {
    let cfg = cfg.clone();
    let config_store = Arc::clone(config_store);
    Box::pin(async move {
        let ui_users_table = match config_store.load(ConfigTarget::UiUsers).await {
            Ok(snap) => UiUsersTable::parse(&snap.raw_toml)
                .map_err(|e| format!("{}: {e}", config_store.target_display(ConfigTarget::UiUsers)))?,
            Err(ConfigStoreError::NotFound(_)) => {
                tracing::warn!(
                    source = %config_store.target_display(ConfigTarget::UiUsers),
                    "UI users file not found; starting with empty UI users table"
                );
                UiUsersTable::default()
            }
            Err(err) => {
                return Err(format!(
                    "load {}: {err}",
                    config_store.target_display(ConfigTarget::UiUsers)
                ));
            }
        };

        tracing::info!(
            source = %config_store.target_display(ConfigTarget::UiUsers),
            users = ui_users_table.len(),
            "loaded UI users table"
        );

        let shared_secret = match &cfg.ui.session_secret {
            Some(s) if !s.is_empty() => Some(s.clone()),
            _ => config_store
                .ensure_shared_ui_session_secret()
                .await
                .map_err(|e| format!("shared UI session secret setup failed: {e}"))?,
        };

        let ui_users = Arc::new(UiUsersStore::new(ui_users_table));
        let hook_users = Arc::clone(&ui_users);
        let hook_store = Arc::clone(&config_store);
        let reload_hook: AsyncReloadHookFn = Arc::new(move || {
            let users = Arc::clone(&hook_users);
            let store = Arc::clone(&hook_store);
            Box::pin(async move {
                match store.load(ConfigTarget::UiUsers).await {
                    Ok(snap) => {
                        let count = users.reload_from_str(&snap.raw_toml)?;
                        Ok(format!("loaded {count} UI users"))
                    }
                    Err(ConfigStoreError::NotFound(_)) => {
                        users.replace(UiUsersTable::default());
                        Ok("UI users file absent; cleared table (0 users)".to_string())
                    }
                    Err(err) => Err(format!("load ui-users failed: {err}")),
                }
            })
        });

        let ui_handler = Arc::new(UiHandler::new(
            ui_users,
            shared_secret.as_deref(),
            cfg.ui.session_ttl,
        ));
        Ok(UiSetupBundle {
            router: ui_handler,
            hook_name: "ui_users",
            reload_hook,
        })
    })
}
