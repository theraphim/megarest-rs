//! Embedded 5-tab Troubleshooting & Admin Web UI (`megarest::ui`).

pub mod assets;
pub mod auth;
pub mod csrf;
pub mod flash;
pub mod handlers;
pub mod limiter;
pub mod proxy;
pub mod sse;
pub mod users;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use crate::config::Config;
use crate::server::UiSetupBundle;

pub use handlers::UiHandler;
pub use users::{UiUserRecord, UiUsersStore, UiUsersTable};

/// Initializes `UiUsersStore`, `UiHandler`, and the reload hook for `ui-users.toml`.
pub fn setup_ui(cfg: &Config) -> Result<UiSetupBundle, String> {
    let ui_users_table = UiUsersTable::load(&cfg.ui.users_file)?;
    tracing::info!(
        path = %cfg.ui.users_file.display(),
        users = ui_users_table.len(),
        "loaded UI users table"
    );
    let ui_users = Arc::new(UiUsersStore::new(ui_users_table));
    let hook_users = Arc::clone(&ui_users);
    let hook_path = cfg.ui.users_file.clone();
    let reload_hook: crate::reload::ReloadHookFn = Arc::new(move || {
        let count = hook_users.reload(&hook_path)?;
        Ok(format!("loaded {count} UI users"))
    });
    let ui_handler = Arc::new(UiHandler::new(
        ui_users,
        cfg.ui.session_secret.as_deref(),
        cfg.ui.session_ttl,
    ));
    Ok(UiSetupBundle {
        router: ui_handler,
        hook_name: "ui_users",
        reload_hook,
    })
}
