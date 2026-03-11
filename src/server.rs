use std::sync::{Arc, Mutex};

use crate::auth::AuthConfig;
use crate::multi_repo::MultiRepo;

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    pub multi_repo: Arc<MultiRepo>,
    pub auth: Arc<Mutex<Option<AuthConfig>>>,
}
