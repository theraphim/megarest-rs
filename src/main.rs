mod auth;
mod handler;
mod index;
mod multi_repo;
mod server;
mod store;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::routing::{delete, get, head, post};
use axum::Router;
use tracing::info;
use tracing_subscriber::EnvFilter;

use auth::AuthConfig;
use multi_repo::MultiRepo;
use server::AppState;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("megarest=debug".parse().unwrap()))
        .init();

    let base_path = std::env::var("MEGAREST_BASE_PATH")
        .unwrap_or_else(|_| ".".to_string());

    let listen_addr = std::env::var("MEGAREST_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:18183".to_string());

    let auth_config_file = std::env::var("MEGAREST_AUTH_CONFIG_FILE").ok();

    let auth = auth_config_file
        .as_ref()
        .and_then(|path| {
            match AuthConfig::load(std::path::Path::new(path)) {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::error!("failed to load auth config: {e}");
                    None
                }
            }
        });

    let multi_repo = Arc::new(MultiRepo::new(PathBuf::from(&base_path)));

    let state = AppState {
        multi_repo: multi_repo.clone(),
        auth: Arc::new(Mutex::new(auth)),
    };

    // Eviction background task.
    let mr = multi_repo.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            mr.evict_idle().await;
        }
    });

    let app = Router::new()
        // Repository creation.
        .route("/backup/{group}/{repo}/", post(handler::handle_create_repo))
        // Config (singleton, no ID).
        .route("/backup/{group}/{repo}/config", get(handler::handle_get_config))
        .route("/backup/{group}/{repo}/config", post(handler::handle_post_config))
        // List blobs.
        .route("/backup/{group}/{repo}/{kind}/", get(handler::handle_list))
        // Blob CRUD with kind + hex ID.
        .route("/backup/{group}/{repo}/{kind}/{id}", get(handler::handle_get))
        .route("/backup/{group}/{repo}/{kind}/{id}", head(handler::handle_head))
        .route("/backup/{group}/{repo}/{kind}/{id}", post(handler::handle_post))
        .route("/backup/{group}/{repo}/{kind}/{id}", delete(handler::handle_delete))
        // Management.
        .route("/compact/{group}/{repo}/", post(handler::handle_compact))
        .route("/verify/{group}/{repo}/", post(handler::handle_verify))
        .with_state(state);

    info!(listen = %listen_addr, base_path = %base_path, "starting megarest");

    let listener = tokio::net::TcpListener::bind(&listen_addr)
        .await
        .expect("failed to bind");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server error");

    info!("shutting down");
    multi_repo.close().await;
}

async fn shutdown_signal() {
    tokio::signal::ctrl_c()
        .await
        .expect("failed to install signal handler");
}
