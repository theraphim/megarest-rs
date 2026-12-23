//! Server bootstrap, systemd socket activation, listener policies, SIGHUP reload, and shutdown.

use std::future::Future;
use std::os::fd::FromRawFd;
use std::os::unix::io::OwnedFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use sd_notify::NotifyState;
use socket2::{Socket, Type};
use tokio::net::{TcpListener, UnixListener};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::auth::AuthStore;
use crate::config::{Config, UiConfig};
use crate::config_store::{
    ConfigStore, ConfigStoreError, ConfigTarget, ConfigValidator, S3PollState,
};
use crate::http::handlers::{AppState, UiRouter};
use crate::http::telemetry::{HttpTelemetry, ListenerDescription, ListenerKind, ListenerPolicy};
use crate::http::{
    DynamicCertResolver, build_tls_acceptor, install_crypto_provider,
    spawn_plain_tcp_listener_with_policy, spawn_tls_tcp_listener_with_policy,
    spawn_unix_listener_with_policy,
};
use crate::peer::{
    GroupHellosFn, PeerReplicationEngine, PeerRpcHandler, PeerTransport, PeersConfig,
};
use crate::reload::{AsyncReloadHookFn, ReloadTrigger, Reloader};
use crate::storage::fd_cache::statvfs;
use crate::storage::multi_repo::StorageManager;
use crate::storage::peer_state::PeerStateStore;
use crate::telemetry;

pub struct UiSetupBundle {
    pub router: Arc<dyn UiRouter>,
    pub hook_name: &'static str,
    pub reload_hook: AsyncReloadHookFn,
}

pub type UiSetupFuture = Pin<Box<dyn Future<Output = Result<UiSetupBundle, String>> + Send>>;
pub type UiSetupFn = fn(&Config, &Arc<ConfigStore>) -> UiSetupFuture;

struct CollectedListeners {
    plain_tcp: Vec<TcpListener>,
    tls_tcp: Vec<TcpListener>,
    unix: Vec<UnixListener>,
    ui_http: Vec<TcpListener>,
    ui_unix: Vec<UnixListener>,
    portal_http: Vec<TcpListener>,
    portal_unix: Vec<UnixListener>,
    peer_udp: Vec<std::net::UdpSocket>,
    created_unix_paths: Vec<PathBuf>,
}

fn bind_unix_socket_path(path: &Path, env_name: &str) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(path);
    let ul = UnixListener::bind(path)
        .map_err(|e| format!("bind {env_name} {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
            .map_err(|e| format!("chmod {env_name} {}: {e}", path.display()))?;
    }
    Ok(ul)
}

fn collect_listeners(cfg: &Config) -> Result<CollectedListeners, String> {
    let mut out = CollectedListeners {
        plain_tcp: Vec::new(),
        tls_tcp: Vec::new(),
        unix: Vec::new(),
        ui_http: Vec::new(),
        ui_unix: Vec::new(),
        portal_http: Vec::new(),
        portal_unix: Vec::new(),
        peer_udp: Vec::new(),
        created_unix_paths: Vec::new(),
    };

    if let Ok(iter) = sd_notify::listen_fds_with_names(true) {
        for (raw_fd, fdname) in iter {
            // SAFETY: systemd passed `raw_fd` validated by `LISTEN_PID` + `LISTEN_FDS`.
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let sock = Socket::from(owned);
            sock.set_nonblocking(true)
                .map_err(|e| format!("systemd fd {raw_fd} ({fdname}) nonblocking: {e}"))?;
            let sock_type = sock
                .r#type()
                .map_err(|e| format!("systemd fd {raw_fd} ({fdname}) SO_TYPE: {e}"))?;
            let addr = sock
                .local_addr()
                .map_err(|e| format!("systemd fd {raw_fd} ({fdname}) getsockname: {e}"))?;

            if sock_type == Type::DGRAM {
                if fdname == "peer-quic" || fdname.is_empty() {
                    if cfg.peer.enabled {
                        let std_udp: std::net::UdpSocket = sock.into();
                        tracing::info!(
                            fd = raw_fd,
                            name = %fdname,
                            local_addr = ?std_udp.local_addr(),
                            "activated systemd peer QUIC UDP socket"
                        );
                        out.peer_udp.push(std_udp);
                    } else {
                        tracing::warn!(
                            fd = raw_fd,
                            name = %fdname,
                            "ignoring systemd datagram socket because MEGAREST_PEER_ENABLED=false"
                        );
                    }
                    continue;
                }
                return Err(format!(
                    "unsupported systemd datagram socket {fdname:?} (fd {raw_fd})"
                ));
            }

            if sock_type != Type::STREAM {
                return Err(format!(
                    "unsupported non-stream systemd socket {fdname:?} (fd {raw_fd})"
                ));
            }

            if fdname == "ui" {
                if cfg.ui.enabled_explicit_false {
                    return Err(
                        "systemd passed UI socket (FileDescriptorName=ui) while MEGAREST_UI_ENABLED is explicitly false"
                            .to_string(),
                    );
                }
                // Match FileDescriptorName=ui BEFORE cfg.systemd_tls so dedicated UI sockets stay cleartext.
                if addr.is_unix() {
                    let std_ul: std::os::unix::net::UnixListener = sock.into();
                    let ul = UnixListener::from_std(std_ul)
                        .map_err(|e| format!("tokio UnixListener from systemd ui fd {raw_fd}: {e}"))?;
                    tracing::info!(fd = raw_fd, name = %fdname, "activated systemd UI Unix stream socket");
                    out.ui_unix.push(ul);
                } else {
                    let std_tl: std::net::TcpListener = sock.into();
                    let tl = TcpListener::from_std(std_tl)
                        .map_err(|e| format!("tokio TcpListener from systemd ui fd {raw_fd}: {e}"))?;
                    tracing::info!(
                        fd = raw_fd,
                        name = %fdname,
                        local_addr = ?tl.local_addr(),
                        "activated systemd UI TCP stream socket (cleartext)"
                    );
                    out.ui_http.push(tl);
                }
            } else if fdname == "portal" {
                if cfg.portal.enabled_explicit_false {
                    return Err(
                        "systemd passed Portal socket (FileDescriptorName=portal) while MEGAREST_PORTAL_ENABLED is explicitly false"
                            .to_string(),
                    );
                }
                // Match FileDescriptorName=portal BEFORE cfg.systemd_tls so dedicated Portal sockets stay cleartext.
                if addr.is_unix() {
                    let std_ul: std::os::unix::net::UnixListener = sock.into();
                    let ul = UnixListener::from_std(std_ul)
                        .map_err(|e| format!("tokio UnixListener from systemd portal fd {raw_fd}: {e}"))?;
                    tracing::info!(fd = raw_fd, name = %fdname, "activated systemd Portal Unix stream socket");
                    out.portal_unix.push(ul);
                } else {
                    let std_tl: std::net::TcpListener = sock.into();
                    let tl = TcpListener::from_std(std_tl)
                        .map_err(|e| format!("tokio TcpListener from systemd portal fd {raw_fd}: {e}"))?;
                    tracing::info!(
                        fd = raw_fd,
                        name = %fdname,
                        local_addr = ?tl.local_addr(),
                        "activated systemd Portal TCP stream socket (cleartext)"
                    );
                    out.portal_http.push(tl);
                }
            } else if addr.is_unix() {
                let std_ul: std::os::unix::net::UnixListener = sock.into();
                let ul = UnixListener::from_std(std_ul)
                    .map_err(|e| format!("tokio UnixListener from systemd fd {raw_fd}: {e}"))?;
                tracing::info!(fd = raw_fd, name = %fdname, "activated systemd Unix stream socket");
                out.unix.push(ul);
            } else {
                let std_tl: std::net::TcpListener = sock.into();
                let tl = TcpListener::from_std(std_tl)
                    .map_err(|e| format!("tokio TcpListener from systemd fd {raw_fd}: {e}"))?;
                let use_tls = fdname == "https" || (cfg.systemd_tls && fdname != "http");
                tracing::info!(
                    fd = raw_fd,
                    name = %fdname,
                    tls = use_tls,
                    local_addr = ?tl.local_addr(),
                    "activated systemd TCP stream socket"
                );
                if use_tls {
                    out.tls_tcp.push(tl);
                } else {
                    out.plain_tcp.push(tl);
                }
            }
        }
    }

    for addr_str in &cfg.listen_http {
        let std_tl = std::net::TcpListener::bind(addr_str)
            .map_err(|e| format!("bind MEGAREST_LISTEN_HTTP {addr_str}: {e}"))?;
        std_tl
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking {addr_str}: {e}"))?;
        out.plain_tcp.push(
            TcpListener::from_std(std_tl)
                .map_err(|e| format!("tokio TcpListener {addr_str}: {e}"))?,
        );
    }

    for addr_str in &cfg.listen_https {
        let std_tl = std::net::TcpListener::bind(addr_str)
            .map_err(|e| format!("bind MEGAREST_LISTEN_HTTPS {addr_str}: {e}"))?;
        std_tl
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking {addr_str}: {e}"))?;
        out.tls_tcp.push(
            TcpListener::from_std(std_tl)
                .map_err(|e| format!("tokio TcpListener {addr_str}: {e}"))?,
        );
    }

    for path in &cfg.listen_unix {
        let ul = bind_unix_socket_path(path, "MEGAREST_LISTEN_UNIX")?;
        out.unix.push(ul);
        out.created_unix_paths.push(path.clone());
    }

    for addr_str in &cfg.ui.listen_http {
        let std_tl = std::net::TcpListener::bind(addr_str)
            .map_err(|e| format!("bind MEGAREST_LISTEN_UI_HTTP {addr_str}: {e}"))?;
        std_tl
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking {addr_str}: {e}"))?;
        out.ui_http.push(
            TcpListener::from_std(std_tl)
                .map_err(|e| format!("tokio TcpListener {addr_str}: {e}"))?,
        );
    }

    for path in &cfg.ui.listen_unix {
        let ul = bind_unix_socket_path(path, "MEGAREST_LISTEN_UI_UNIX")?;
        out.ui_unix.push(ul);
        out.created_unix_paths.push(path.clone());
    }

    if cfg.portal.enabled_explicit_false
        && (!cfg.portal.listen_http.is_empty() || !cfg.portal.listen_unix.is_empty())
    {
        return Err(
            "MEGAREST_PORTAL_ENABLED=false cannot be combined with dedicated portal listeners"
                .to_string(),
        );
    }

    for addr_str in &cfg.portal.listen_http {
        let std_tl = std::net::TcpListener::bind(addr_str)
            .map_err(|e| format!("bind MEGAREST_LISTEN_PORTAL_HTTP {addr_str}: {e}"))?;
        std_tl
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking {addr_str}: {e}"))?;
        out.portal_http.push(
            TcpListener::from_std(std_tl)
                .map_err(|e| format!("tokio TcpListener {addr_str}: {e}"))?,
        );
    }

    for path in &cfg.portal.listen_unix {
        let ul = bind_unix_socket_path(path, "MEGAREST_LISTEN_PORTAL_UNIX")?;
        out.portal_unix.push(ul);
        out.created_unix_paths.push(path.clone());
    }

    if cfg.peer.enabled {
        for addr_str in &cfg.peer.listen_quic {
            let std_udp = std::net::UdpSocket::bind(addr_str)
                .map_err(|e| format!("bind MEGAREST_LISTEN_PEER_QUIC {addr_str}: {e}"))?;
            std_udp
                .set_nonblocking(true)
                .map_err(|e| format!("nonblocking peer UDP {addr_str}: {e}"))?;
            out.peer_udp.push(std_udp);
        }
    }

    if out.plain_tcp.is_empty() && out.tls_tcp.is_empty() && out.unix.is_empty() {
        let std_tl = std::net::TcpListener::bind("127.0.0.1:18183")
            .map_err(|e| format!("bind default 127.0.0.1:18183: {e}"))?;
        std_tl
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking default 127.0.0.1:18183: {e}"))?;
        out.plain_tcp.push(
            TcpListener::from_std(std_tl)
                .map_err(|e| format!("tokio default TcpListener: {e}"))?,
        );
    }

    Ok(out)
}

pub fn compute_main_ui_policy(ui: &UiConfig, has_dedicated_ui: bool) -> (bool, bool) {
    if has_dedicated_ui {
        let on_main = ui.enabled && ui.on_main;
        (on_main, on_main)
    } else {
        let plain_and_unix = ui.enabled;
        let tls = ui.enabled && ui.on_main;
        (plain_and_unix, tls)
    }
}

fn format_unix_addr(ul: &UnixListener) -> String {
    match ul.local_addr() {
        Ok(addr) => match addr.as_pathname() {
            Some(p) => format!("unix:{}", p.display()),
            None => "unix:<unnamed>".to_string(),
        },
        Err(_) => "unix:<unknown>".to_string(),
    }
}

fn build_listener_descriptions(
    listeners: &CollectedListeners,
    allow_ui_plain: bool,
    allow_ui_tls: bool,
    allow_portal_on_main: bool,
) -> Vec<ListenerDescription> {
    let mut out = Vec::new();
    for tl in &listeners.plain_tcp {
        if let Ok(addr) = tl.local_addr() {
            out.push(ListenerDescription {
                address: addr.to_string(),
                kind: ListenerKind::Http,
                policy: ListenerPolicy::main_storage(ListenerKind::Http, allow_ui_plain)
                    .with_portal(allow_portal_on_main),
            });
        }
    }
    for tl in &listeners.tls_tcp {
        if let Ok(addr) = tl.local_addr() {
            out.push(ListenerDescription {
                address: addr.to_string(),
                kind: ListenerKind::Https,
                policy: ListenerPolicy::main_storage(ListenerKind::Https, allow_ui_tls)
                    .with_portal(allow_portal_on_main),
            });
        }
    }
    for ul in &listeners.unix {
        out.push(ListenerDescription {
            address: format_unix_addr(ul),
            kind: ListenerKind::Unix,
            policy: ListenerPolicy::main_storage(ListenerKind::Unix, allow_ui_plain)
                .with_portal(allow_portal_on_main),
        });
    }
    for tl in &listeners.ui_http {
        if let Ok(addr) = tl.local_addr() {
            out.push(ListenerDescription {
                address: addr.to_string(),
                kind: ListenerKind::UiHttp,
                policy: ListenerPolicy::ui_only(ListenerKind::UiHttp),
            });
        }
    }
    for ul in &listeners.ui_unix {
        out.push(ListenerDescription {
            address: format_unix_addr(ul),
            kind: ListenerKind::UiUnix,
            policy: ListenerPolicy::ui_only(ListenerKind::UiUnix),
        });
    }
    for tl in &listeners.portal_http {
        if let Ok(addr) = tl.local_addr() {
            out.push(ListenerDescription {
                address: addr.to_string(),
                kind: ListenerKind::PortalHttp,
                policy: ListenerPolicy::portal_only(ListenerKind::PortalHttp),
            });
        }
    }
    for ul in &listeners.portal_unix {
        out.push(ListenerDescription {
            address: format_unix_addr(ul),
            kind: ListenerKind::PortalUnix,
            policy: ListenerPolicy::portal_only(ListenerKind::PortalUnix),
        });
    }
    out
}

fn send_sd_status(states: &[NotifyState<'_>]) {
    let _ = sd_notify::notify(false, states);
}

fn format_serving_status(storage: &StorageManager) -> String {
    let all = storage.all_repo_stats();
    let open = storage.local().open_count_sync();
    format!("Serving ({} repos, {} open local)", all.len(), open)
}

pub async fn serve(
    config_env_file: Option<&Path>,
    ui_setup: Option<UiSetupFn>,
) -> Result<(), Box<dyn std::error::Error>> {
    install_crypto_provider();

    let cfg = Config::from_env_file_and_env(config_env_file)?;
    telemetry::init_tracing(&cfg.log_level);
    let _ = telemetry::init_prometheus();

    send_sd_status(&[
        NotifyState::ExtendTimeoutUsec(30_000_000),
        NotifyState::Status("Loading configuration and opening storage..."),
    ]);

    let peer_state = open_peer_state_if_enabled(&cfg)?;
    let (peers_handle, local_node_name): (Arc<ArcSwap<Option<PeersConfig>>>, Option<String>) =
        if cfg.peer.enabled {
            let peers_path = cfg
                .peer
                .peers_file
                .as_deref()
                .ok_or("MEGAREST_PEER_ENABLED=true requires MEGAREST_PEERS_FILE")?;
            let peers_cfg = PeersConfig::load_from_file(peers_path).map_err(|e| {
                format!(
                    "failed to load MEGAREST_PEERS_FILE {}: {e}",
                    peers_path.display()
                )
            })?;
            let node_name = peers_cfg.node_name.clone();
            (
                Arc::new(ArcSwap::from_pointee(Some(peers_cfg))),
                Some(node_name),
            )
        } else {
            (Arc::new(ArcSwap::from_pointee(None)), None)
        };
    let mut validator = ConfigValidator::new(
        cfg.storage.base_path.clone(),
        cfg.storage.pack_target_size,
        cfg.config_s3.clone(),
    )
    .with_bcachefs_defaults(
        cfg.storage.bcachefs_default_schedule,
        cfg.storage.bcachefs_default_retention.clone(),
    );
    if local_node_name.is_some() {
        validator = validator.with_peers_config(local_node_name, Arc::clone(&peers_handle));
    }
    let config_store = if let Some(ref s3_cfg) = cfg.config_s3 {
        ConfigStore::s3_from_config(s3_cfg, validator)?
    } else if let Some(ref ps) = peer_state {
        ConfigStore::local_with_peer(
            cfg.auth_config_file.clone(),
            cfg.ui.users_file.clone(),
            Arc::clone(ps),
            validator,
        )
    } else {
        ConfigStore::local(
            cfg.auth_config_file.clone(),
            cfg.ui.users_file.clone(),
            validator,
        )
    };

    let cfg_snap = config_store.load(ConfigTarget::Config).await?;
    let compiled_auth = config_store.compile_auth_from_str(&cfg_snap.raw_toml)?;
    let ui_snap_opt = match config_store.load(ConfigTarget::UiUsers).await {
        Ok(s) => Some(s),
        Err(ConfigStoreError::NotFound(_)) => None,
        Err(err) => return Err(Box::new(err)),
    };
    if peer_state.is_some() {
        config_store.sync_startup_peer_meta(ConfigTarget::Config, Some(&cfg_snap))?;
        config_store.sync_startup_peer_meta(ConfigTarget::UiUsers, ui_snap_opt.as_ref())?;
    }
    let initial_s3_poll_state = S3PollState::from_initial(&cfg_snap, ui_snap_opt.as_ref());

    tracing::info!(
        backend = config_store.backend_kind().as_str(),
        source = %config_store.target_display(ConfigTarget::Config),
        groups = compiled_auth.groups.len(),
        global_users = compiled_auth.global_users.len(),
        "loaded auth and group configuration"
    );

    let root_cancel = CancellationToken::new();
    let stateless_s3 = cfg.config_s3.is_some() && !cfg.peer.enabled && compiled_auth.is_all_s3();
    let storage = Arc::new(if stateless_s3 {
        tracing::info!("stateless S3 mode active (zero local persistent disk required)");
        StorageManager::open_stateless_s3(cfg.storage.clone(), root_cancel.clone())?
    } else {
        StorageManager::open(cfg.storage.clone(), root_cancel.clone())?
    });
    let auth = Arc::new(AuthStore::new(compiled_auth, cfg.auth_cache_ttl));

    storage.sync_groups(&auth.snapshot(), true).await?;
    storage.spawn_background_tasks().await;
    storage.spawn_snapshot_tasks(Arc::clone(&auth)).await;

    let mut listeners = collect_listeners(&cfg)?;

    let cert_resolver = if !listeners.tls_tcp.is_empty() {
        let cert_p = cfg
            .tls_cert_file
            .as_deref()
            .ok_or("TLS listener enabled but MEGAREST_TLS_CERT_FILE is not set")?;
        let key_p = cfg
            .tls_key_file
            .as_deref()
            .ok_or("TLS listener enabled but MEGAREST_TLS_KEY_FILE is not set")?;
        Some(Arc::new(DynamicCertResolver::from_pem_files(cert_p, key_p)?))
    } else {
        None
    };

    let has_dedicated_ui = !listeners.ui_http.is_empty() || !listeners.ui_unix.is_empty();
    let has_dedicated_portal =
        !listeners.portal_http.is_empty() || !listeners.portal_unix.is_empty();
    let (allow_ui_plain, allow_ui_tls) = compute_main_ui_policy(&cfg.ui, has_dedicated_ui);
    let allow_portal_on_main = cfg.portal.enabled;
    let listener_descriptions = build_listener_descriptions(
        &listeners,
        allow_ui_plain,
        allow_ui_tls,
        allow_portal_on_main,
    );

    let tls_target = cert_resolver.as_ref().and_then(|r| {
        Some((
            Arc::clone(r),
            cfg.tls_cert_file.clone()?,
            cfg.tls_key_file.clone()?,
        ))
    });
    let reloader = Arc::new(Reloader::with_config_store(
        Arc::clone(&auth),
        Arc::clone(&storage),
        Arc::clone(&config_store),
        tls_target,
    ));
    config_store.attach_reloader(&reloader);

    let http_telemetry = Arc::new(HttpTelemetry::new(cfg.ui.slow_request_threshold));
    let (shut_tx, shut_rx) = watch::channel(false);

    let mut app_state = AppState::new(
        Arc::clone(&storage),
        Arc::clone(&auth),
        Arc::clone(&reloader),
        http_telemetry,
        Arc::new(cfg.ui.clone()),
        listener_descriptions,
        shut_rx.clone(),
        Some(Arc::new(cfg.redacted_summary())),
    )
    .with_portal_config(Arc::new(cfg.portal.clone()));

    let ui_active = has_dedicated_ui || cfg.ui.enabled;
    if ui_active && let Some(setup_fn) = ui_setup {
        let bundle = setup_fn(&cfg, &config_store).await?;
        reloader.register_async_hook(bundle.hook_name, bundle.reload_hook);
        app_state = app_state.with_ui_router(bundle.router);
    }

    let portal_active = has_dedicated_portal || cfg.portal.enabled;
    if portal_active {
        let portal_handler = crate::portal::setup_portal(&cfg, &config_store).await?;
        app_state = app_state.with_portal_router(portal_handler);
    }

    let (peer_transport, peer_replicator) = if let Some(ref ps) = peer_state {
        let free_storage = Arc::clone(&storage);
        let free_fn = Arc::new(move || free_storage.cached_free_bytes());
        let repl = PeerReplicationEngine::new(
            cfg.peer.clone(),
            Arc::clone(&peers_handle),
            Arc::clone(ps),
            Arc::clone(&storage),
            Arc::clone(&auth),
        );
        repl.attach_config_sync(Arc::clone(&config_store), Arc::clone(&reloader));
        config_store.attach_peer_replicator(&repl);
        let repl_for_hello = Arc::downgrade(&repl);
        let group_hellos_fn: GroupHellosFn = Arc::new(move |peer_name: &str| {
            repl_for_hello
                .upgrade()
                .map(|r| r.build_group_hellos_for_peer(peer_name))
                .unwrap_or_default()
        });
        let pt = PeerTransport::start(
            cfg.peer.clone(),
            Arc::clone(&peers_handle),
            Arc::clone(ps),
            std::mem::take(&mut listeners.peer_udp),
            free_fn,
            group_hellos_fn,
            Arc::clone(&repl) as Arc<dyn PeerRpcHandler>,
            root_cancel.child_token(),
        )
        .await?;
        repl.attach_transport(&pt);
        repl.spawn_background_tasks().await;
        if let Some(peers_path) = cfg.peer.peers_file.clone() {
            let hook_pt = Arc::clone(&pt);
            let hook_repl = Arc::clone(&repl);
            reloader.register_pre_config_hook(
                "peers",
                Arc::new(move || {
                    let path = peers_path.clone();
                    let pt = Arc::clone(&hook_pt);
                    let repl = Arc::clone(&hook_repl);
                    Box::pin(async move {
                        let new_peers = PeersConfig::load_from_file(&path)
                            .map_err(|e| format!("load peers file {}: {e}", path.display()))?;
                        let diff = pt.reload_peers(&new_peers).await?;
                        for removed in &diff.removed {
                            telemetry::zero_removed_peer_metrics(removed);
                        }
                        repl.on_peers_reloaded();
                        Ok(format!(
                            "reloaded {} peers (added={}, removed={}, repinned={}, endpoint_changed={}, policy_updated={})",
                            new_peers.peers.len(),
                            diff.added.len(),
                            diff.removed.len(),
                            diff.repinned.len(),
                            diff.endpoint_changed.len(),
                            diff.policy_updated.len()
                        ))
                    })
                }),
            );
        }
        tracing::info!(
            node_id = %hex::encode(ps.node_meta().node_id),
            configured_peers = pt.peer_names().len(),
            local_addrs = ?pt.local_addrs(),
            "started PQC QUIC peer transport and replication engine"
        );
        (Some(pt), Some(repl))
    } else {
        (None, None)
    };

    let upkeep_storage = Arc::clone(&storage);
    let upkeep_auth = Arc::clone(&auth);
    let upkeep_peer = peer_transport.clone();
    let upkeep_repl = peer_replicator.clone();
    let upkeep_hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        telemetry::refresh_storage_metrics(&upkeep_storage, &upkeep_auth);
        let statuses = upkeep_peer
            .as_ref()
            .map(|pt| pt.all_statuses())
            .unwrap_or_default();
        if upkeep_peer.is_some() {
            telemetry::refresh_all_peer_metrics(&statuses);
        }
        if let Some(ref repl) = upkeep_repl {
            telemetry::refresh_replication_metrics(&repl.metrics_snapshot());
            telemetry::refresh_peer_pipeline_metrics(&repl.pipeline_stage_snapshot());
            telemetry::refresh_group_replication_metrics(
                &upkeep_auth.snapshot(),
                repl,
                &statuses,
            );
        }
    });
    telemetry::register_upkeep_hook(&upkeep_hook);

    if let Some(ref repl) = peer_replicator {
        app_state = app_state.with_peer_replicator(Arc::clone(repl));
    }

    let s3_poll_cancel = root_cancel.child_token();
    let s3_poll_handle = config_store.spawn_s3_poll_loop(
        initial_s3_poll_state,
        Arc::clone(&reloader),
        s3_poll_cancel.clone(),
    );

    let state = Arc::new(app_state);
    let mut listener_handles = Vec::new();
    let plain_policy =
        ListenerPolicy::main_storage(ListenerKind::Http, allow_ui_plain).with_portal(allow_portal_on_main);
    let tls_policy =
        ListenerPolicy::main_storage(ListenerKind::Https, allow_ui_tls).with_portal(allow_portal_on_main);
    let unix_policy =
        ListenerPolicy::main_storage(ListenerKind::Unix, allow_ui_plain).with_portal(allow_portal_on_main);
    let ui_http_policy = ListenerPolicy::ui_only(ListenerKind::UiHttp);
    let ui_unix_policy = ListenerPolicy::ui_only(ListenerKind::UiUnix);
    let portal_http_policy = ListenerPolicy::portal_only(ListenerKind::PortalHttp);
    let portal_unix_policy = ListenerPolicy::portal_only(ListenerKind::PortalUnix);

    for tl in listeners.plain_tcp {
        if let Ok(addr) = tl.local_addr() {
            tracing::info!(%addr, allow_ui = allow_ui_plain, proto = "http+h2c", "listening");
        }
        listener_handles.push(spawn_plain_tcp_listener_with_policy(
            tl,
            Arc::clone(&state),
            shut_rx.clone(),
            plain_policy,
        ));
    }

    if !listeners.tls_tcp.is_empty() {
        let acceptor = build_tls_acceptor(Arc::clone(cert_resolver.as_ref().unwrap()))?;
        for tl in listeners.tls_tcp {
            if let Ok(addr) = tl.local_addr() {
                tracing::info!(%addr, allow_ui = allow_ui_tls, proto = "https+h2", "listening");
            }
            listener_handles.push(spawn_tls_tcp_listener_with_policy(
                tl,
                acceptor.clone(),
                Arc::clone(&state),
                shut_rx.clone(),
                tls_policy,
            ));
        }
    }

    for ul in listeners.unix {
        if let Ok(addr) = ul.local_addr() {
            tracing::info!(?addr, allow_ui = allow_ui_plain, proto = "unix+h2c", "listening");
        }
        listener_handles.push(spawn_unix_listener_with_policy(
            ul,
            Arc::clone(&state),
            shut_rx.clone(),
            unix_policy,
        ));
    }

    for tl in listeners.ui_http {
        if let Ok(addr) = tl.local_addr() {
            tracing::info!(%addr, ui_only = true, proto = "http+h2c", "listening (UI)");
        }
        listener_handles.push(spawn_plain_tcp_listener_with_policy(
            tl,
            Arc::clone(&state),
            shut_rx.clone(),
            ui_http_policy,
        ));
    }

    for ul in listeners.ui_unix {
        if let Ok(addr) = ul.local_addr() {
            tracing::info!(?addr, ui_only = true, proto = "unix+h2c", "listening (UI)");
        }
        listener_handles.push(spawn_unix_listener_with_policy(
            ul,
            Arc::clone(&state),
            shut_rx.clone(),
            ui_unix_policy,
        ));
    }

    for tl in listeners.portal_http {
        if let Ok(addr) = tl.local_addr() {
            tracing::info!(%addr, portal_only = true, proto = "http+h2c", "listening (Portal)");
        }
        listener_handles.push(spawn_plain_tcp_listener_with_policy(
            tl,
            Arc::clone(&state),
            shut_rx.clone(),
            portal_http_policy,
        ));
    }

    for ul in listeners.portal_unix {
        if let Ok(addr) = ul.local_addr() {
            tracing::info!(?addr, portal_only = true, proto = "unix+h2c", "listening (Portal)");
        }
        listener_handles.push(spawn_unix_listener_with_policy(
            ul,
            Arc::clone(&state),
            shut_rx.clone(),
            portal_unix_policy,
        ));
    }

    // Register signal handlers BEFORE sending READY=1: systemd (v257+) with
    // Type=notify-reload inspects SigCgt on READY=1 and refuses startup if SIGHUP
    // is not yet caught.
    let mut sighup = signal(SignalKind::hangup())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let initial_status = format_serving_status(&storage);
    send_sd_status(&[NotifyState::Ready, NotifyState::Status(&initial_status)]);

    let mut wd_usec = 0u64;
    let wd_enabled = sd_notify::watchdog_enabled(true, &mut wd_usec);
    let wd_storage = Arc::clone(&storage);
    let wd_config_store = Arc::clone(&config_store);
    let wd_base = cfg.storage.base_path.clone();
    let mut wd_shut = shut_rx.clone();
    let mut last_status = initial_status;
    let wd_task = tokio::spawn(async move {
        let tick = if wd_enabled && wd_usec > 0 {
            Duration::from_micros((wd_usec / 2).max(500_000)).min(Duration::from_secs(5))
        } else {
            Duration::from_secs(5)
        };
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = wd_shut.changed() => {
                    if *wd_shut.borrow() {
                        break;
                    }
                }
            }
            telemetry::run_metrics_upkeep();
            let cur_status = format_serving_status(&wd_storage);
            if wd_enabled {
                let ok = if wd_storage.is_stateless_s3() {
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        wd_config_store.health_probe(),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok())
                } else {
                    let p = wd_base.clone();
                    tokio::task::spawn_blocking(move || statvfs(&p))
                        .await
                        .is_ok_and(|r| r.is_ok())
                };
                if ok {
                    send_sd_status(&[NotifyState::Watchdog, NotifyState::Status(&cur_status)]);
                    last_status = cur_status;
                } else {
                    tracing::error!("storage probe failed during watchdog check");
                    send_sd_status(&[NotifyState::WatchdogTrigger]);
                }
            } else if cur_status != last_status {
                send_sd_status(&[NotifyState::Status(&cur_status)]);
                last_status = cur_status;
            }
        }
    });

    loop {
        tokio::select! {
            _ = sighup.recv() => {
                tracing::info!("received SIGHUP, reloading configuration");
                if let Ok(mono) = NotifyState::monotonic_usec_now() {
                    send_sd_status(&[
                        NotifyState::Reloading,
                        mono,
                        NotifyState::Status("Reloading configuration..."),
                    ]);
                } else {
                    send_sd_status(&[
                        NotifyState::Reloading,
                        NotifyState::Status("Reloading configuration..."),
                    ]);
                }
                let _ = reloader.reload(ReloadTrigger::Sighup).await;
                let cur_status = format_serving_status(&storage);
                send_sd_status(&[NotifyState::Ready, NotifyState::Status(&cur_status)]);
            }
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM, shutting down gracefully");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("received SIGINT, shutting down gracefully");
                break;
            }
        }
    }

    send_sd_status(&[
        NotifyState::Stopping,
        NotifyState::Status("Draining HTTP listeners..."),
    ]);
    let _ = shut_tx.send(true);
    s3_poll_cancel.cancel();
    for h in listener_handles {
        let _ = h.await;
    }
    let _ = wd_task.await;
    if let Some(h) = s3_poll_handle {
        let _ = h.await;
    }

    send_sd_status(&[
        NotifyState::Stopping,
        NotifyState::Status("Stopping peer transport and flushing storage..."),
    ]);
    if let Some(ref repl) = peer_replicator {
        repl.cancel();
    }
    if let Some(pt) = peer_transport {
        pt.shutdown().await;
    }
    if let Some(repl) = peer_replicator {
        repl.shutdown().await;
    }
    storage.shutdown().await;

    for p in listeners.created_unix_paths {
        let _ = std::fs::remove_file(p);
    }
    send_sd_status(&[
        NotifyState::Stopping,
        NotifyState::Status("Shutdown complete"),
    ]);
    Ok(())
}

fn open_peer_state_if_enabled(cfg: &Config) -> Result<Option<Arc<PeerStateStore>>, String> {
    if !cfg.peer.enabled {
        return Ok(None);
    }
    let store = PeerStateStore::open_existing(&cfg.storage.base_path)
        .map_err(|e| format!("failed to open cluster peer state: {e}"))?;
    Ok(Some(Arc::new(store)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::peer_state::PEER_STATE_FILENAME;

    #[test]
    fn open_peer_state_if_enabled_respects_single_node_and_mount_guard() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.storage.base_path = dir.path().to_path_buf();

        // Single-node default never opens or creates .peer-state.redb.
        cfg.peer.enabled = false;
        assert!(open_peer_state_if_enabled(&cfg).unwrap().is_none());
        assert!(!dir.path().join(PEER_STATE_FILENAME).exists());

        // Peer enabled on uninitialized directory fails fast without creating a DB.
        cfg.peer.enabled = true;
        let err = open_peer_state_if_enabled(&cfg)
            .err()
            .expect("peer.enabled=true without .peer-state.redb must fail startup");
        assert!(err.contains("peer init"), "unexpected error: {err}");
        assert!(!dir.path().join(PEER_STATE_FILENAME).exists());

        // After explicit initialization, startup succeeds and returns the store.
        let init = PeerStateStore::init_on_base_path(dir.path()).unwrap();
        drop(init);
        assert!(open_peer_state_if_enabled(&cfg).unwrap().is_some());
    }

    #[tokio::test]
    async fn collect_listeners_binds_peer_udp_only_when_peer_enabled() {
        let mut cfg = Config {
            listen_http: vec!["127.0.0.1:0".to_string()],
            peer: crate::config::PeerConfig {
                listen_quic: vec!["127.0.0.1:0".to_string()],
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };

        let single = collect_listeners(&cfg).unwrap();
        assert!(single.peer_udp.is_empty());

        cfg.peer.enabled = true;
        let peered = collect_listeners(&cfg).unwrap();
        assert_eq!(peered.peer_udp.len(), 1);
    }

    #[test]
    fn compute_main_ui_policy_truth_table() {
        let mut ui = UiConfig::default();
        assert_eq!(compute_main_ui_policy(&ui, false), (false, false));
        assert_eq!(compute_main_ui_policy(&ui, true), (false, false));

        ui.enabled = true;
        ui.on_main = false;
        assert_eq!(compute_main_ui_policy(&ui, false), (true, false));
        assert_eq!(compute_main_ui_policy(&ui, true), (false, false));

        ui.on_main = true;
        assert_eq!(compute_main_ui_policy(&ui, false), (true, true));
        assert_eq!(compute_main_ui_policy(&ui, true), (true, true));
    }

    #[tokio::test]
    async fn collect_listeners_binds_portal_http_and_unix_with_portal_only_policy() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("portal.sock");
        let cfg = Config {
            listen_http: vec!["127.0.0.1:0".to_string()],
            portal: crate::config::PortalConfig {
                enabled: false,
                listen_http: vec!["127.0.0.1:0".to_string()],
                listen_unix: vec![sock_path.clone()],
                ..Default::default()
            },
            ..Default::default()
        };

        let listeners = collect_listeners(&cfg).unwrap();
        assert_eq!(listeners.portal_http.len(), 1);
        assert_eq!(listeners.portal_unix.len(), 1);
        assert!(sock_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o666, "expected 0666 mode on portal unix socket");
        }

        let descs = build_listener_descriptions(&listeners, false, false, false);
        assert!(descs.iter().any(|d| d.kind == ListenerKind::PortalHttp
            && d.policy.portal_only
            && d.policy.allow_portal
            && !d.policy.allow_ui));
        assert!(descs.iter().any(|d| d.kind == ListenerKind::PortalUnix
            && d.policy.portal_only
            && d.policy.allow_portal
            && !d.policy.allow_ui));
        assert!(descs.iter().any(|d| d.kind == ListenerKind::Http
            && !d.policy.portal_only
            && !d.policy.allow_portal));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn collect_listeners_binds_main_unix_socket_with_0666_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("server.sock");
        let cfg = Config {
            listen_unix: vec![sock_path.clone()],
            ..Default::default()
        };

        let listeners = collect_listeners(&cfg).unwrap();
        assert_eq!(listeners.unix.len(), 1);
        assert!(listeners.plain_tcp.is_empty());
        assert!(sock_path.exists());

        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666, "expected 0666 mode on main unix socket");
    }
}
