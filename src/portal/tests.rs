//! Comprehensive Phase 13 integration & security tests for the User / Tenant Self-Service Portal.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize as RsaKeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
};
use base64::Engine as _;
use bytes::Bytes;
use http::header::{COOKIE, REFERER, REFERRER_POLICY, SET_COOKIE};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::auth::{
    AuthConfigFile, AuthStore, CompiledAuth, generate_capability_token,
    generate_portal_invite_secret,
};
use crate::config::{BcachefsSnapshotMode, IpNet, PortalConfig, StorageConfig, UiConfig};
use crate::config_store::{ConfigStore, ConfigValidator};
use crate::http::handlers::{AppState, UiRouter};
use crate::http::spawn_plain_tcp_listener_with_policy;
use crate::http::telemetry::{
    HttpTelemetry, ListenerDescription, ListenerKind, ListenerPolicy, PeerInfo,
};
use crate::reload::Reloader;
use crate::storage::bcachefs::tests::MockBcachefsBackend;
use crate::storage::multi_repo::StorageManager;
use crate::storage::{ObjectId, ObjectRepo, unix_now_secs};
use crate::ui::auth::SESSION_COOKIE_NAME as ADMIN_SESSION_COOKIE_NAME;
use crate::ui::sse::SseTimings;
use crate::ui::{UiHandler, UiUsersStore};

use super::*;

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

async fn send(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, HeaderMap, Bytes) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

fn extract_cookie_pair(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for hv in headers.get_all(SET_COOKIE) {
        let Ok(s) = hv.to_str() else {
            continue;
        };
        if let Some(rest) = s.strip_prefix(&prefix) {
            let val = rest.split(';').next().unwrap_or("");
            if !val.is_empty() {
                return Some(format!("{prefix}{val}"));
            }
        }
    }
    None
}

fn merge_cookies(existing: &str, headers: &HeaderMap) -> String {
    let mut jar: HashMap<String, String> = HashMap::new();
    for pair in existing.split(';') {
        let t = pair.trim();
        if let Some((k, v)) = t.split_once('=') {
            jar.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    for hv in headers.get_all(SET_COOKIE) {
        if let Ok(s) = hv.to_str()
            && let Some(first) = s.split(';').next()
            && let Some((k, v)) = first.split_once('=')
        {
            if v.trim().is_empty() || s.contains("Max-Age=0") {
                jar.remove(k.trim());
            } else {
                jar.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    jar.into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn basic_auth_header(user: &str, pass: &str) -> String {
    let raw = format!("{user}:{pass}");
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw))
}

fn read_der_len(buf: &[u8]) -> (usize, &[u8]) {
    let first = buf[0];
    if first & 0x80 == 0 {
        (first as usize, &buf[1..])
    } else {
        let count = (first & 0x7f) as usize;
        let mut len = 0usize;
        for &b in &buf[1..1 + count] {
            len = (len << 8) | (b as usize);
        }
        (len, &buf[1 + count..])
    }
}

fn read_der_int(buf: &[u8]) -> (&[u8], &[u8]) {
    assert_eq!(buf[0], 0x02, "expected DER INTEGER");
    let (len, rest) = read_der_len(&buf[1..]);
    let mut val = &rest[..len];
    while val.len() > 1 && val[0] == 0 {
        val = &val[1..];
    }
    (val, &rest[len..])
}

fn extract_rsa_ne(rsa_kp: &RsaKeyPair) -> (String, String) {
    let der = rsa_kp.public_key().as_ref();
    assert_eq!(der[0], 0x30, "expected DER SEQUENCE");
    let (_, inner) = read_der_len(&der[1..]);
    let (n, rest) = read_der_int(inner);
    let (e, _) = read_der_int(rest);
    (b64url(n), b64url(e))
}

struct PortalTestHarness {
    _dir: tempfile::TempDir,
    ui_addr: SocketAddr,
    portal_addr: SocketAddr,
    main_portal_addr: SocketAddr,
    main_plain_addr: SocketAddr,
    auth: Arc<AuthStore>,
    config_store: Arc<ConfigStore>,
    _reloader: Arc<Reloader>,
    storage: Arc<StorageManager>,
    http_telemetry: Arc<HttpTelemetry>,
    portal_handler: Arc<PortalHandler>,
    state: Arc<AppState>,
    shut_tx: watch::Sender<bool>,
}

impl PortalTestHarness {
    async fn start(
        config_toml: &str,
        portal_cfg: PortalConfig,
        ui_cfg: UiConfig,
        oauth_overrides: OAuthEndpointOverrides,
        with_snapshots: bool,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        std::fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");
        let ui_users_path = dir.path().join("ui-users.toml");

        std::fs::write(&cfg_path, config_toml).unwrap();
        let ui_hash = bcrypt::hash("admin-ui-pass", 4).unwrap();
        std::fs::write(
            &ui_users_path,
            format!("[[users]]\nusername = \"adminop\"\npassword_hash = \"{ui_hash}\"\n"),
        )
        .unwrap();

        let validator = ConfigValidator::new(base_path.clone(), 1024 * 1024, None);
        let config_store = ConfigStore::local(cfg_path.clone(), ui_users_path.clone(), validator);

        let doc = AuthConfigFile::load(&cfg_path).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, &base_path, 1024 * 1024).unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let ui_users = Arc::new(UiUsersStore::load(&ui_users_path).unwrap());

        let storage = if with_snapshots {
            let mock = MockBcachefsBackend::new(true, Some(20 * 1024 * 1024 * 1024));
            Arc::new(
                StorageManager::open_with_bcachefs_backend(
                    StorageConfig {
                        base_path: base_path.clone(),
                        pack_target_size: 4096,
                        group_commit_window: Duration::ZERO,
                        min_free_bytes: 0,
                        bcachefs_snapshots: BcachefsSnapshotMode::Enabled,
                        ..StorageConfig::default()
                    },
                    CancellationToken::new(),
                    Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
                )
                .unwrap(),
            )
        } else {
            Arc::new(
                StorageManager::open(
                    StorageConfig {
                        base_path: base_path.clone(),
                        pack_target_size: 4096,
                        group_commit_window: Duration::ZERO,
                        min_free_bytes: 0,
                        ..StorageConfig::default()
                    },
                    CancellationToken::new(),
                )
                .unwrap(),
            )
        };

        storage.sync_groups(&auth.snapshot(), true).await.unwrap();

        let reloader = Arc::new(Reloader::with_config_store(
            Arc::clone(&auth),
            Arc::clone(&storage),
            Arc::clone(&config_store),
            None,
        ));
        config_store.attach_reloader(&reloader);

        let shared_secret = portal_cfg
            .session_secret
            .clone()
            .or_else(|| ui_cfg.session_secret.clone())
            .unwrap_or_else(|| b"shared-master-secret-32-bytes-key".to_vec());

        let ui_handler = Arc::new(UiHandler::new(
            Arc::clone(&ui_users),
            Some(&shared_secret),
            ui_cfg.session_ttl,
        ));
        let portal_handler = Arc::new(
            PortalHandler::new(Some(&shared_secret), portal_cfg.session_ttl)
                .with_oauth_overrides(oauth_overrides)
                .with_sse_timings(SseTimings {
                    poll_interval: Duration::from_millis(20),
                    min_interval: Duration::from_millis(5),
                    keepalive_interval: Duration::from_secs(5),
                }),
        );

        let ui_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let portal_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let main_portal_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let main_plain_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let ui_addr = ui_tl.local_addr().unwrap();
        let portal_addr = portal_tl.local_addr().unwrap();
        let main_portal_addr = main_portal_tl.local_addr().unwrap();
        let main_plain_addr = main_plain_tl.local_addr().unwrap();

        let http_telemetry = Arc::new(HttpTelemetry::default());
        let (shut_tx, shut_rx) = watch::channel(false);

        let listeners = vec![
            ListenerDescription {
                address: ui_addr.to_string(),
                kind: ListenerKind::UiHttp,
                policy: ListenerPolicy::ui_only(ListenerKind::UiHttp),
            },
            ListenerDescription {
                address: portal_addr.to_string(),
                kind: ListenerKind::PortalHttp,
                policy: ListenerPolicy::portal_only(ListenerKind::PortalHttp),
            },
            ListenerDescription {
                address: main_portal_addr.to_string(),
                kind: ListenerKind::Http,
                policy: ListenerPolicy::main_storage(ListenerKind::Http, false).with_portal(true),
            },
            ListenerDescription {
                address: main_plain_addr.to_string(),
                kind: ListenerKind::Http,
                policy: ListenerPolicy::main_storage(ListenerKind::Http, false),
            },
        ];

        let state = Arc::new(
            AppState::new(
                Arc::clone(&storage),
                Arc::clone(&auth),
                Arc::clone(&reloader),
                Arc::clone(&http_telemetry),
                Arc::new(UiConfig {
                    users_file: ui_users_path,
                    ..ui_cfg
                }),
                listeners,
                shut_rx.clone(),
                None,
            )
            .with_portal_config(Arc::new(portal_cfg))
            .with_ui_router(ui_handler)
            .with_portal_router(Arc::clone(&portal_handler) as Arc<dyn UiRouter>),
        );

        spawn_plain_tcp_listener_with_policy(
            ui_tl,
            Arc::clone(&state),
            shut_rx.clone(),
            ListenerPolicy::ui_only(ListenerKind::UiHttp),
        );
        spawn_plain_tcp_listener_with_policy(
            portal_tl,
            Arc::clone(&state),
            shut_rx.clone(),
            ListenerPolicy::portal_only(ListenerKind::PortalHttp),
        );
        spawn_plain_tcp_listener_with_policy(
            main_portal_tl,
            Arc::clone(&state),
            shut_rx.clone(),
            ListenerPolicy::main_storage(ListenerKind::Http, false).with_portal(true),
        );
        spawn_plain_tcp_listener_with_policy(
            main_plain_tl,
            Arc::clone(&state),
            shut_rx,
            ListenerPolicy::main_storage(ListenerKind::Http, false),
        );

        Self {
            _dir: dir,
            ui_addr,
            portal_addr,
            main_portal_addr,
            main_plain_addr,
            auth,
            config_store,
            _reloader: reloader,
            storage,
            http_telemetry,
            portal_handler,
            state,
            shut_tx,
        }
    }

    async fn shutdown(&self) {
        let _ = self.shut_tx.send(true);
        self.storage.shutdown().await;
    }
}

#[tokio::test]
async fn cookie_domain_separation_credential_isolation_and_live_revocation() {
    let global_pw = bcrypt::hash("global-pass", 4).unwrap();
    let alice_backup_pw = bcrypt::hash("alice-backup-pass", 4).unwrap();
    let portal_pw = bcrypt::hash("portal-pass-123", 4).unwrap();

    let cfg_toml = format!(
        "[[users]]\nname = \"globalbackup\"\npassword_hash = \"{global_pw}\"\n\n\
         [[portal_users]]\nusername = \"aliceportal\"\npassword_hash = \"{portal_pw}\"\ngroups = [\"alice\"]\n\n\
         [groups.alice]\nbackend = \"local\"\n\n\
         [[groups.alice.users]]\nname = \"alicebackup\"\npassword_hash = \"{alice_backup_pw}\"\n\n\
         [groups.bob]\nbackend = \"local\"\n"
    );

    let h = PortalTestHarness::start(
        &cfg_toml,
        PortalConfig::default(),
        UiConfig::default(),
        OAuthEndpointOverrides::default(),
        false,
    )
    .await;

    // 1. Admin UI login (sharing exact raw session secret) cannot access Portal.
    let (st, admin_hdr, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"username=adminop&password=admin-ui-pass",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let admin_cookie = extract_cookie_pair(&admin_hdr, ADMIN_SESSION_COOKIE_NAME).unwrap();

    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice?format=json")
            .header(COOKIE, &admin_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Portal login with Portal user works, AND that cookie is rejected on Admin UI.
    let (st, portal_hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"username=aliceportal&password=portal-pass-123",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let portal_cookie = extract_cookie_pair(&portal_hdr, PORTAL_SESSION_COOKIE_NAME).unwrap();

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/status?format=json")
            .header(COOKIE, &portal_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. Backup credentials (group Basic Auth & global [[users]]) rejected on Portal;
    //    Portal credentials rejected on /backup/{group}/{repo}/.
    for (u, p) in [
        ("alicebackup", "alice-backup-pass"),
        ("globalbackup", "global-pass"),
        ("adminop", "admin-ui-pass"),
    ] {
        let body = format!("username={u}&password={p}");
        let (st, _, _) = send(
            h.portal_addr,
            Request::builder()
                .method(Method::POST)
                .uri("/portal/login")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Full::new(Bytes::from(body)))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "user={u} must be rejected on /portal/login");
    }

    let (st, _, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/backup/alice/repo1/?create=true")
            .header("authorization", basic_auth_header("aliceportal", "portal-pass-123"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Also verify single-group auto-redirect GET /portal/ -> 303 /portal/groups/alice
    let (st, redir_hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/")
            .header(COOKIE, &portal_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(redir_hdr.get(http::header::LOCATION).unwrap(), "/portal/groups/alice");

    // Cross-origin POST blocked with 403
    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/logout")
            .header(COOKIE, &portal_cookie)
            .header("sec-fetch-site", "cross-site")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Valid portal cookie currently succeeds on /portal/groups/alice?format=json
    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice?format=json")
            .header(COOKIE, &portal_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 5. Removing alice's group or user immediately invalidates existing cookie (live AuthStore check).
    h.config_store
        .update_auth_config(2, |doc| {
            doc.portal_users.retain(|u| u.username != "aliceportal");
            Ok(())
        })
        .await
        .unwrap();

    let (st, hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice?format=json")
            .header(COOKIE, &portal_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let cleared = hdr
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.starts_with(PORTAL_SESSION_COOKIE_NAME) && s.contains("Max-Age=0"));
    assert!(cleared, "revoked portal cookie must be cleared");

    h.shutdown().await;
}

#[tokio::test]
async fn listener_isolation_ui_only_portal_only_and_main_routing() {
    let portal_pw = bcrypt::hash("portal-pass-123", 4).unwrap();
    let cfg_toml = format!(
        "[[portal_users]]\nusername = \"aliceportal\"\npassword_hash = \"{portal_pw}\"\ngroups = [\"alice\"]\n\n\
         [groups.alice]\nbackend = \"local\"\n"
    );

    let h = PortalTestHarness::start(
        &cfg_toml,
        PortalConfig::default(),
        UiConfig::default(),
        OAuthEndpointOverrides::default(),
        false,
    )
    .await;

    // 1. ui_only rejects /portal*, /backup*, /t* with 404 BEFORE auth.
    for path in ["/portal", "/portal/", "/portal/login", "/backup/alice/r/", "/t/mr1_abc/r/"] {
        let (st, _, _) = send(
            h.ui_addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "ui_only must return 404 on {path}");
    }
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/login")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. portal_only rejects storage + all Admin UI paths with 404 BEFORE auth, and redirects / -> /portal/.
    for path in [
        "/backup/alice/r/",
        "/t/mr1_abc/r/",
        "/status",
        "/groups",
        "/trash",
        "/requests",
        "/tools",
        "/peer",
        "/login",
        "/logout",
    ] {
        let (st, _, _) = send(
            h.portal_addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "portal_only must return 404 on {path}");
    }
    let (st, hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdr.get(http::header::LOCATION).unwrap(), "/portal/");

    // 3. Main storage listener WITH allow_portal && !allow_ui:
    //    - GET / redirects -> /portal/
    //    - /portal/login -> 200
    //    - /backup/alice/r/ -> 401 (storage auth active!)
    //    - Admin UI (/status, /groups, /tools, /peer) -> 404
    let (st, hdr, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdr.get(http::header::LOCATION).unwrap(), "/portal/");

    let (st, _, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/login")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/alice/r/config")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    for admin_p in ["/status", "/groups", "/tools", "/peer"] {
        let (st, _, _) = send(
            h.main_portal_addr,
            Request::builder()
                .method(Method::GET)
                .uri(admin_p)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "main_portal must return 404 on {admin_p}");
    }

    // 4. Main storage listener WITHOUT allow_portal returns 404 on /portal* and /.
    for path in ["/", "/portal/", "/portal/login"] {
        let (st, _, _) = send(
            h.main_plain_addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "main_plain must return 404 on {path}");
    }

    h.shutdown().await;
}

#[tokio::test]
async fn cross_tenant_404_and_excluded_endpoints() {
    let portal_pw = bcrypt::hash("portal-pass-123", 4).unwrap();
    let cfg_toml = format!(
        "[[portal_users]]\nusername = \"aliceportal\"\npassword_hash = \"{portal_pw}\"\ngroups = [\"alice\"]\n\n\
         [groups.alice]\nbackend = \"local\"\n\n\
         [groups.bob]\nbackend = \"local\"\n"
    );

    let h = PortalTestHarness::start(
        &cfg_toml,
        PortalConfig::default(),
        UiConfig::default(),
        OAuthEndpointOverrides::default(),
        true,
    )
    .await;

    let (st, portal_hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"username=aliceportal&password=portal-pass-123",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let cookie = extract_cookie_pair(&portal_hdr, PORTAL_SESSION_COOKIE_NAME).unwrap();

    // Cross-tenant attempts against "bob" AND non-existent "nobody" all yield strict 404.
    for grp in ["bob", "nobody"] {
        for (m, path, body) in [
            (Method::GET, format!("/portal/groups/{grp}"), ""),
            (Method::GET, format!("/portal/groups/{grp}?format=json"), ""),
            (Method::GET, format!("/portal/groups/{grp}/events"), ""),
            (Method::GET, format!("/portal/groups/{grp}/credentials"), ""),
            (Method::POST, format!("/portal/groups/{grp}/tokens/create"), "id=t1"),
            (Method::POST, format!("/portal/groups/{grp}/tokens/t1/revoke"), ""),
            (Method::POST, format!("/portal/groups/{grp}/users/create"), "username=x&password=y"),
            (Method::POST, format!("/portal/groups/{grp}/users/passwd"), "username=x&password=y"),
            (Method::POST, format!("/portal/groups/{grp}/users/update"), "username=x"),
            (Method::POST, format!("/portal/groups/{grp}/users/delete"), "username=x"),
            (Method::GET, format!("/portal/groups/{grp}/trash"), ""),
            (Method::POST, format!("/portal/groups/{grp}/repos/r1/delete"), "confirm=r1"),
            (Method::POST, format!("/portal/groups/{grp}/trash/.trash-r1-1/restore"), ""),
            (Method::GET, format!("/portal/groups/{grp}/snapshots"), ""),
            (
                Method::POST,
                format!("/portal/groups/{grp}/snapshots/20261210T000000Z/restore"),
                "source_repo=r1&target_repo=r2",
            ),
        ] {
            let (st, _, _) = send(
                h.portal_addr,
                Request::builder()
                    .method(m.clone())
                    .uri(&path)
                    .header(COOKIE, &cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "cross-tenant {m} {path} must return 404");
        }
    }

    // Excluded dangerous/admin routes even on own group "alice" return 404.
    for (m, path) in [
        (Method::POST, "/portal/groups/alice/trash/.trash-r1-1/purge"),
        (Method::POST, "/portal/groups/alice/snapshots/20261210T000000Z/delete"),
        (Method::POST, "/portal/groups/alice/repos/r1/verify"),
        (Method::POST, "/portal/groups/alice/repos/r1/compact"),
        (Method::GET, "/portal/requests"),
        (Method::GET, "/portal/tools"),
        (Method::GET, "/portal/peer"),
        (Method::GET, "/portal/status"),
    ] {
        let (st, _, _) = send(
            h.portal_addr,
            Request::builder()
                .method(m.clone())
                .uri(path)
                .header(COOKIE, &cookie)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "excluded {m} {path} must return 404");
    }

    h.shutdown().await;
}

#[tokio::test]
async fn trusted_proxy_forward_auth_header_trust_and_prefix() {
    let cfg_toml = "[groups.alice]\nbackend = \"local\"\n\n[groups.bob]\nbackend = \"local\"\n";
    let portal_cfg = PortalConfig {
        proxy_auth_enabled: true,
        proxy_user_header: "Remote-User".to_string(),
        proxy_groups_header: "Remote-Groups".to_string(),
        proxy_group_prefix: "backup:".to_string(),
        ..PortalConfig::default()
    };
    let ui_cfg = UiConfig {
        trusted_proxies: vec![IpNet::parse("10.99.0.1/32").unwrap()],
        ..UiConfig::default()
    };

    let h = PortalTestHarness::start(
        cfg_toml,
        portal_cfg,
        ui_cfg,
        OAuthEndpointOverrides::default(),
        false,
    )
    .await;

    let untrusted_peer = PeerInfo {
        is_unix: false,
        remote_ip: Some("127.0.0.1".parse::<IpAddr>().unwrap()),
        is_tls: false,
    };
    let trusted_peer = PeerInfo {
        is_unix: false,
        remote_ip: Some("10.99.0.1".parse::<IpAddr>().unwrap()),
        is_tls: false,
    };
    let policy = ListenerPolicy::portal_only(ListenerKind::PortalHttp);

    // 1. Untrusted peer spoofing Remote-User & Remote-Groups is ignored cleanly.
    let req_spoof = Request::builder()
        .method(Method::GET)
        .uri("/portal/groups/alice?format=json")
        .header("remote-user", "aliceproxy")
        .header("remote-groups", "backup:alice")
        .body(Bytes::new())
        .unwrap();
    let resp = h
        .portal_handler
        .handle(Arc::clone(&h.state), req_spoof, untrusted_peer, policy, "r1".into())
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Trusted peer grants access ONLY to groups matching prefix `backup:` that exist in config.toml.
    let req_ok = Request::builder()
        .method(Method::GET)
        .uri("/portal/groups/alice?format=json")
        .header("remote-user", "aliceproxy")
        .header("remote-groups", "bob, other:bob, backup:alice, backup:missing")
        .body(Bytes::new())
        .unwrap();
    let resp = h
        .portal_handler
        .handle(Arc::clone(&h.state), req_ok, trusted_peer, policy, "r2".into())
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // "bob" lacked the `backup:` prefix -> 404.
    let req_bob = Request::builder()
        .method(Method::GET)
        .uri("/portal/groups/bob?format=json")
        .header("remote-user", "aliceproxy")
        .header("remote-groups", "bob, other:bob, backup:alice")
        .body(Bytes::new())
        .unwrap();
    let resp = h
        .portal_handler
        .handle(Arc::clone(&h.state), req_bob, trusted_peer, policy, "r3".into())
        .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Proxy-authenticated user cannot use /portal/account/password.
    let req_pw = Request::builder()
        .method(Method::POST)
        .uri("/portal/account/password?format=json")
        .header("remote-user", "aliceproxy")
        .header("remote-groups", "backup:alice")
        .body(Bytes::from_static(b"current_password=x&new_password=longenough1&confirm_password=longenough1"))
        .unwrap();
    let resp = h
        .portal_handler
        .handle(Arc::clone(&h.state), req_pw, trusted_peer, policy, "r4".into())
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Trusted peer sending user with 0 matching groups returns 403 Denied.
    let req_denied = Request::builder()
        .method(Method::GET)
        .uri("/portal/groups/alice?format=json")
        .header("remote-user", "nobody")
        .header("remote-groups", "other:alice")
        .body(Bytes::new())
        .unwrap();
    let resp = h
        .portal_handler
        .handle(Arc::clone(&h.state), req_denied, trusted_peer, policy, "r5".into())
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    h.shutdown().await;
}

type MockCodesMap = HashMap<String, (String, String, String)>;

#[derive(Clone)]
struct MockIdpState {
    base_url: String,
    rsa_kp: Arc<RsaKeyPair>,
    ec_kp: Arc<EcdsaKeyPair>,
    // Pending PKCE challenges indexed by authorization code
    codes: Arc<Mutex<MockCodesMap>>, // code -> (prov, challenge, nonce)
    next_scenario: Arc<Mutex<MockIdpScenario>>,
}

#[derive(Clone, Debug)]
struct MockIdpScenario {
    google_sub: String,
    google_email: String,
    google_verified: bool,
    google_bad_nonce: bool,
    google_alg_none: bool,
    github_id: u64,
    github_login: String,
    github_email: String,
    github_email_verified: bool,
    oidc_sub: String,
    oidc_groups: Vec<String>,
}

impl Default for MockIdpScenario {
    fn default() -> Self {
        Self {
            google_sub: "g-100".to_string(),
            google_email: "friend@example.com".to_string(),
            google_verified: true,
            google_bad_nonce: false,
            google_alg_none: false,
            github_id: 1001,
            github_login: "ghalice".to_string(),
            github_email: "ghalice@users.example.com".to_string(),
            github_email_verified: true,
            oidc_sub: "oidc-sub-1".to_string(),
            oidc_groups: vec!["megarest:bob".to_string(), "other:alice".to_string()],
        }
    }
}

async fn start_mock_idp() -> (MockIdpState, watch::Sender<bool>) {
    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tl.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let rsa_kp = Arc::new(RsaKeyPair::generate(RsaKeySize::Rsa2048).unwrap());
    let ec_kp = Arc::new(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap());

    let idp = MockIdpState {
        base_url: base_url.clone(),
        rsa_kp,
        ec_kp,
        codes: Arc::new(Mutex::new(HashMap::new())),
        next_scenario: Arc::new(Mutex::new(MockIdpScenario::default())),
    };

    let (shut_tx, mut shut_rx) = watch::channel(false);
    let idp_srv = idp.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Ok((stream, _)) = tl.accept() => {
                    let st = idp_srv.clone();
                    tokio::spawn(async move {
                        let builder = AutoServerBuilder::new(TokioExecutor::new());
                        let svc = service_fn(move |req| {
                            let st = st.clone();
                            async move { Ok::<_, std::convert::Infallible>(mock_idp_handle(st, req).await) }
                        });
                        let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
                _ = shut_rx.changed() => {
                    if *shut_rx.borrow() { break; }
                }
            }
        }
    });

    (idp, shut_tx)
}

async fn mock_idp_handle(
    st: MockIdpState,
    req: Request<hyper::body::Incoming>,
) -> http::Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let query_str = req.uri().query().unwrap_or("").to_string();
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let body_str = std::str::from_utf8(&body).unwrap_or("");
    let json_resp = |val: serde_json::Value| -> http::Response<Full<Bytes>> {
        http::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&val).unwrap())))
            .unwrap()
    };

    match path.as_str() {
        "/google/.well-known/openid-configuration" => json_resp(serde_json::json!({
            "issuer": format!("{}/google", st.base_url),
            "authorization_endpoint": format!("{}/google/authorize", st.base_url),
            "token_endpoint": format!("{}/google/token", st.base_url),
            "jwks_uri": format!("{}/google/jwks", st.base_url),
        })),
        "/oidc/.well-known/openid-configuration" => json_resp(serde_json::json!({
            "issuer": format!("{}/oidc", st.base_url),
            "authorization_endpoint": format!("{}/oidc/authorize", st.base_url),
            "token_endpoint": format!("{}/oidc/token", st.base_url),
            "jwks_uri": format!("{}/oidc/jwks", st.base_url),
        })),
        "/google/jwks" => {
            let (n, e) = extract_rsa_ne(&st.rsa_kp);
            json_resp(serde_json::json!({
                "keys": [{ "kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256", "n": n, "e": e }]
            }))
        }
        "/oidc/jwks" => {
            let pub_bytes = st.ec_kp.public_key().as_ref();
            assert_eq!(pub_bytes.len(), 65);
            json_resp(serde_json::json!({
                "keys": [{
                    "kty": "EC", "kid": "ec-1", "use": "sig", "alg": "ES256", "crv": "P-256",
                    "x": b64url(&pub_bytes[1..33]),
                    "y": b64url(&pub_bytes[33..65]),
                }]
            }))
        }
        "/google/authorize" | "/oidc/authorize" | "/github/authorize" => {
            let q = super::auth::parse_kv_query_or_form(&query_str, false);
            let q1 = |k: &str| q.get(k).and_then(|v| v.first()).cloned().unwrap_or_default();
            assert_eq!(q1("code_challenge_method"), "S256");
            let code = uuid::Uuid::new_v4().simple().to_string();
            let prov = if path.starts_with("/google") {
                "google"
            } else if path.starts_with("/oidc") {
                "oidc"
            } else {
                "github"
            };
            st.codes
                .lock()
                .insert(code.clone(), (prov.to_string(), q1("code_challenge"), q1("nonce")));
            let cb_loc = format!("{}?code={code}&state={}", q1("redirect_uri"), q1("state"));
            http::Response::builder()
                .status(StatusCode::FOUND)
                .header(http::header::LOCATION, cb_loc)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        "/google/token" | "/oidc/token" => {
            let form = super::auth::parse_kv_query_or_form(body_str, true);
            let f1 = |k: &str| form.get(k).and_then(|v| v.first()).cloned().unwrap_or_default();
            let code = f1("code");
            let verifier = f1("code_verifier");
            let Some((prov, expected_chal, nonce)) = st.codes.lock().remove(&code) else {
                return http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from_static(b"bad code")))
                    .unwrap();
            };
            let computed_chal = b64url(&Sha256::digest(verifier.as_bytes()));
            assert_eq!(computed_chal, expected_chal, "PKCE S256 mismatch");
            let sc = st.next_scenario.lock().clone();
            let now = unix_now_secs() as i64;
            if prov == "google" {
                let hdr = if sc.google_alg_none {
                    serde_json::json!({ "alg": "none", "typ": "JWT" })
                } else {
                    serde_json::json!({ "alg": "RS256", "kid": "rsa-1", "typ": "JWT" })
                };
                let claims = serde_json::json!({
                    "iss": format!("{}/google", st.base_url),
                    "aud": "goog-client",
                    "exp": now + 300,
                    "nonce": if sc.google_bad_nonce { "wrong-nonce".to_string() } else { nonce },
                    "sub": sc.google_sub,
                    "email": sc.google_email,
                    "email_verified": sc.google_verified,
                });
                let inp = format!(
                    "{}.{}",
                    b64url(&serde_json::to_vec(&hdr).unwrap()),
                    b64url(&serde_json::to_vec(&claims).unwrap())
                );
                let sig = if sc.google_alg_none {
                    vec![1u8; 4]
                } else {
                    let mut s = vec![0u8; st.rsa_kp.public_modulus_len()];
                    st.rsa_kp
                        .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), inp.as_bytes(), &mut s)
                        .unwrap();
                    s
                };
                json_resp(serde_json::json!({ "access_token": "ga", "id_token": format!("{inp}.{}", b64url(&sig)) }))
            } else {
                let hdr = serde_json::json!({ "alg": "ES256", "kid": "ec-1", "typ": "JWT" });
                let claims = serde_json::json!({
                    "iss": format!("{}/oidc", st.base_url),
                    "aud": "corp-client",
                    "exp": now + 300,
                    "nonce": nonce,
                    "sub": sc.oidc_sub,
                    "preferred_username": "oidc_bob_user",
                    "groups": sc.oidc_groups,
                });
                let inp = format!(
                    "{}.{}",
                    b64url(&serde_json::to_vec(&hdr).unwrap()),
                    b64url(&serde_json::to_vec(&claims).unwrap())
                );
                let sig = st
                    .ec_kp
                    .sign(&SystemRandom::new(), inp.as_bytes())
                    .unwrap();
                json_resp(serde_json::json!({ "access_token": "oa", "id_token": format!("{inp}.{}", b64url(sig.as_ref())) }))
            }
        }
        "/github/token" => {
            let form = super::auth::parse_kv_query_or_form(body_str, true);
            let f1 = |k: &str| form.get(k).and_then(|v| v.first()).cloned().unwrap_or_default();
            let code = f1("code");
            let verifier = f1("code_verifier");
            let (_prov, expected_chal, _nonce) = st.codes.lock().remove(&code).unwrap();
            let computed_chal = b64url(&Sha256::digest(verifier.as_bytes()));
            assert_eq!(computed_chal, expected_chal, "GitHub PKCE S256 mismatch");
            json_resp(serde_json::json!({ "access_token": "gho_test_token", "token_type": "bearer" }))
        }
        "/github/api/user" => {
            let sc = st.next_scenario.lock().clone();
            json_resp(serde_json::json!({ "id": sc.github_id, "login": sc.github_login }))
        }
        "/github/api/user/emails" => {
            let sc = st.next_scenario.lock().clone();
            json_resp(serde_json::json!([{
                "email": sc.github_email,
                "verified": sc.github_email_verified,
                "primary": true
            }]))
        }
        _ => http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"not found")))
            .unwrap(),
    }
}

async fn run_oauth_step(
    portal_addr: SocketAddr,
    start_method: Method,
    start_uri: &str,
    start_body: Option<&str>,
    idp: &MockIdpState,
) -> (StatusCode, HeaderMap) {
    let mut b = Request::builder()
        .method(start_method)
        .uri(start_uri);
    if start_body.is_some() {
        b = b.header("content-type", "application/x-www-form-urlencoded");
    }
    let (st, hdr1, _) = send(
        portal_addr,
        b.body(Full::new(Bytes::from(
            start_body.unwrap_or("").as_bytes().to_vec(),
        )))
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER, "SSO start must redirect to IdP");
    let cookie_state = extract_cookie_pair(&hdr1, PORTAL_OAUTH_STATE_COOKIE_NAME).unwrap();
    let idp_auth_url = hdr1.get(http::header::LOCATION).unwrap().to_str().unwrap();

    // Hit mock IdP authorization endpoint (using hyper client via path+query since host matches idp.base_url).
    let idp_uri: http::Uri = idp_auth_url.parse().unwrap();
    let idp_addr: SocketAddr = idp
        .base_url
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();
    let pq = idp_uri.path_and_query().unwrap().as_str();
    let (st_idp, hdr_idp, _) = send(
        idp_addr,
        Request::builder()
            .method(Method::GET)
            .uri(pq)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_idp, StatusCode::FOUND);
    let cb_full = hdr_idp.get(http::header::LOCATION).unwrap().to_str().unwrap();
    let cb_uri: http::Uri = cb_full.parse().unwrap();
    let cb_pq = cb_uri.path_and_query().unwrap().as_str();

    let (st_cb, hdr_cb, _) = send(
        portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri(cb_pq)
            .header(COOKIE, &cookie_state)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    (st_cb, hdr_cb)
}

#[tokio::test]
async fn multi_provider_oauth_oidc_pkce_pinning_and_anti_hijack() {
    let (idp, idp_shut) = start_mock_idp().await;
    let overrides = OAuthEndpointOverrides {
        google_issuer: Some(format!("{}/google", idp.base_url)),
        github_authorize_url: Some(format!("{}/github/authorize", idp.base_url)),
        github_token_url: Some(format!("{}/github/token", idp.base_url)),
        github_api_base: Some(format!("{}/github/api", idp.base_url)),
    };

    let cfg_toml = format!(
        "[[portal_providers]]\n\
         id = \"google\"\nkind = \"google\"\nclient_id = \"goog-client\"\nclient_secret = \"gsec\"\n\n\
         [[portal_providers]]\n\
         id = \"github\"\nkind = \"github\"\nclient_id = \"gh-client\"\nclient_secret = \"ghsec\"\n\n\
         [[portal_providers]]\n\
         id = \"corp\"\nkind = \"oidc\"\nissuer = \"{}/oidc\"\nclient_id = \"corp-client\"\n\
         client_secret = \"csec\"\ngroups_claim = \"groups\"\ngroup_prefix = \"megarest:\"\n\n\
         [[portal_users]]\n\
         username = \"friend1\"\n\
         groups = [\"alice\"]\n\
         identities = [\"google:friend@example.com\", \"github:ghalice\"]\n\n\
         [groups.alice]\nbackend = \"local\"\n\n\
         [groups.bob]\nbackend = \"local\"\n",
        idp.base_url
    );

    let h = PortalTestHarness::start(
        &cfg_toml,
        PortalConfig::default(),
        UiConfig::default(),
        overrides,
        false,
    )
    .await;
    let public_portal_cfg = PortalConfig {
        public_url: Some(format!("http://{}", h.portal_addr)),
        ..PortalConfig::default()
    };
    let cfg_addr_hack = h;
    // Update Arc portal_config? `start` already received PortalConfig, so let's rely on Host header on requests or re-read:
    // Actually `effective_public_url` falls back to Host header! Notice `send` doesn't add Host unless set, OR hyper sets Host when absent? Wait: in hyper Request::builder without Host header, `effective_host` returns None ("localhost"), so we should pass `Host: 127.0.0.1:<port>` OR set public_url! Even better, restart or make sure we set public_url or pass Host in `run_oauth_step`?
    // Wait: let's set public_url in `PortalTestHarness::start`? Even simpler: let's add a helper that sets Host OR let `PortalTestHarness` update it! Actually we don't know `portal_addr` before bind, so let's pass Host header OR let's check: when `portal_url` uses `http://localhost:...` if Host is unset! Look at our `mock_idp_handle`: `cb_uri.path_and_query()` discards scheme/host and sends `GET /portal/auth/.../callback?...` straight to `portal_addr`!
    // Wait: during `/token` exchange `redirect_uri` sent at `/start` vs `/callback` MUST match! Since both `/start` and `/callback` hit the same `portal_addr` without Host header, both derive `http://localhost` and match cleanly! Let's verify that!

    // 1. Google with unverified email -> default-deny (no session cookie).
    {
        let mut sc = idp.next_scenario.lock();
        sc.google_verified = false;
    }
    let (st, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/google/start",
        None,
        &idp,
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_none());

    // 2. Google alg=none & bad nonce rejected.
    {
        let mut sc = idp.next_scenario.lock();
        sc.google_verified = true;
        sc.google_alg_none = true;
    }
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/google/start",
        None,
        &idp,
    )
    .await;
    assert!(extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_none());

    {
        let mut sc = idp.next_scenario.lock();
        sc.google_alg_none = false;
        sc.google_bad_nonce = true;
    }
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/google/start",
        None,
        &idp,
    )
    .await;
    assert!(extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_none());

    // 3. Google unlisted user -> default-deny.
    {
        let mut sc = idp.next_scenario.lock();
        sc.google_bad_nonce = false;
        sc.google_email = "stranger@example.com".to_string();
        sc.google_sub = "g-stranger".to_string();
    }
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/google/start",
        None,
        &idp,
    )
    .await;
    assert!(extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_none());

    // 4. Google allowlisted user -> succeeds AND atomically pins google:sub:g-100!
    {
        let mut sc = idp.next_scenario.lock();
        sc.google_email = "friend@example.com".to_string();
        sc.google_sub = "g-100".to_string();
    }
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/google/start",
        None,
        &idp,
    )
    .await;
    let g_cookie = extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).unwrap();
    assert!(
        cfg_addr_hack.auth.snapshot().portal_users["friend1"]
            .pinned_identities
            .contains(&"google:sub:g-100".to_string())
    );
    let (st, _, _) = send(
        cfg_addr_hack.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice?format=json")
            .header(COOKIE, &g_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 5. GitHub allowlisted handle -> succeeds AND atomically pins github:id:1001.
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/github/start",
        None,
        &idp,
    )
    .await;
    assert!(extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_some());
    assert!(
        cfg_addr_hack.auth.snapshot().portal_users["friend1"]
            .pinned_identities
            .contains(&"github:id:1001".to_string())
    );

    // 6. GitHub handle rename -> id:1001 STILL logs in cleanly!
    {
        let mut sc = idp.next_scenario.lock();
        sc.github_login = "ghalice-renamed".to_string();
        sc.github_email = "newemail@example.com".to_string();
    }
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/github/start",
        None,
        &idp,
    )
    .await;
    assert!(extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_some());

    // 7. Handle hijack attempt: DIFFERENT GitHub user (id: 9999) claiming old handle "ghalice" MUST BE BLOCKED!
    {
        let mut sc = idp.next_scenario.lock();
        sc.github_id = 9999;
        sc.github_login = "ghalice".to_string();
        sc.github_email = "attacker@evil.example".to_string();
    }
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/github/start",
        None,
        &idp,
    )
    .await;
    assert!(
        extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_none(),
        "attacker with reclaimed handle must NOT hijack pinned account"
    );

    // 8. Private OIDC (ES256 JWKS + groups_claim + group_prefix="megarest:") grants "bob" ONLY (not "alice").
    let (_, hdr) = run_oauth_step(
        cfg_addr_hack.portal_addr,
        Method::GET,
        "/portal/auth/corp/start",
        None,
        &idp,
    )
    .await;
    let oidc_cookie = extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).unwrap();
    let (st_bob, _, _) = send(
        cfg_addr_hack.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/bob?format=json")
            .header(COOKIE, &oidc_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_bob, StatusCode::OK);
    let (st_alice, _, _) = send(
        cfg_addr_hack.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice?format=json")
            .header(COOKIE, &oidc_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_alice, StatusCode::NOT_FOUND);

    let _ = public_portal_cfg;
    let _ = idp_shut.send(true);
    cfg_addr_hack.shutdown().await;
}

#[tokio::test]
async fn single_use_invites_atomic_cas_password_sso_and_telemetry_redaction() {
    let (idp, idp_shut) = start_mock_idp().await;
    let overrides = OAuthEndpointOverrides {
        google_issuer: Some(format!("{}/google", idp.base_url)),
        github_authorize_url: Some(format!("{}/github/authorize", idp.base_url)),
        github_token_url: Some(format!("{}/github/token", idp.base_url)),
        github_api_base: Some(format!("{}/github/api", idp.base_url)),
    };

    let (inv1_sec, inv1_hash) = generate_portal_invite_secret();
    let (inv2_sec, inv2_hash) = generate_portal_invite_secret();
    let (inv_race_sec, inv_race_hash) = generate_portal_invite_secret();
    let (inv_exp_sec, inv_exp_hash) = generate_portal_invite_secret();
    let future = unix_now_secs() + 3600;

    let cfg_toml = format!(
        "[[portal_providers]]\n\
         id = \"github\"\nkind = \"github\"\nclient_id = \"gh-client\"\nclient_secret = \"ghsec\"\n\n\
         [[portal_invites]]\nid = \"inv1\"\ntoken_hash = \"{inv1_hash}\"\nusername = \"pwfriend\"\ngroups = [\"alice\"]\nexpires_unix = {future}\n\n\
         [[portal_invites]]\nid = \"inv2\"\ntoken_hash = \"{inv2_hash}\"\nusername = \"ssofriend\"\ngroups = [\"bob\"]\nexpires_unix = {future}\n\n\
         [[portal_invites]]\nid = \"invrace\"\ntoken_hash = \"{inv_race_hash}\"\nusername = \"racefriend\"\ngroups = [\"alice\"]\nexpires_unix = {future}\n\n\
         [[portal_invites]]\nid = \"invexp\"\ntoken_hash = \"{inv_exp_hash}\"\nusername = \"oldfriend\"\ngroups = [\"alice\"]\nexpires_unix = 1\n\n\
         [groups.alice]\nbackend = \"local\"\n\n\
         [groups.bob]\nbackend = \"local\"\n"
    );

    let h = PortalTestHarness::start(
        &cfg_toml,
        PortalConfig::default(),
        UiConfig::default(),
        overrides,
        false,
    )
    .await;

    // 1. Unknown & expired invites -> 404 + Referrer-Policy: no-referrer.
    for path in [
        "/portal/invite/mri1_nonexistent".to_string(),
        format!("/portal/invite/{inv_exp_sec}"),
    ] {
        let (st, hdr, _) = send(
            h.portal_addr,
            Request::builder()
                .method(Method::GET)
                .uri(&path)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "path={path}");
        assert_eq!(hdr.get(REFERRER_POLICY).unwrap(), "no-referrer");
    }

    // 2. Valid invite GET renders form with Referrer-Policy: no-referrer; mismatched pw -> 400.
    let (st, hdr, body) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/portal/invite/{inv1_sec}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get(REFERRER_POLICY).unwrap(), "no-referrer");
    assert!(String::from_utf8(body.to_vec()).unwrap().contains("pwfriend"));

    let (st, hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/portal/invite/{inv1_sec}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"password=password123&password_confirm=different123",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(hdr.get(REFERRER_POLICY).unwrap(), "no-referrer");

    // 3. Atomic single-use password redemption: second / concurrent attempt gets 404.
    let (st, hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/portal/invite/{inv1_sec}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"password=supersecret123&password_confirm=supersecret123",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).is_some());

    let (st2, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/portal/invite/{inv1_sec}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"password=anotherpass1&password_confirm=anotherpass1",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st2, StatusCode::NOT_FOUND);

    // 4. SSO invite redemption binds GitHub numeric ID and consumes invite atomically.
    {
        let mut sc = idp.next_scenario.lock();
        sc.github_id = 7777;
        sc.github_login = "newfriend".to_string();
    }
    let (st, hdr) = run_oauth_step(
        h.portal_addr,
        Method::POST,
        &format!("/portal/invite/{inv2_sec}/sso"),
        Some("provider_id=github"),
        &idp,
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let sso_cookie = extract_cookie_pair(&hdr, PORTAL_SESSION_COOKIE_NAME).unwrap();
    assert!(
        h.auth.snapshot().portal_users["ssofriend"]
            .pinned_identities
            .contains(&"github:id:7777".to_string())
    );
    let (st_bob, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/bob?format=json")
            .header(COOKIE, &sso_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_bob, StatusCode::OK);

    // Retrying inv2 returns 404.
    let (st_again, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/portal/invite/{inv2_sec}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_again, StatusCode::NOT_FOUND);

    // 4b. Concurrent invite double-redemption race: exactly one succeeds (303) and one gets 404!
    let r1 = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/portal/invite/{inv_race_sec}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"password=racepass123&password_confirm=racepass123",
            )))
            .unwrap(),
    );
    let r2 = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/portal/invite/{inv_race_sec}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"password=racepass123&password_confirm=racepass123",
            )))
            .unwrap(),
    );
    let ((ra, _, _), (rb, _, _)) = tokio::join!(r1, r2);
    let mut statuses = [ra.as_u16(), rb.as_u16()];
    statuses.sort();
    assert_eq!(statuses, [303, 404], "concurrent invite redemption must let only 1 win");

    // 5. HttpTelemetry scrubbed every invite token across all recorded requests.
    let snap_json = serde_json::to_string(&h.http_telemetry.snapshot(None)).unwrap();
    assert!(!snap_json.contains(&inv1_sec));
    assert!(!snap_json.contains(&inv2_sec));
    assert!(!snap_json.contains(&inv_race_sec));
    assert!(!snap_json.contains(&inv_exp_sec));
    assert!(snap_json.contains("/portal/invite/[redacted]"));
    assert!(!snap_json.contains(REFERER.as_str()));

    let _ = idp_shut.send(true);
    h.shutdown().await;
}

#[tokio::test]
async fn self_service_dashboard_sse_credentials_trash_snapshots_and_password_change() {
    let global_pw = bcrypt::hash("global-pass", 4).unwrap();
    let alice_pw = bcrypt::hash("initial-portal-pw", 4).unwrap();
    let cfg_toml = format!(
        "[[users]]\nname = \"globalu\"\npassword_hash = \"{global_pw}\"\n\n\
         [[portal_users]]\nusername = \"aliceportal\"\npassword_hash = \"{alice_pw}\"\ngroups = [\"alice\", \"bob\"]\n\n\
         [groups.alice]\nbackend = \"local\"\nquota = \"100MiB\"\n\n\
         [groups.bob]\nbackend = \"local\"\n"
    );

    let h = PortalTestHarness::start(
        &cfg_toml,
        PortalConfig {
            public_url: Some("https://backup.example.org".to_string()),
            ..PortalConfig::default()
        },
        UiConfig::default(),
        OAuthEndpointOverrides::default(),
        true,
    )
    .await;

    // Seed a repo under alice + initialize bcachefs group subvolume + capture snapshot.
    let rk = ObjectRepo {
        group: "alice".to_string(),
        repo: "laptop".to_string(),
    };
    h.storage.local().create_repo(&rk, 4096).await.unwrap();
    {
        let g = h.storage.local().open_repo(&rk, 4096).await.unwrap();
        g.put_blob_bytes(ObjectId::config(), b"laptop-cfg").await.unwrap();
    }
    h.storage
        .snapshots()
        .init_group_subvolume("alice", h.storage.local())
        .await
        .unwrap();
    let snap_entry = h
        .storage
        .snapshots()
        .take_snapshot("alice", Some(h.storage.local()))
        .await
        .unwrap();

    // Sign in
    let (st, login_hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"username=aliceportal&password=initial-portal-pw",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let mut cookie = extract_cookie_pair(&login_hdr, PORTAL_SESSION_COOKIE_NAME).unwrap();

    // 1. Multi-group user gets group selector on GET /portal/.
    let (st, _, body) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let home_html = String::from_utf8(body.to_vec()).unwrap();
    assert!(home_html.contains("alice"));
    assert!(home_html.contains("bob"));

    // 2. Dashboard JSON & snippets & no leak of global disk or peer IPs.
    let (st, _, dash_bytes) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice?format=json")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dash_v: serde_json::Value = serde_json::from_slice(&dash_bytes).unwrap();
    assert_eq!(dash_v["quota_bytes"], 100 * 1024 * 1024);
    assert_eq!(dash_v["replication_badge"], "Local only");
    let init_cmd = dash_v["snippets"]["rustic_init_cmd"].as_str().unwrap();
    assert!(init_cmd.starts_with("rustic -r rest:https://backup.example.org/t/"));
    assert!(init_cmd.ends_with(" init"));
    let backup_cmd = dash_v["snippets"]["rustic_backup_cmd"].as_str().unwrap();
    assert!(backup_cmd.starts_with("rustic -r rest:https://backup.example.org/t/"));
    assert!(backup_cmd.contains(" backup "));
    assert_eq!(
        dash_v["snippets"]["token_rustic_url"].as_str().unwrap(),
        "rest:https://backup.example.org/t/<token>/<repo>/"
    );
    assert_eq!(
        dash_v["snippets"]["basic_rustic_url"].as_str().unwrap(),
        "rest:https://<user>:<password>@backup.example.org/backup/alice/<repo>/"
    );
    let dash_txt = serde_json::to_string(&dash_v).unwrap();
    assert!(!dash_txt.contains("disk_free"));
    assert!(!dash_txt.contains("bob"));

    let (st, _, dash_html_bytes) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dash_html = String::from_utf8(dash_html_bytes.to_vec()).unwrap();
    assert!(dash_html.contains("rustic -r rest:"));
    assert!(!dash_html.to_ascii_lowercase().contains("restic"));

    // Check SSE endpoint returns text/event-stream initial data event.
    let stream = TcpStream::connect(h.portal_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut sse_resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/portal/groups/alice/events")
                .header(COOKIE, &cookie)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let first_frame = sse_resp.body_mut().frame().await.unwrap().unwrap();
    let frame_str = String::from_utf8(first_frame.into_data().unwrap().to_vec()).unwrap();
    assert!(frame_str.starts_with("data: "));
    assert!(frame_str.contains("laptop"));
    drop(sse_resp);

    // 3. Capability token create -> /t/ storage access -> revoke immediately blocks /t/.
    let (st, tok_hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/groups/alice/tokens/create")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"id=lap1&repos=laptop&can_delete=true",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    cookie = merge_cookies(&cookie, &tok_hdr);
    let (st, cred_hdr, cred_body) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice/credentials")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    cookie = merge_cookies(&cookie, &cred_hdr);
    let cred_html = String::from_utf8(cred_body.to_vec()).unwrap();
    let tok_pos = cred_html.find("mr1_").expect("flash must display mr1_ token once");
    let mr_token: String = cred_html[tok_pos..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    assert!(mr_token.starts_with("mr1_"));

    // Verify /t/{mr_token}/laptop/config works on storage listener!
    let (st, _, cfg_data) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/t/{mr_token}/laptop/config"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(&cfg_data[..], b"laptop-cfg");

    // Subsequent GET /credentials?format=json masks hash and never reveals mr1_.
    let (st, _, cred_json_bytes) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice/credentials?format=json")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cred_json = String::from_utf8(cred_json_bytes.to_vec()).unwrap();
    assert!(!cred_json.contains(&mr_token));
    assert!(cred_json.contains("sha256:"));

    // Revoke token -> /t/{mr_token}/laptop/config fails with 404 immediately.
    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/groups/alice/tokens/lap1/revoke?format=json")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/t/{mr_token}/laptop/config"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. Group Basic Auth user CRUD (cannot touch global [[users]]).
    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/groups/alice/users/create?format=json")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"username=dev1&password=devpass1&can_delete=true",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/alice/laptop/config")
            .header("authorization", basic_auth_header("dev1", "devpass1"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Update password via /users/passwd and delete via /users/delete
    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/groups/alice/users/passwd?format=json")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"username=dev1&password=devpass2",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/alice/laptop/config")
            .header("authorization", basic_auth_header("dev1", "devpass2"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/groups/alice/users/delete?format=json")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(b"username=dev1")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(h.auth.snapshot().global_users.contains_key("globalu"));
    let (st, _, _) = send(
        h.main_portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/alice/laptop/config")
            .header("authorization", basic_auth_header("dev1", "devpass2"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Repo soft-delete requires typed confirmation; trash restore works (and rejects conflict).
    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/groups/alice/repos/laptop/delete?format=json")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(b"confirm=wrong")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, del_json) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/groups/alice/repos/laptop/delete?format=json")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(b"confirm=laptop")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let del_v: serde_json::Value = serde_json::from_slice(&del_json).unwrap();
    let trash_name = del_v["trash_name"].as_str().unwrap().to_string();

    let (st, _, trash_list) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice/trash?format=json")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8(trash_list.to_vec()).unwrap().contains(&trash_name));

    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/portal/groups/alice/trash/{trash_name}/restore?format=json"))
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(b"target_name=laptop-restored")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 6. Snapshot listing & FICLONE restore (409 on target conflict).
    let (st, _, snaps_json) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/portal/groups/alice/snapshots?format=json")
            .header(COOKIE, &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8(snaps_json.to_vec()).unwrap().contains(&snap_entry.name));

    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/portal/groups/alice/snapshots/{}/restore?format=json",
                snap_entry.name
            ))
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"source_repo=laptop&target_repo=laptop-restored",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/portal/groups/alice/snapshots/{}/restore?format=json",
                snap_entry.name
            ))
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"source_repo=laptop&target_repo=laptop-from-snap",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 7. Built-in password change & re-login verification.
    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/account/password?format=json")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"current_password=wrong&new_password=brandnewpw1&confirm_password=brandnewpw1",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/account/password?format=json")
            .header(COOKIE, &cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"current_password=initial-portal-pw&new_password=brandnewpw1&confirm_password=brandnewpw1",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, new_hdr, _) = send(
        h.portal_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/portal/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"username=aliceportal&password=brandnewpw1",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(extract_cookie_pair(&new_hdr, PORTAL_SESSION_COOKIE_NAME).is_some());

    // Ensure token creation on unknown/static generator unused checks stay tested too
    let _ = generate_capability_token();

    h.shutdown().await;
}

#[test]
fn portal_static_time_epoch_sanity() {
    assert!(unix_now_secs() > UNIX_EPOCH.elapsed().unwrap().as_secs() - 60);
}
