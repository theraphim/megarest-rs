//! Integration tests for the embedded 5-tab Admin UI, session security, CSRF, ProxyMeta, SSE, and actions.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use object_store::ObjectStore;
use object_store::memory::InMemory;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfigFile, AuthStore, CompiledAuth};
use crate::config::{Config, StorageConfig, UiConfig};
use crate::http::handlers::AppState;
use crate::http::spawn_plain_tcp_listener_with_policy;
use crate::http::telemetry::{HttpTelemetry, ListenerDescription, ListenerKind, ListenerPolicy, PeerInfo};
use crate::reload::Reloader;
use crate::storage::multi_repo::StorageManager;
use crate::storage::s3_repo::S3GroupClient;
use crate::storage::{ObjectId, ObjectKind, ObjectRepo};

use super::assets::static_path;
use super::auth::SESSION_COOKIE_NAME;
use super::limiter::LoginLimiterOptions;
use super::proxy::ProxyMeta;
use super::sse::SseTimings;
use super::{UiHandler, UiUsersStore};

struct UiHarness {
    ui_addr: SocketAddr,
    main_addr: SocketAddr,
    shut_tx: watch::Sender<bool>,
    storage: Arc<StorageManager>,
    ui_users_path: std::path::PathBuf,
    handler: Arc<UiHandler>,
    _dir: tempfile::TempDir,
}

impl UiHarness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        std::fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");
        let ui_users_path = dir.path().join("ui-users.toml");

        let auth_hash = bcrypt::hash("repo-pass", 4).unwrap();
        std::fs::write(
            &cfg_path,
            format!(
                "[[users]]\nname = \"restic\"\npassword_hash = \"{auth_hash}\"\ncan_delete = true\ncan_delete_repo = true\n\n\
                 [groups.localgrp]\nbackend = \"local\"\n\n\
                 [groups.s3grp]\nbackend = \"local\"\n"
            ),
        )
        .unwrap();

        let admin_ui_hash = bcrypt::hash("ui-secret-123", 4).unwrap();
        let viewer_ui_hash = bcrypt::hash("viewer-secret", 4).unwrap();
        std::fs::write(
            &ui_users_path,
            format!(
                "[[users]]\nusername = \"op\"\npassword_hash = \"{admin_ui_hash}\"\n\n\
                 [[users]]\nusername = \"temp_op\"\npassword_hash = \"{viewer_ui_hash}\"\n"
            ),
        )
        .unwrap();

        let doc = AuthConfigFile::load(&cfg_path).unwrap();
        let mut compiled = CompiledAuth::from_file_doc(&doc, &base_path, 1024 * 1024).unwrap();
        compiled.groups.get_mut("s3grp").unwrap().backend =
            crate::auth::EffectiveBackend::S3(crate::auth::EffectiveS3Config {
                endpoint: "http://127.0.0.1:9000".to_string(),
                bucket: "test".to_string(),
                prefix: "pfx".to_string(),
                access_key: "ak".to_string(),
                secret_key: "sk".to_string(),
                region: "us-east-1".to_string(),
                use_ssl: false,
                path_style: true,
                ca_file: None,
            });

        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let storage_cfg = StorageConfig {
            base_path: base_path.clone(),
            pack_target_size: 4096,
            group_commit_window: Duration::ZERO,
            ..StorageConfig::default()
        };
        let storage = Arc::new(StorageManager::open(storage_cfg, CancellationToken::new()).unwrap());

        // Populate local repository + sealed pack with dead data so pack detail & compaction run.
        let rk = ObjectRepo {
            group: "localgrp".to_string(),
            repo: "host01".to_string(),
        };
        storage.local().create_repo(&rk, 4096).await.unwrap();
        {
            let g = storage.local().open_repo(&rk, 4096).await.unwrap();
            g.put_blob_bytes(ObjectId::config(), b"cfg").await.unwrap();
            let d1 = vec![0x11u8; 3000];
            let id1 = ObjectId::with_digest(ObjectKind::Data, Sha256::digest(&d1).into()).unwrap();
            let d2 = vec![0x22u8; 3000];
            let id2 = ObjectId::with_digest(ObjectKind::Data, Sha256::digest(&d2).into()).unwrap();
            g.put_blob_bytes(id1, &d1).await.unwrap();
            g.put_blob_bytes(id2, &d2).await.unwrap(); // rolls pack 1 -> sealed!
            g.delete_blob(&id1).await.unwrap();
        }

        // Populate InMemory S3 repository
        let mem: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let s3 = Arc::new(S3GroupClient::from_store(
            "s3grp".to_string(),
            "pfx".to_string(),
            mem,
            Arc::clone(storage.s3_locks()),
            Arc::clone(storage.cache()),
            1024 * 1024,
            10 * 1024 * 1024,
        ));
        storage.insert_s3_group(Arc::clone(&s3));
        s3.create_repo("s3repo").unwrap();
        s3.put_blob_bytes("s3repo", ObjectId::config(), b"s3cfg")
            .await
            .unwrap();

        let reloader = Arc::new(Reloader::new(
            Arc::clone(&auth),
            Arc::clone(&storage),
            cfg_path,
            1024 * 1024,
            None,
        ));
        let users_store = Arc::new(UiUsersStore::load(&ui_users_path).unwrap());
        let hook_u = Arc::clone(&users_store);
        let hook_p = ui_users_path.clone();
        reloader.register_hook(
            "ui_users",
            Arc::new(move || Ok(format!("loaded {}", hook_u.reload(&hook_p)?))),
        );

        let handler = Arc::new(
            UiHandler::new(
                Arc::clone(&users_store),
                Some(b"test-session-secret-32-bytes-key"),
                Duration::from_secs(3600),
            )
            .with_sse_timings(SseTimings {
                poll_interval: Duration::from_millis(25),
                min_interval: Duration::from_millis(5),
                keepalive_interval: Duration::from_secs(5),
            }),
        );

        let mut cfg = Config::default();
        cfg.ui = UiConfig {
            enabled: true,
            users_file: ui_users_path.clone(),
            ..UiConfig::default()
        };

        let ui_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ui_addr = ui_tl.local_addr().unwrap();
        let main_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let main_addr = main_tl.local_addr().unwrap();

        let (shut_tx, shut_rx) = watch::channel(false);
        let app = Arc::new(
            AppState::new(
                Arc::clone(&storage),
                auth,
                reloader,
                Arc::new(HttpTelemetry::default()),
                Arc::new(cfg.ui.clone()),
                vec![ListenerDescription {
                    address: ui_addr.to_string(),
                    kind: ListenerKind::UiHttp,
                    policy: ListenerPolicy::ui_only(ListenerKind::UiHttp),
                }],
                shut_rx.clone(),
                Some(Arc::new(cfg.redacted_summary())),
            )
            .with_ui_router(handler.clone()),
        );

        spawn_plain_tcp_listener_with_policy(
            ui_tl,
            Arc::clone(&app),
            shut_rx.clone(),
            ListenerPolicy::ui_only(ListenerKind::UiHttp),
        );
        spawn_plain_tcp_listener_with_policy(
            main_tl,
            app,
            shut_rx,
            ListenerPolicy::main_storage(ListenerKind::Http, false),
        );

        Self {
            ui_addr,
            main_addr,
            shut_tx,
            storage,
            ui_users_path,
            handler,
            _dir: dir,
        }
    }

    async fn shutdown(self) {
        let _ = self.shut_tx.send(true);
        self.storage.shutdown().await;
    }
}

async fn send(addr: SocketAddr, req: Request<Full<Bytes>>) -> (StatusCode, HeaderMap, Bytes) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (st, hdrs, body)
}

fn extract_cookie(hdrs: &HeaderMap, name: &str) -> Option<String> {
    for hv in hdrs.get_all("set-cookie") {
        let s = hv.to_str().ok()?;
        let prefix = format!("{name}=");
        if let Some(rest) = s.strip_prefix(&prefix) {
            return Some(rest.split(';').next().unwrap_or("").to_string());
        }
    }
    None
}

#[test]
fn proxy_meta_trust_boundaries_and_limiter() {
    let trusted = vec![crate::config::IpNet::parse("127.0.0.0/8").unwrap()];
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-forwarded-prefix", HeaderValue::from_static("/admin/"));
    hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    hdrs.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9, 127.0.0.1"));

    let pm_trusted = ProxyMeta::from_request(
        &hdrs,
        PeerInfo {
            is_unix: false,
            remote_ip: Some("127.0.0.1".parse::<IpAddr>().unwrap()),
            is_tls: false,
        },
        &trusted,
    );
    assert!(pm_trusted.trusted_peer);
    assert_eq!(pm_trusted.base_path, "/admin");
    assert!(pm_trusted.is_https);
    assert_eq!(pm_trusted.client_ip, "203.0.113.9");

    let pm_untrusted = ProxyMeta::from_request(
        &hdrs,
        PeerInfo {
            is_unix: false,
            remote_ip: Some("198.51.100.42".parse::<IpAddr>().unwrap()),
            is_tls: false,
        },
        &trusted,
    );
    assert!(!pm_untrusted.trusted_peer);
    assert_eq!(pm_untrusted.base_path, "");
    assert!(!pm_untrusted.is_https);
    assert_eq!(pm_untrusted.client_ip, "198.51.100.42");

    // Rate limiter test
    let lim = super::limiter::LoginLimiter::new(LoginLimiterOptions {
        window: Duration::from_secs(60),
        max_ip_failures: 3,
        max_account_failures: 2,
    });
    let now = std::time::Instant::now();
    assert!(lim.allowed(now, "1.2.3.4", "alice"));
    lim.record_failure(now, "1.2.3.4", "alice");
    lim.record_failure(now, "1.2.3.4", "alice");
    assert!(!lim.allowed(now, "1.2.3.4", "alice"));
    lim.record_failure(now, "1.2.3.4", "bob");
    assert!(!lim.allowed(now, "1.2.3.4", "carol")); // IP lockout at 3
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ui_end_to_end_tabs_security_sse_confirmations_and_actions() {
    let h = UiHarness::start().await;

    // 1. Static asset serving & immutable caching
    let css_path = static_path("app.css");
    let (st, hdr, body) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri(&css_path)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hdr.get("cache-control").unwrap().to_str().unwrap().contains("immutable"));
    assert_eq!(hdr.get("x-content-type-options").unwrap(), "nosniff");
    assert!(!body.is_empty());

    // 2. Main listener has ui.enabled=true, on_main=false -> on this test harness ui_policy on main had allow_ui=false!
    let (st, _, _) = send(
        h.main_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/login")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 3. Client-aware unauthenticated responses
    let (st, hdr, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/localgrp?x=1")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdr.get("location").unwrap(), "/login?next=%2Fgroups%2Flocalgrp%3Fx%3D1");

    let (st, _, body) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/status?format=json")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(std::str::from_utf8(&body).unwrap().contains("authentication required"));

    let (st, hdr, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/status")
            .header("hx-request", "true")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(hdr.get("hx-redirect").unwrap(), "/login");

    let (st, hdr, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/status/events")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(hdr.get("x-megarest-auth").unwrap(), "required");

    // 4. CrossOriginProtection blocks cross-site & mismatched Origin POSTs
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header("sec-fetch-site", "cross-site")
            .body(Full::new(Bytes::from_static(b"username=op&password=ui-secret-123")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header("host", format!("127.0.0.1:{}", h.ui_addr.port()))
            .header("origin", "https://evil.example")
            .body(Full::new(Bytes::from_static(b"username=op&password=ui-secret-123")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Login as temp_op then revoke via reload!
    let (st, hdr, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header("x-forwarded-proto", "https")
            .header("sec-fetch-site", "same-origin")
            .body(Full::new(Bytes::from_static(b"username=temp_op&password=viewer-secret")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let set_cookie_raw = hdr.get("set-cookie").unwrap().to_str().unwrap().to_string();
    assert!(set_cookie_raw.contains("HttpOnly; SameSite=Lax; Secure"));
    let temp_cookie = extract_cookie(&hdr, SESSION_COOKIE_NAME).unwrap();

    // Verify temp_op cookie grants /status access
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/status?format=json")
            .header("cookie", format!("{SESSION_COOKIE_NAME}={temp_cookie}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Revoke temp_op by removing from ui-users.toml + reloading!
    let admin_ui_hash = bcrypt::hash("ui-secret-123", 4).unwrap();
    std::fs::write(
        &h.ui_users_path,
        format!("[[users]]\nusername = \"op\"\npassword_hash = \"{admin_ui_hash}\"\n"),
    )
    .unwrap();
    h.handler.users_store().reload(&h.ui_users_path).unwrap();

    let (st, hdr, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/status?format=json")
            .header("cookie", format!("{SESSION_COOKIE_NAME}={temp_cookie}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(extract_cookie(&hdr, SESSION_COOKIE_NAME).unwrap().is_empty());

    // 6. Login as op & test all 5 tabs (HTML + ?format=json)
    let (st, hdr, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .body(Full::new(Bytes::from_static(b"username=op&password=ui-secret-123")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let op_cookie = extract_cookie(&hdr, SESSION_COOKIE_NAME).unwrap();
    let cookie_hdr = format!("{SESSION_COOKIE_NAME}={op_cookie}");

    for path in [
        "/status",
        "/groups",
        "/groups/localgrp",
        "/groups/localgrp/repos/host01",
        "/groups/s3grp",
        "/groups/s3grp/repos/s3repo",
        "/trash",
        "/requests",
        "/tools",
    ] {
        let (st, _, html_body) = send(
            h.ui_addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header("cookie", &cookie_hdr)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "HTML {path}");
        assert!(!html_body.is_empty());

        let (st, _, json_body) = send(
            h.ui_addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("{path}?format=json"))
                .header("cookie", &cookie_hdr)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "JSON {path}");
        let _: serde_json::Value = serde_json::from_slice(&json_body).unwrap();
    }

    // Pack detail route
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/localgrp/repos/host01/packs/0000000000000001")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 7. S3 compact returns 400; Local compact starts background job & SSE emits done!
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/s3grp/repos/s3repo/compact")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/repos/host01/compact")
            .header("cookie", &cookie_hdr)
            .header("hx-request", "true")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    let (st, hdr, sse_bytes) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/localgrp/repos/host01/compact/events")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get("content-type").unwrap(), "text/event-stream");
    assert!(std::str::from_utf8(&sse_bytes).unwrap().contains("event: done"));

    // Verify endpoint + SSE stream
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/repos/host01/verify")
            .header("cookie", &cookie_hdr)
            .header("hx-request", "true")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    let (st, _, sse_ver) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/localgrp/repos/host01/verify/events")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(std::str::from_utf8(&sse_ver).unwrap().contains("event: done"));

    // 8. Typed confirmations: wrong -> 400, right -> 303
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/repos/host01/reindex")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::from_static(b"confirm=wrong")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/repos/host01/reindex")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::from_static(b"confirm=localgrp%2Fhost01")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // Delete repo typed confirm
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/repos/host01/delete")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::from_static(b"confirm=nope")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/repos/host01/delete")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::from_static(b"confirm=host01")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // Trash JSON -> find trash_name -> test restore & purge typed confirmation!
    let (st, _, trash_json) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/trash?format=json")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let trash_arr: serde_json::Value = serde_json::from_slice(&trash_json).unwrap();
    let trash_name = trash_arr[0]["trash_name"].as_str().unwrap().to_string();

    // Restore under original name -> delete again -> purge wrong confirm -> purge right confirm
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/trash/localgrp/{trash_name}/restore"))
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/repos/host01/delete")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::from_static(b"confirm=host01")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    let (_, _, trash_json2) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/trash?format=json")
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    let trash_name2 = serde_json::from_slice::<serde_json::Value>(&trash_json2).unwrap()[0]["trash_name"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/trash/localgrp/{trash_name2}/purge"))
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::from_static(b"confirm=wrong-name")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/trash/localgrp/{trash_name2}/purge"))
            .header("cookie", &cookie_hdr)
            .body(Full::new(Bytes::from(format!("confirm={trash_name2}"))))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // 9. Tools actions (cache clear, reload, s3 rescan) & logout
    for tool_post in ["/tools/cache/clear", "/tools/reload", "/tools/s3/rescan", "/logout"] {
        let (st, _, _) = send(
            h.ui_addr,
            Request::builder()
                .method(Method::POST)
                .uri(tool_post)
                .header("cookie", &cookie_hdr)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER, "post={tool_post}");
    }

    h.shutdown().await;
}
