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

use crate::auth::{AuthConfigFile, AuthStore, CompiledAuth, GroupLocalRole};
use crate::config::{Config, StorageConfig, UiConfig};
use crate::http::handlers::AppState;
use crate::http::spawn_plain_tcp_listener_with_policy;
use crate::http::telemetry::{HttpTelemetry, ListenerDescription, ListenerKind, ListenerPolicy, PeerInfo};
use crate::reload::Reloader;
use crate::storage::multi_repo::StorageManager;
use base64::Engine as _;
use crate::config::{BcachefsSnapshotMode, PeerConfig};
use crate::config_store::{ConfigStore, ConfigStoreError, ConfigTarget, ConfigValidator};
use crate::peer::{
    PeerKeyAlg, PeerReplicationEngine, PeerRpcHandler, PeerTransport,
    generate_self_signed_peer_cert, write_peer_cert_files,
};
use crate::storage::bcachefs::tests::MockBcachefsBackend;
use crate::storage::peer_state::PeerStateStore;
use crate::storage::s3_repo::S3GroupClient;
use crate::storage::{ObjectId, ObjectKind, ObjectRepo};

use super::assets::static_path;
use super::auth::SESSION_COOKIE_NAME;
use super::limiter::LoginLimiterOptions;
use super::proxy::ProxyMeta;
use super::sse::SseTimings;
use super::users::UiUsersTable;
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
            min_free_bytes: 0,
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

    // 6. Login as op & issue a real POST so /requests displays Bytes + phase timing breakdown
    let probe_payload = vec![0x5Au8; 4096];
    let probe_hex = hex::encode(Sha256::digest(&probe_payload));
    let auth_basic = base64::engine::general_purpose::STANDARD.encode("restic:repo-pass");
    let (st, _, _) = send(
        h.main_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/backup/localgrp/host01/data/{probe_hex}"))
            .header("authorization", format!("Basic {auth_basic}"))
            .header("content-length", probe_payload.len().to_string())
            .body(Full::new(Bytes::from(probe_payload)))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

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
        if path == "/requests" {
            let html = std::str::from_utf8(&html_body).unwrap();
            assert!(html.contains("<th>Bytes</th>"));
            assert!(html.contains("read ") && html.contains("store "));
        }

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
        let val: serde_json::Value = serde_json::from_slice(&json_body).unwrap();
        if path == "/requests" {
            let recent = val["recent"].as_array().unwrap();
            let put_entry = recent
                .iter()
                .find(|e| e["op"] == "put_blob" && e["group"] == "localgrp")
                .expect("put_blob entry present in /requests?format=json");
            assert_eq!(put_entry["bytes_in"].as_u64(), Some(4096));
            assert!(put_entry["body_read_ms"].as_u64().is_some());
            assert!(put_entry["body_read_us"].as_u64().is_some());
            assert!(put_entry["storage_ms"].as_u64().is_some());
            assert!(put_entry["storage_us"].as_u64().is_some());
        }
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

fn find_cookie(hdrs: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for v in hdrs.get_all("set-cookie") {
        if let Ok(s) = v.to_str()
            && let Some(kv) = s.split(';').next()
            && kv.trim_start().starts_with(&prefix)
        {
            return Some(kv.trim().to_string());
        }
    }
    None
}

async fn ui_login(ui_addr: SocketAddr, user: &str, pw: &str) -> Result<String, StatusCode> {
    let (st, hdrs, _) = send(
        ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(format!(
                "username={user}&password={pw}"
            ))))
            .unwrap(),
    )
    .await;
    if st != StatusCode::SEE_OTHER {
        return Err(st);
    }
    find_cookie(&hdrs, SESSION_COOKIE_NAME).ok_or(StatusCode::INTERNAL_SERVER_ERROR)
}

async fn pop_flash_page(ui_addr: SocketAddr, session_cookie: &str, post_hdrs: &HeaderMap, get_uri: &str) -> String {
    let mut parts = vec![session_cookie.to_string()];
    for v in post_hdrs.get_all("set-cookie") {
        if let Ok(s) = v.to_str()
            && let Some(kv) = s.split(';').next()
            && !kv.trim().is_empty()
        {
            parts.push(kv.trim().to_string());
        }
    }
    let combined = parts.join("; ");
    let (st, _, body) = send(
        ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri(get_uri)
            .header("cookie", combined)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    String::from_utf8(body.to_vec()).unwrap()
}

fn extract_token_prefixed(haystack: &str, prefix: &str) -> String {
    let idx = haystack
        .find(prefix)
        .unwrap_or_else(|| panic!("expected token prefix {prefix:?} in:\n{haystack}"));
    haystack[idx..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

struct PeerUiNode {
    ui_addr: SocketAddr,
    main_addr: SocketAddr,
    auth: Arc<AuthStore>,
    peer_state: Arc<PeerStateStore>,
    storage: Arc<StorageManager>,
    repl: Arc<PeerReplicationEngine>,
    transport: Arc<PeerTransport>,
    peers_cfg: crate::peer::PeersConfig,
    shut_tx: watch::Sender<bool>,
    cancel: CancellationToken,
    _dir: tempfile::TempDir,
}

impl PeerUiNode {
    #[allow(clippy::too_many_arguments)]
    async fn start(
        node_name: &str,
        peer_name: &str,
        cfg_toml: &str,
        ui_toml: &str,
        bind_udp: std::net::UdpSocket,
        endpoint: Option<String>,
        cert_dir: std::path::PathBuf,
        peer_sha: [u8; 32],
    ) -> Self {
        Self::start_with_options(
            node_name,
            peer_name,
            cfg_toml,
            ui_toml,
            bind_udp,
            endpoint,
            cert_dir,
            peer_sha,
            "bidirectional",
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_options(
        node_name: &str,
        peer_name: &str,
        cfg_toml: &str,
        ui_toml: &str,
        bind_udp: std::net::UdpSocket,
        endpoint: Option<String>,
        cert_dir: std::path::PathBuf,
        peer_sha: [u8; 32],
        sync_config: &str,
        bcachefs: Option<Arc<dyn crate::storage::bcachefs::BcachefsBackend>>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("config.toml");
        let ui_users_path = dir.path().join("ui-users.toml");
        std::fs::write(&cfg_path, cfg_toml).unwrap();
        std::fs::write(&ui_users_path, ui_toml).unwrap();

        let peer_sha_hex = hex::encode(peer_sha);
        let ep_line = endpoint
            .as_deref()
            .map(|ep| format!("endpoint = {ep:?}\n"))
            .unwrap_or_default();
        let peers_toml = format!(
            "node_name = {node_name:?}\n\n[[peers]]\nname = {peer_name:?}\ncert_sha256 = {peer_sha_hex:?}\nsync_config = {sync_config:?}\n{ep_line}"
        );
        let peers_cfg = crate::peer::PeersConfig::from_toml_str(&peers_toml).unwrap();
        let peers_handle = Arc::new(arc_swap::ArcSwap::from_pointee(Some(peers_cfg.clone())));
        let peer_state = Arc::new(PeerStateStore::init_on_base_path(&data_dir).unwrap());
        let validator = ConfigValidator::new(data_dir.clone(), 1024 * 1024, None)
            .with_peers_config(Some(node_name.to_string()), Arc::clone(&peers_handle));
        let config_store = ConfigStore::local_with_peer(
            cfg_path.clone(),
            ui_users_path.clone(),
            Arc::clone(&peer_state),
            validator,
        );
        let cfg_snap = config_store.load(ConfigTarget::Config).await.unwrap();
        let ui_snap = config_store.load(ConfigTarget::UiUsers).await.unwrap();
        config_store
            .sync_startup_peer_meta(ConfigTarget::Config, Some(&cfg_snap))
            .unwrap();
        config_store
            .sync_startup_peer_meta(ConfigTarget::UiUsers, Some(&ui_snap))
            .unwrap();

        let compiled = config_store
            .compile_auth_from_str(&cfg_snap.raw_toml)
            .unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let ui_users = Arc::new(UiUsersStore::new(
            UiUsersTable::parse(&ui_snap.raw_toml).unwrap(),
        ));

        let storage_cfg = StorageConfig {
            base_path: data_dir,
            pack_target_size: 4096,
            group_commit_window: Duration::ZERO,
            min_free_bytes: 0,
            bcachefs_snapshots: if bcachefs.is_some() {
                BcachefsSnapshotMode::Enabled
            } else {
                BcachefsSnapshotMode::Disabled
            },
            ..StorageConfig::default()
        };
        let cancel = CancellationToken::new();
        let storage = match bcachefs {
            Some(backend) => Arc::new(
                StorageManager::open_with_bcachefs_backend(storage_cfg, cancel.clone(), backend)
                    .unwrap(),
            ),
            None => Arc::new(StorageManager::open(storage_cfg, cancel.clone()).unwrap()),
        };
        storage.sync_groups(&auth.snapshot(), false).await.unwrap();

        bind_udp.set_nonblocking(true).unwrap();
        let peer_cfg = PeerConfig {
            enabled: true,
            peers_file: None,
            listen_quic: Vec::new(),
            tls_cert_file: Some(cert_dir.join("peer.crt")),
            tls_key_file: Some(cert_dir.join("peer.key")),
            concurrency: 2,
            max_bandwidth_bytes_per_sec: 0,
            sync_timeout: Duration::from_secs(5),
            reconcile_interval: Duration::ZERO,
            ..PeerConfig::default()
        };

        let reloader = Arc::new(Reloader::with_config_store(
            Arc::clone(&auth),
            Arc::clone(&storage),
            Arc::clone(&config_store),
            None,
        ));
        let hook_cs = Arc::clone(&config_store);
        let hook_u = Arc::clone(&ui_users);
        reloader.register_async_hook(
            "ui_users",
            Arc::new(move || {
                let cs = Arc::clone(&hook_cs);
                let u = Arc::clone(&hook_u);
                Box::pin(async move {
                    match cs.load(ConfigTarget::UiUsers).await {
                        Ok(s) => Ok(format!("loaded {}", u.reload_from_str(&s.raw_toml)?)),
                        Err(ConfigStoreError::NotFound(_)) => {
                            u.replace(UiUsersTable::default());
                            Ok("cleared".to_string())
                        }
                        Err(e) => Err(e.to_string()),
                    }
                })
            }),
        );
        config_store.attach_reloader(&reloader);

        let repl = PeerReplicationEngine::new(
            peer_cfg.clone(),
            Arc::clone(&peers_handle),
            Arc::clone(&peer_state),
            Arc::clone(&storage),
            Arc::clone(&auth),
        );
        repl.attach_config_sync(Arc::clone(&config_store), Arc::clone(&reloader));
        config_store.attach_peer_replicator(&repl);

        let free_st = Arc::clone(&storage);
        let repl_weak = Arc::downgrade(&repl);
        let group_hellos_fn = Arc::new(move |peer_name: &str| {
            repl_weak
                .upgrade()
                .map(|r| r.build_group_hellos_for_peer(peer_name))
                .unwrap_or_default()
        });
        let transport = PeerTransport::start(
            peer_cfg,
            peers_handle,
            Arc::clone(&peer_state),
            vec![bind_udp],
            Arc::new(move || free_st.cached_free_bytes()),
            group_hellos_fn,
            Arc::clone(&repl) as Arc<dyn PeerRpcHandler>,
            cancel.child_token(),
        )
        .await
        .unwrap();
        repl.attach_transport(&transport);
        repl.spawn_background_tasks().await;

        let handler = Arc::new(
            UiHandler::new(
                Arc::clone(&ui_users),
                Some(b"cluster-ui-session-secret-32-by!"),
                Duration::from_secs(3600),
            )
            .with_sse_timings(SseTimings {
                poll_interval: Duration::from_millis(25),
                min_interval: Duration::from_millis(5),
                keepalive_interval: Duration::from_secs(5),
            }),
        );

        let ui_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ui_addr = ui_tl.local_addr().unwrap();
        let main_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let main_addr = main_tl.local_addr().unwrap();

        let (shut_tx, shut_rx) = watch::channel(false);
        let app = Arc::new(
            AppState::new(
                Arc::clone(&storage),
                Arc::clone(&auth),
                reloader,
                Arc::new(HttpTelemetry::default()),
                Arc::new(UiConfig {
                    enabled: true,
                    users_file: ui_users_path,
                    ..UiConfig::default()
                }),
                vec![ListenerDescription {
                    address: ui_addr.to_string(),
                    kind: ListenerKind::UiHttp,
                    policy: ListenerPolicy::ui_only(ListenerKind::UiHttp),
                }],
                shut_rx.clone(),
                None,
            )
            .with_ui_router(handler)
            .with_peer_replicator(Arc::clone(&repl)),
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
            auth,
            peer_state,
            storage,
            repl,
            transport,
            peers_cfg,
            shut_tx,
            cancel,
            _dir: dir,
        }
    }

    async fn shutdown(self) {
        let _ = self.shut_tx.send(true);
        self.repl.cancel();
        self.transport.shutdown().await;
        self.repl.shutdown().await;
        self.cancel.cancel();
        self.storage.shutdown().await;
    }
}

#[tokio::test]
async fn ui_peer_single_node_tab_and_sse() {
    let h = UiHarness::start().await;
    let cookie = ui_login(h.ui_addr, "op", "ui-secret-123").await.unwrap();

    let (st, _, html_b) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let html = String::from_utf8(html_b.to_vec()).unwrap();
    assert!(html.contains("Peer Replication"));
    assert!(html.contains("MEGAREST_PEER_ENABLED=false"));

    let (st, _, json_b) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer?format=json")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let j: serde_json::Value = serde_json::from_slice(&json_b).unwrap();
    assert_eq!(j["peer_enabled"], false);
    assert_eq!(j["config_read_only"], false);
    assert!(j["peers_config_redacted"].is_null());
    assert_eq!(j["peers"].as_array().unwrap().len(), 0);
    assert_eq!(j["groups"].as_array().unwrap().len(), 0);
    assert_eq!(j["repos"].as_array().unwrap().len(), 0);
    assert!(j["process_resources"].is_object());

    // Disabled peer actions fail cleanly with 400 on ?format=json
    let (st, _, _) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/resync?format=json")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // /peer/events streams SSE frames cleanly on shutdown
    let shut = h.shut_tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = shut.send(true);
    });
    let (st, hdr, sse_b) = send(
        h.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer/events")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get("content-type").unwrap(), "text/event-stream");
    let sse_s = String::from_utf8_lossy(&sse_b);
    assert!(sse_s.contains("data:"));
    assert!(sse_s.contains("Standalone (Disabled)"));

    h.shutdown().await;
}

#[tokio::test]
async fn ui_two_node_peer_actions_in_ui_config_tokens_portal_ui_users_and_quic_push() {
    let certs_dir = tempfile::tempdir().unwrap();
    let dir_a = certs_dir.path().join("a");
    let dir_b = certs_dir.path().join("b");
    let c_a = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-a", 365).unwrap();
    let c_b = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-b", 365).unwrap();
    write_peer_cert_files(&dir_a, &c_a, true).unwrap();
    write_peer_cert_files(&dir_b, &c_b, true).unwrap();
    let sha_a = hex::decode(&c_a.sha256_hex).unwrap().try_into().unwrap();
    let sha_b = hex::decode(&c_b.sha256_hex).unwrap().try_into().unwrap();

    let sock_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let base_pw = bcrypt::hash("initial-pw", 4).unwrap();
    let init_cfg = format!(
        "[[users]]\nname = \"seed\"\npassword_hash = \"{base_pw}\"\n\n\
         [replication_profiles.pair]\nactive = [\"node-a\", \"node-b\"]\n\n\
         [groups.seedgrp]\nreplication_profile = \"pair\"\n"
    );
    let ui_pw = bcrypt::hash("ui-pass-123", 4).unwrap();
    let init_ui = format!(
        "[[users]]\nusername = \"op\"\npassword_hash = \"{ui_pw}\"\n"
    );

    let node_b = PeerUiNode::start(
        "node-b",
        "node-a",
        &init_cfg,
        &init_ui,
        sock_b,
        None,
        dir_b,
        sha_a,
    )
    .await;
    let node_a = PeerUiNode::start(
        "node-a",
        "node-b",
        &init_cfg,
        &init_ui,
        sock_a,
        Some(addr_b.to_string()),
        dir_a,
        sha_b,
    )
    .await;

    // Wait for PQC mTLS QUIC connection to establish
    assert!(
        node_a
            .transport
            .wait_connected("node-b", Duration::from_secs(5))
            .await
            .is_ok()
    );
    assert!(
        node_b
            .transport
            .wait_connected("node-a", Duration::from_secs(5))
            .await
            .is_ok()
    );

    let cookie_a = ui_login(node_a.ui_addr, "op", "ui-pass-123").await.unwrap();
    let cookie_b = ui_login(node_b.ui_addr, "op", "ui-pass-123").await.unwrap();

    // 1. Live Tab 6 /peer JSON & resync
    let (st, _, pj) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer?format=json")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pv: serde_json::Value = serde_json::from_slice(&pj).unwrap();
    assert_eq!(pv["node_name"], "node-a");
    assert!(pv["node_id"].as_str().is_some_and(|s| s.len() == 32));
    assert_eq!(pv["peer_enabled"], true);
    assert_eq!(pv["config_read_only"], false);
    assert!(pv["peers_config_redacted"].is_object());
    let peers_arr = pv["peers"].as_array().unwrap();
    assert_eq!(peers_arr.len(), 1);
    assert_eq!(peers_arr[0]["name"], "node-b");
    assert_eq!(peers_arr[0]["state"], "connected");
    assert_eq!(peers_arr[0]["sync_config"], "bidirectional");
    assert!(peers_arr[0]["node_id"].as_str().is_some_and(|s| s.len() == 32));
    assert!(peers_arr[0]["cert_expiry"].is_object());
    assert!(peers_arr[0]["pipeline_stats"].is_object());
    let groups_arr = pv["groups"].as_array().unwrap();
    assert_eq!(groups_arr.len(), 1);
    assert_eq!(groups_arr[0]["group"], "seedgrp");
    assert_eq!(groups_arr[0]["local_role"], "active");
    assert_eq!(groups_arr[0]["group_epoch"], 1);
    assert_eq!(groups_arr[0]["standalone_mode"], false);
    assert_eq!(groups_arr[0]["needs_rebootstrap"], false);
    assert_eq!(groups_arr[0]["assignments"][0]["peer_name"], "node-b");
    assert_eq!(groups_arr[0]["assignments"][0]["connected"], true);
    assert_eq!(groups_arr[0]["assignments"][0]["fenced"], false);
    assert!(pv["repos"].is_array());
    assert!(pv["process_resources"].is_object());

    // Full /peer HTML and HTMX partial render stable details/focus keys for telemetry persistence.
    let (st, _, html_b) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let html = String::from_utf8(html_b.to_vec()).unwrap();
    assert!(html.contains(r#"data-details-key="peer-telemetry:node-b""#));
    assert!(html.contains(r#"data-focus-key="peer-telemetry:node-b""#));

    let (st, _, partial_b) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer")
            .header("cookie", &cookie_a)
            .header("HX-Request", "true")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let partial = String::from_utf8(partial_b.to_vec()).unwrap();
    assert!(partial.contains(r#"data-details-key="peer-telemetry:node-b""#));
    assert!(partial.contains(r#"data-focus-key="peer-telemetry:node-b""#));

    let (st, _, resync_b) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/resync?format=json")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rep: serde_json::Value = serde_json::from_slice(&resync_b).unwrap();
    assert!(rep.get("repos_checked").is_some());

    // 2. Conflict flag visibility + typed confirmation clearing
    node_a
        .peer_state
        .update_node_meta(|m| {
            m.config_conflict = true;
            Ok(())
        })
        .unwrap();
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/conflicts/clear")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"target=config&confirm=WRONG")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/conflicts/clear")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"target=config&confirm=CLEAR+CONFLICT",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(!node_a.peer_state.node_meta().config_conflict);

    // 3. In-UI Group Create, Settings, Group Users, Capability Tokens & QUIC ConfigPush convergence
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/create")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"name=friends&backend=local&active=node-a%2Cnode-b&quota=1GiB&snapshot_schedule=6h&snapshot_retention=7d%3A14",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(node_a.auth.snapshot().groups.contains_key("friends"));
    {
        let snap = node_a.auth.snapshot();
        let friends = &snap.groups["friends"];
        assert_eq!(friends.local_role, GroupLocalRole::Active);
        assert!(friends.has_any_replication());
        assert_eq!(friends.active_nodes, vec!["node-a", "node-b"]);
        assert_eq!(friends.replication_profile, None);
    }

    // Mutually exclusive replication_profile + inline active must return 400
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/settings")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"replication_profile=pair&active=node-a",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Inherited pack_target_size must render empty value with placeholder, not formatted human_bytes.
    let (st, _, body) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/friends")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let group_html = String::from_utf8_lossy(&body);
    assert!(
        group_html.contains(
            r#"id="gs-pts" name="pack_target_size" class="form-control form-control-sm" value="" placeholder="inherit ("#
        ),
        "expected inherited pack_target_size to use empty value and inherit placeholder: {group_html}"
    );

    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/settings")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"replication_profile=pair&pack_target_size=&active=&passive=&archive=&quota=2GiB&snapshot_schedule=12h&snapshot_retention=14d",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    {
        let snap = node_a.auth.snapshot();
        let friends = &snap.groups["friends"];
        assert_eq!(friends.replication_profile.as_deref(), Some("pair"));
        assert!(friends.has_any_replication());
        assert_eq!(friends.quota_bytes, Some(2 * 1024 * 1024 * 1024));
        let cfg_raw = std::fs::read_to_string(node_a._dir.path().join("config.toml")).unwrap();
        let raw_doc = crate::auth::AuthConfigFile::parse(&cfg_raw).unwrap();
        assert_eq!(raw_doc.groups["friends"].pack_target_size, None);
    }

    // Group user add -> verify HTTP Basic Auth on main storage listener & Node B QUIC ConfigPush!
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/users/add")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"username=friend1&password=friendpw1&can_delete=1",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("friend1:friendpw1")
    );
    let (st, _, _) = send(
        node_a.main_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/backup/friends/r1/?create=true")
            .header("authorization", &basic)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Node B converged via QUIC ConfigPush!
    let (st, _, _) = send(
        node_b.main_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/backup/friends/r1b/?create=true")
            .header("authorization", &basic)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Group user remove typed confirm check
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/users/remove")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"username=friend1&confirm=nope")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/users/remove")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"username=friend1&confirm=friend1",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // Capability token generate -> one-time flash -> works on /t/{mr1_...}/r2/ on Node A & B -> never re-displayed -> revoke
    let (st, hdr, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/tokens/add")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"id=laptop01&repos=r2&can_delete=1&expires_in=30d",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let flash_html = pop_flash_page(node_a.ui_addr, &cookie_a, &hdr, "/groups/friends").await;
    let cap_secret = extract_token_prefixed(&flash_html, "mr1_");
    // Second GET without flash never contains plaintext capability secret!
    let (st, _, clean_html) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/friends")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let clean_s = String::from_utf8(clean_html.to_vec()).unwrap();
    assert!(clean_s.contains("laptop01"));
    assert!(!clean_s.contains(&cap_secret));

    // Create r2 via capability token on Node A (sync-created on Node B too), then verify /t/{secret}/r2/locks
    // succeeds on BOTH Node A and Node B (via QUIC ConfigPush), while /r1/ is blocked (404)!
    let (st_create, _, _) = send(
        node_a.main_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{cap_secret}/r2/?create=true"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_create, StatusCode::OK);

    for addr in [node_a.main_addr, node_b.main_addr] {
        let (st_ok, _, _) = send(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/t/{cap_secret}/r2/locks/"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);

        let (st_denied, _, _) = send(
            addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/t/{cap_secret}/r1/?create=true"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_denied, StatusCode::NOT_FOUND);
    }

    // Revoke capability token -> /t/{secret}/r2/ immediately rejected
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/tokens/revoke")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"id=laptop01&confirm=laptop01",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (st, _, _) = send(
        node_a.main_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{cap_secret}/r2/?create=true"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. Global users + Portal providers/users/invites + UI operators CRUD via /tools/*
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/users/add")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"username=guser&password=gpw",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(node_a.auth.snapshot().global_users.contains_key("guser"));
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/users/remove")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"username=guser&confirm=guser",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // Portal provider add -> redacted on /tools
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/portal/providers/add")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"id=authentik&kind=oidc&issuer=https%3A%2F%2Fauth.example.com%2F&client_id=cid1&client_secret=super-oauth-secret",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (st, _, tools_b) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/tools")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tools_s = String::from_utf8(tools_b.to_vec()).unwrap();
    assert!(tools_s.contains("inline(redacted)"));
    assert!(!tools_s.contains("super-oauth-secret"));

    // Portal user add + update + invite create (one-time secret) + revoke + clean up
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/portal/users/add")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"username=Alice&password=ppw1&groups=friends&identities=authentik%3Aalice%40example.com",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/portal/users/update")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"username=alice&groups=friends%2Cseedgrp",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(node_a.auth.snapshot().portal_users["alice"].groups.len(), 2);

    let (st, inv_hdr, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/portal/invites/add")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"id=inv-u1&username=bob&groups=friends&ttl=48h",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let inv_flash = pop_flash_page(node_a.ui_addr, &cookie_a, &inv_hdr, "/tools").await;
    let inv_secret = extract_token_prefixed(&inv_flash, "mri1_");
    let (_, _, tools_clean) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/tools")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert!(!String::from_utf8(tools_clean.to_vec()).unwrap().contains(&inv_secret));

    for (uri, body) in [
        ("/tools/portal/invites/revoke", "id=inv-u1&confirm=inv-u1"),
        ("/tools/portal/users/remove", "username=alice&confirm=alice"),
        ("/tools/portal/providers/remove", "id=authentik&confirm=authentik"),
    ] {
        let (st, _, _) = send(
            node_a.ui_addr,
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("cookie", &cookie_a)
                .body(Full::new(Bytes::from_static(body.as_bytes())))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER, "uri={uri}");
    }

    // UI operators CRUD: add ops2 -> login works on both Node A & Node B (via QUIC ConfigPush) -> passwd -> remove -> prevent last removal
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/ui-users/add")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"username=ops2&password=op2pw1")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(ui_login(node_a.ui_addr, "ops2", "op2pw1").await.is_ok());
    assert!(ui_login(node_b.ui_addr, "ops2", "op2pw1").await.is_ok());

    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/ui-users/passwd")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"username=ops2&password=op2pw2")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(ui_login(node_a.ui_addr, "ops2", "op2pw2").await.is_ok());
    assert!(ui_login(node_a.ui_addr, "ops2", "op2pw1").await.is_err());

    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/ui-users/remove")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"username=ops2&confirm=ops2")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // Cannot remove the last remaining UI operator (`op`)
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/tools/ui-users/remove")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"username=op&confirm=op")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Group delete from config
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/friends/delete")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"confirm=friends")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(!node_a.auth.snapshot().groups.contains_key("friends"));

    // 5. Break-glass standalone mode on Node A + Rebootstrap from Node A on Node B!
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/break-glass")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"group=seedgrp&confirm=WRONG")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/break-glass")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"confirm=ENABLE+STANDALONE+MODE",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/break-glass")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(
                b"group=seedgrp&confirm=ENABLE+STANDALONE+MODE",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(node_a.repl.group_epoch_state("seedgrp").group_epoch, 2);
    assert!(node_a.repl.group_epoch_state("seedgrp").standalone_mode);

    // Wrong confirm 400 on Node B rebootstrap
    let (st, _, _) = send(
        node_b.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/rebootstrap")
            .header("cookie", &cookie_b)
            .body(Full::new(Bytes::from_static(
                b"group=seedgrp&peer=node-a&confirm=NOPE",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Clear standalone_mode on Node A cleanly so QUIC reconnects at epoch 2, then rebootstrap Node B!
    node_a.repl.exit_group_standalone_mode("seedgrp").unwrap();
    let (st, _, rb_json) = send(
        node_b.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/rebootstrap?format=json")
            .header("cookie", &cookie_b)
            .body(Full::new(Bytes::from_static(
                b"group=seedgrp&peer=node-a&confirm=REBOOTSTRAP+FROM+PEER&epoch=2",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body={}", String::from_utf8_lossy(&rb_json));
    assert_eq!(node_b.repl.group_epoch_state("seedgrp").group_epoch, 2);

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn ui_group_bcachefs_snapshots_init_create_restore_409_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let base_path = dir.path().join("data");
    std::fs::create_dir_all(&base_path).unwrap();
    let cfg_path = dir.path().join("config.toml");
    let ui_users_path = dir.path().join("ui-users.toml");
    std::fs::write(&cfg_path, "[groups.localgrp]\nbackend = \"local\"\n").unwrap();
    let ui_hash = bcrypt::hash("ui-secret-123", 4).unwrap();
    std::fs::write(
        &ui_users_path,
        format!("[[users]]\nusername = \"op\"\npassword_hash = \"{ui_hash}\"\n"),
    )
    .unwrap();

    let validator = ConfigValidator::new(base_path.clone(), 1024 * 1024, None);
    let config_store =
        ConfigStore::local(cfg_path.clone(), ui_users_path.clone(), validator);
    let doc = AuthConfigFile::load(&cfg_path).unwrap();
    let compiled = CompiledAuth::from_file_doc(&doc, &base_path, 1024 * 1024).unwrap();
    let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
    let ui_users = Arc::new(UiUsersStore::load(&ui_users_path).unwrap());

    let mock = MockBcachefsBackend::new(true, Some(10 * 1024 * 1024 * 1024));
    let storage = Arc::new(
        StorageManager::open_with_bcachefs_backend(
            StorageConfig {
                base_path: base_path.clone(),
                pack_target_size: 4096,
                bcachefs_snapshots: BcachefsSnapshotMode::Enabled,
                min_free_bytes: 0,
                ..StorageConfig::default()
            },
            CancellationToken::new(),
            Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        )
        .unwrap(),
    );

    let rk = ObjectRepo {
        group: "localgrp".to_string(),
        repo: "host01".to_string(),
    };
    storage.local().create_repo(&rk, 4096).await.unwrap();
    {
        let g = storage.local().open_repo(&rk, 4096).await.unwrap();
        g.put_blob_bytes(ObjectId::config(), b"snap-ui-cfg").await.unwrap();
    }

    let reloader = Arc::new(Reloader::with_config_store(
        Arc::clone(&auth),
        Arc::clone(&storage),
        Arc::clone(&config_store),
        None,
    ));
    config_store.attach_reloader(&reloader);

    let handler = Arc::new(UiHandler::new(
        ui_users,
        Some(b"snap-ui-session-secret-32bytes!"),
        Duration::from_secs(3600),
    ));
    let ui_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_tl.local_addr().unwrap();
    let (shut_tx, shut_rx) = watch::channel(false);
    let app = Arc::new(
        AppState::new(
            Arc::clone(&storage),
            auth,
            reloader,
            Arc::new(HttpTelemetry::default()),
            Arc::new(UiConfig {
                enabled: true,
                users_file: ui_users_path,
                ..UiConfig::default()
            }),
            Vec::new(),
            shut_rx.clone(),
            None,
        )
        .with_ui_router(handler),
    );
    let h_srv = spawn_plain_tcp_listener_with_policy(
        ui_tl,
        app,
        shut_rx,
        ListenerPolicy::ui_only(ListenerKind::UiHttp),
    );

    let cookie = ui_login(ui_addr, "op", "ui-secret-123").await.unwrap();

    // Init bcachefs group subvolume
    let (st, _, _) = send(
        ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/snapshots/init")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // Create snapshot
    let (st, _, _) = send(
        ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/snapshots/create")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // JSON snapshot status endpoint lists 1 snapshot containing host01
    let (st, _, sj) = send(
        ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/localgrp/snapshots?format=json")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snap_v: serde_json::Value = serde_json::from_slice(&sj).unwrap();
    assert_eq!(snap_v["enabled"], true);
    assert_eq!(snap_v["is_subvolume"], true);
    let snap_name = snap_v["snapshots"][0]["name"].as_str().unwrap().to_string();
    assert_eq!(snap_v["snapshots"][0]["repos"][0], "host01");

    // Existing GET /groups/localgrp?format=json still returns Vec<RepoRowView>
    let (st, _, gj) = send(
        ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/localgrp?format=json")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let g_arr: serde_json::Value = serde_json::from_slice(&gj).unwrap();
    assert!(g_arr.is_array());

    // Restore snapshot -> host01-restored -> repeat returns 409 Conflict!
    let restore_body = format!("snapshot={snap_name}&source_repo=host01&target_repo=host01-restored");
    let (st, _, _) = send(
        ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/snapshots/restore")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::from(restore_body.clone())))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(base_path.join("localgrp/host01-restored/packs").is_dir());

    let (st, _, _) = send(
        ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/snapshots/restore")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::from(restore_body)))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Delete snapshot typed confirm: wrong -> 400, match -> 303 & removed
    let (st, _, _) = send(
        ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/snapshots/delete")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::from(format!(
                "snapshot={snap_name}&confirm=wrong"
            ))))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send(
        ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/localgrp/snapshots/delete")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::from(format!(
                "snapshot={snap_name}&confirm={snap_name}"
            ))))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    let (st, _, sj2) = send(
        ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/groups/localgrp/snapshots?format=json")
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sj2).unwrap()["snapshots"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let _ = shut_tx.send(true);
    let _ = h_srv.await;
    storage.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ui_admin_soft_delete_2pc_trash_restore_and_readonly_guards() {
    let certs_dir = tempfile::tempdir().unwrap();
    let dir_a = certs_dir.path().join("a");
    let dir_b = certs_dir.path().join("b");
    let c_a = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-a", 365).unwrap();
    let c_b = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-b", 365).unwrap();
    write_peer_cert_files(&dir_a, &c_a, true).unwrap();
    write_peer_cert_files(&dir_b, &c_b, true).unwrap();
    let sha_a = hex::decode(&c_a.sha256_hex).unwrap().try_into().unwrap();
    let sha_b = hex::decode(&c_b.sha256_hex).unwrap().try_into().unwrap();

    let sock_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let user_pw = bcrypt::hash("restic-pass", 4).unwrap();
    let init_cfg = format!(
        "[[users]]\nname = \"restic\"\npassword_hash = \"{user_pw}\"\ncan_delete = true\ncan_delete_repo = true\n\n\
         [replication_profiles.pair]\nactive = [\"node-a\", \"node-b\"]\n\n\
         [groups.activegrp]\nreplication_profile = \"pair\"\n\n\
         [groups.passivegrp]\nactive = [\"node-b\"]\npassive = [\"node-a\"]\n\n\
         [groups.archivegrp]\nactive = [\"node-b\"]\narchive = [\"node-a\"]\n"
    );
    let ui_pw = bcrypt::hash("ui-pass-123", 4).unwrap();
    let init_ui = format!("[[users]]\nusername = \"op\"\npassword_hash = \"{ui_pw}\"\n");
    let mock_bcachefs = MockBcachefsBackend::new(true, Some(10 * 1024 * 1024 * 1024));

    let node_b = PeerUiNode::start_with_options(
        "node-b",
        "node-a",
        &init_cfg,
        &init_ui,
        sock_b,
        None,
        dir_b,
        sha_a,
        "pull",
        None,
    )
    .await;
    let node_a = PeerUiNode::start_with_options(
        "node-a",
        "node-b",
        &init_cfg,
        &init_ui,
        sock_a,
        Some(addr_b.to_string()),
        dir_a,
        sha_b,
        "bidirectional",
        Some(Arc::clone(&mock_bcachefs) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>),
    )
    .await;

    assert!(
        node_a
            .transport
            .wait_connected("node-b", Duration::from_secs(5))
            .await
            .is_ok()
    );
    assert!(
        node_b
            .transport
            .wait_connected("node-a", Duration::from_secs(5))
            .await
            .is_ok()
    );

    let cookie_a = ui_login(node_a.ui_addr, "op", "ui-pass-123").await.unwrap();
    let cookie_b = ui_login(node_b.ui_addr, "op", "ui-pass-123").await.unwrap();

    // Verify config_read_only flags in /peer?format=json
    let (st, _, pj_a) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer?format=json")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pv_a: serde_json::Value = serde_json::from_slice(&pj_a).unwrap();
    assert_eq!(pv_a["config_read_only"], false);

    let (st, _, pj_b) = send(
        node_b.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/peer?format=json")
            .header("cookie", &cookie_b)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pv_b: serde_json::Value = serde_json::from_slice(&pj_b).unwrap();
    assert_eq!(pv_b["config_read_only"], true);

    // Create activegrp/r1 via HTTP (2PC creates on both nodes) and upload config blob
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("restic:restic-pass")
    );
    let (st, _, _) = send(
        node_a.main_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/backup/activegrp/r1/?create=true")
            .header("authorization", &basic)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let cfg_payload = b"cfg-test-12";
    let (st, _, _) = send(
        node_a.main_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/backup/activegrp/r1/config")
            .header("authorization", &basic)
            .header("content-length", cfg_payload.len().to_string())
            .body(Full::new(Bytes::from_static(cfg_payload)))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let rk_active = ObjectRepo {
        group: "activegrp".to_string(),
        repo: "r1".to_string(),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let synced = match node_b
            .storage
            .local()
            .open_repo(&rk_active, 1024 * 1024)
            .await
        {
            Ok(g) => g.head_blob(&ObjectId::config()).is_ok(),
            Err(_) => false,
        };
        if synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for activegrp/r1/config to replicate to node-b"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Offline active peer -> Admin UI soft-delete returns 503 and leaves repo intact locally & remotely
    let empty_peers_a = crate::peer::PeersConfig::from_toml_str("node_name = \"node-a\"\n").unwrap();
    node_a.transport.reload_peers(&empty_peers_a).await.unwrap();
    assert!(!node_a.transport.is_connected("node-b"));

    let (st, _, _) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/activegrp/repos/r1/delete?format=json")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"confirm=r1")))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(node_a.storage.local().repo_exists_on_disk(&rk_active));
    assert!(node_b.storage.local().repo_exists_on_disk(&rk_active));

    // Reconnect node-b -> Admin UI soft-delete succeeds via 2PC and soft-deletes on BOTH nodes
    node_a
        .transport
        .reload_peers(&node_a.peers_cfg)
        .await
        .unwrap();
    assert!(
        node_a
            .transport
            .wait_connected("node-b", Duration::from_secs(5))
            .await
            .is_ok()
    );
    assert!(
        node_b
            .transport
            .wait_connected("node-a", Duration::from_secs(5))
            .await
            .is_ok()
    );

    let (st, _, del_b) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/groups/activegrp/repos/r1/delete?format=json")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::from_static(b"confirm=r1")))
            .unwrap(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "online 2PC soft-delete failed: {}",
        String::from_utf8_lossy(&del_b)
    );
    assert!(!node_a.storage.local().repo_exists_on_disk(&rk_active));
    assert!(!node_b.storage.local().repo_exists_on_disk(&rk_active));

    // 2. Admin UI trash restore on node-a clears soft-delete tombstone, calls notify_local_write,
    //    and re-replicates activegrp/r1 back to node-b.
    let (st, _, trash_j) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/trash?format=json")
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let trash_arr: serde_json::Value = serde_json::from_slice(&trash_j).unwrap();
    let trash_name = trash_arr
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["group"] == "activegrp" && e["repo"] == "r1")
        .expect("activegrp/r1 trash entry present")["trash_name"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, res_b) = send(
        node_a.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/trash/activegrp/{trash_name}/restore?format=json"))
            .header("cookie", &cookie_a)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "trash restore failed: {}",
        String::from_utf8_lossy(&res_b)
    );
    assert!(node_a.storage.local().repo_exists_on_disk(&rk_active));
    assert!(
        node_a
            .peer_state
            .get_soft_deleted_repo("activegrp", "r1")
            .unwrap()
            .is_none()
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let re_synced = match node_b
            .storage
            .local()
            .open_repo(&rk_active, 1024 * 1024)
            .await
        {
            Ok(g) => g.head_blob(&ObjectId::config()).is_ok(),
            Err(_) => false,
        };
        if re_synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for restored activegrp/r1/config to re-replicate to node-b"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Passive & Archive groups reject repo soft-delete, trash restore, and snapshot restore with 403
    for ro_group in ["passivegrp", "archivegrp"] {
        let (st, _, _) = send(
            node_a.ui_addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/groups/{ro_group}/repos/pr1/delete?format=json"))
                .header("cookie", &cookie_a)
                .body(Full::new(Bytes::from_static(b"confirm=pr1")))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "soft-delete on {ro_group}");

        let (st, _, _) = send(
            node_a.ui_addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/trash/{ro_group}/.trash-pr1-123/restore?format=json"))
                .header("cookie", &cookie_a)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "trash restore on {ro_group}");

        let (st, _, _) = send(
            node_a.ui_addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/groups/{ro_group}/snapshots/restore?format=json"))
                .header("cookie", &cookie_a)
                .body(Full::new(Bytes::from_static(
                    b"snapshot=s1&source_repo=pr1&target_repo=pr2",
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "snapshot restore on {ro_group}");

        let (st, _, html_b) = send(
            node_a.ui_addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/groups/{ro_group}"))
                .header("cookie", &cookie_a)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "GET /groups/{ro_group}");
        let html = String::from_utf8(html_b.to_vec()).unwrap();
        assert!(html.contains("read-only replica"));
    }

    // 4. Config-follower node (sync_config = "pull" only) rejects config mutations with 403
    for (uri, body) in [
        ("/groups/create?format=json", "name=newgrp&backend=local"),
        ("/groups/activegrp/settings?format=json", "quota=1GiB"),
        (
            "/groups/activegrp/users/add?format=json",
            "username=u2&password=pw2",
        ),
        ("/tools/ui-users/add?format=json", "username=op2&password=pw2"),
    ] {
        let (st, _, _) = send(
            node_b.ui_addr,
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("cookie", &cookie_b)
                .body(Full::new(Bytes::from_static(body.as_bytes())))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "follower mutation {uri}");
    }

    // Clearing a local conflict banner stays allowed on pull-only followers.
    node_b
        .peer_state
        .update_node_meta(|m| {
            m.config_conflict = true;
            Ok(())
        })
        .unwrap();
    let (st, _, _) = send(
        node_b.ui_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/peer/conflicts/clear?format=json")
            .header("cookie", &cookie_b)
            .body(Full::new(Bytes::from_static(
                b"target=config&confirm=CLEAR+CONFLICT",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!node_b.peer_state.node_meta().config_conflict);

    for page in ["/groups", "/tools", "/peer"] {
        let (st, _, html_b) = send(
            node_b.ui_addr,
            Request::builder()
                .method(Method::GET)
                .uri(page)
                .header("cookie", &cookie_b)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "GET {page} on follower");
        let html = String::from_utf8(html_b.to_vec()).unwrap();
        assert!(html.contains("read-only"), "{page} missing read-only banner");
        assert!(html.contains("disabled"), "{page} missing disabled controls");
    }

    node_a.shutdown().await;
    node_b.shutdown().await;
}
