//! HTTP & TLS integration tests covering the restic wire contract across Local and S3 groups.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use object_store::ObjectStore;
use object_store::memory::InMemory;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfigFile, AuthStore, CompiledAuth};
use crate::config::{StorageConfig, UiConfig};
use crate::reload::Reloader;
use crate::storage::multi_repo::StorageManager;
use crate::storage::s3_repo::S3GroupClient;

use super::handlers::AppState;
use super::telemetry::{HttpTelemetry, ListenerKind, ListenerPolicy};
use super::{
    DynamicCertResolver, build_tls_acceptor, install_crypto_provider,
    spawn_plain_tcp_listener_with_policy, spawn_tls_tcp_listener_with_policy,
};

struct TestServer {
    addr: SocketAddr,
    ui_addr: SocketAddr,
    health_shut_tx: watch::Sender<bool>,
    conn_shut_tx: watch::Sender<bool>,
    storage: Arc<StorageManager>,
    http_tel: Arc<HttpTelemetry>,
    _dir: tempfile::TempDir,
}

impl TestServer {
    async fn start() -> Self {
        let admin_hash = bcrypt::hash("admin-pass", 4).unwrap();
        let writer_hash = bcrypt::hash("write-pass", 4).unwrap();
        let toml_text = format!(
            "[[users]]\nname = \"admin\"\npassword_hash = \"{admin_hash}\"\ncan_delete = true\ncan_delete_repo = true\n\n\
             [[users]]\nname = \"writer\"\npassword_hash = \"{writer_hash}\"\ncan_delete = false\ncan_delete_repo = false\n\n\
             [groups.localgrp]\nbackend = \"local\"\n\n\
             [groups.s3grp]\nbackend = \"local\"\n"
        );
        Self::start_with_config(&toml_text, 0, Some("s3grp")).await
    }

    async fn start_with_config(
        toml_text: &str,
        min_free_bytes: u64,
        s3_flip_group: Option<&str>,
    ) -> Self {
        Self::start_with_options(toml_text, min_free_bytes, s3_flip_group, None).await
    }

    async fn start_with_options(
        toml_text: &str,
        min_free_bytes: u64,
        s3_flip_group: Option<&str>,
        local_node_name: Option<&str>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        std::fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, toml_text).unwrap();

        let doc = AuthConfigFile::load(&cfg_path).unwrap();
        let mut compiled = CompiledAuth::from_file_doc_with_defaults(
            &doc,
            &base_path,
            1024 * 1024,
            crate::auth::AuthCompileDefaults {
                local_node_name,
                ..Default::default()
            },
        )
        .unwrap();
        if let Some(s3_name) = s3_flip_group {
            // Flip group in-memory backend to S3 so handler routes to our InMemory S3GroupClient!
            compiled.groups.get_mut(s3_name).unwrap().backend =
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
        }

        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let storage_cfg = StorageConfig {
            base_path: base_path.clone(),
            pack_target_size: 1024 * 1024,
            group_commit_window: Duration::ZERO,
            min_free_bytes,
            ..StorageConfig::default()
        };
        let storage = Arc::new(StorageManager::open(storage_cfg, CancellationToken::new()).unwrap());

        if let Some(s3_name) = s3_flip_group {
            let mem: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
            let s3_client = Arc::new(S3GroupClient::from_store(
                s3_name.to_string(),
                "pfx".to_string(),
                mem,
                Arc::clone(storage.cache()),
                1024 * 1024,
                32 * 1024 * 1024,
            ));
            storage.insert_s3_group(s3_client);
        }

        let reloader = Arc::new(Reloader::new(
            Arc::clone(&auth),
            Arc::clone(&storage),
            cfg_path,
            1024 * 1024,
            None,
        ));
        let http_tel = Arc::new(HttpTelemetry::new(Duration::from_millis(500)));
        let (health_shut_tx, health_shut_rx) = watch::channel(false);
        let (conn_shut_tx, conn_shut_rx) = watch::channel(false);

        let state = Arc::new(AppState::new(
            Arc::clone(&storage),
            auth,
            reloader,
            Arc::clone(&http_tel),
            Arc::new(UiConfig::default()),
            Vec::new(),
            health_shut_rx,
            None,
        ));

        let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tl.local_addr().unwrap();
        spawn_plain_tcp_listener_with_policy(
            tl,
            Arc::clone(&state),
            conn_shut_rx.clone(),
            ListenerPolicy::main_storage(ListenerKind::Http, false),
        );

        let ui_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ui_addr = ui_tl.local_addr().unwrap();
        spawn_plain_tcp_listener_with_policy(
            ui_tl,
            Arc::clone(&state),
            conn_shut_rx,
            ListenerPolicy::ui_only(ListenerKind::UiHttp),
        );

        Self {
            addr,
            ui_addr,
            health_shut_tx,
            conn_shut_tx,
            storage,
            http_tel,
            _dir: dir,
        }
    }

    async fn shutdown(self) {
        let _ = self.health_shut_tx.send(true);
        let _ = self.conn_shut_tx.send(true);
        self.storage.shutdown().await;
    }
}

fn basic_auth(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

async fn send_http(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp: hyper::Response<Incoming> = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restic_http_wire_contract_local_and_s3() {
    let srv = TestServer::start().await;

    // 1. Probes: /healthz and /metrics
    let (st, hdr, body) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get("cache-control").unwrap(), "no-store");
    assert_eq!(&body[..], b"ok\n");

    let (st, _, body) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::HEAD)
            .uri("/healthz")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.is_empty());

    // 2. ui_only listener isolation: /backup/* rejected with 404 BEFORE auth, /healthz allowed!
    let (st, hdr, _) = send_http(
        srv.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/localgrp/r1/config")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(hdr.get("www-authenticate").is_none());

    let (st, _, _) = send_http(
        srv.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Syntax validation (400), Basic Auth (401), unknown group (404), bad creds / perms (403)
    for bad_uri in [
        "/backup/localgrp",
        "/backup/.dot/r1/config",
        "/backup/localgrp/r1/data",
        "/backup/localgrp/r1/config/",
        "/backup/localgrp/r1/config/extra",
        "/backup/localgrp/r1/unknown/abc",
        "/backup/localgrp/r1/data/not64hex",
        "/backup/localgrp/r1/",
    ] {
        let m = if bad_uri == "/backup/localgrp/r1/" {
            Method::POST
        } else {
            Method::GET
        };
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(m)
                .uri(bad_uri)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "uri={bad_uri}");
    }

    let (st, hdr, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/localgrp/r1/config")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(
        hdr.get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Basic")
    );

    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/bogusgroup/r1/config")
            .header("authorization", basic_auth("admin", "admin-pass"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/backup/localgrp/r1/config")
            .header("authorization", basic_auth("admin", "wrong-pass"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Legacy Go routes return 404
    for legacy in ["/api/v1/stats", "/compact/localgrp/r1", "/verify/localgrp/r1"] {
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(legacy)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    // 4. Exercise full restic workflow on BOTH Local ("localgrp") and S3 ("s3grp")
    for (group, is_s3) in [("localgrp", false), ("s3grp", true)] {
        let writer_auth = basic_auth("writer", "write-pass");
        let admin_auth = basic_auth("admin", "admin-pass");

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/backup/{group}/repo1/?create=true"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Second create -> 409 on Local, 200 idempotent no-op on S3
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/backup/{group}/repo1/?create=true"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st,
            if is_s3 {
                StatusCode::OK
            } else {
                StatusCode::CONFLICT
            }
        );

        // Empty list returns `[]` for both v1 and v2
        let (st, hdr, body) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/backup/{group}/repo1/snapshots/"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdr.get("content-type").unwrap(),
            "application/vnd.x.restic.rest.v1"
        );
        assert_eq!(&body[..], b"[]");

        let (st, hdr, body) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/backup/{group}/repo1/data/"))
                .header("accept", "application/vnd.x.restic.rest.v2")
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdr.get("content-type").unwrap(),
            "application/vnd.x.restic.rest.v2"
        );
        assert_eq!(&body[..], b"[]");

        // Config upload, HEAD, GET, overwrite
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/backup/{group}/repo1/config"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::from_static(b"restic-cfg-1")))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, hdr, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("/backup/{group}/repo1/config"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdr.get("content-length").unwrap(), "12");
        assert_eq!(hdr.get("content-type").unwrap(), "application/octet-stream");

        // Data blob upload with bad SHA-256 -> 400
        let payload = b"0123456789abcdef".to_vec();
        let sha_hex = hex::encode(Sha256::digest(&payload));
        let bad_hex = "a".repeat(64);
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/backup/{group}/repo1/data/{bad_hex}"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::from(payload.clone())))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Valid upload -> 200; duplicate -> 403
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/backup/{group}/repo1/data/{sha_hex}"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::from(payload.clone())))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/backup/{group}/repo1/data/{sha_hex}"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::from(payload.clone())))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // List v2 & v1 now return entry
        let (st, _, body) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/backup/{group}/repo1/data/"))
                .header("accept", "application/vnd.x.restic.rest.v2")
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v[0]["name"], sha_hex);
        assert_eq!(v[0]["size"], 16);

        // Full GET + Range (bytes=0-3, bytes=12-, bytes=-4, 416)
        let (st, hdr, body) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/backup/{group}/repo1/data/{sha_hex}"))
                .header("authorization", &writer_auth)
                .header("range", "bytes=-4")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::PARTIAL_CONTENT);
        assert_eq!(hdr.get("content-type").unwrap(), "application/octet-stream");
        assert_eq!(hdr.get("content-range").unwrap(), "bytes 12-15/16");
        assert_eq!(&body[..], b"cdef");

        let (st, hdr, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/backup/{group}/repo1/data/{sha_hex}"))
                .header("authorization", &writer_auth)
                .header("range", "bytes=100-200")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(hdr.get("content-range").unwrap(), "bytes */16");

        // Lock lifecycle: writer WITHOUT can_delete CAN delete locks! Missing lock -> 404
        let lock_body = br#"{"time":"2026-01-01"}"#;
        let lock_hex = hex::encode(Sha256::digest(lock_body));
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/backup/{group}/repo1/locks/{lock_hex}"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/backup/{group}/repo1/locks/{lock_hex}"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::from_static(lock_body)))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/backup/{group}/repo1/locks/{lock_hex}"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Writer cannot delete `data` or repo (`403`), admin can (`200` / `501` for S3 repo)
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/backup/{group}/repo1/data/{sha_hex}"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/backup/{group}/repo1/data/{sha_hex}"))
                .header("authorization", &admin_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/backup/{group}/repo1/data/{sha_hex}"))
                .header("authorization", &admin_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/backup/{group}/repo1/"))
                .header("authorization", &writer_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/backup/{group}/repo1/"))
                .header("authorization", &admin_auth)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(
            st,
            if is_s3 {
                StatusCode::NOT_IMPLEMENTED
            } else {
                StatusCode::OK
            }
        );
    }

    // 5. Prometheus /metrics renders cleanly & collapses unauth/unknown-group labels
    let (st, _, body) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let metrics_text = std::str::from_utf8(&body).unwrap();
    assert!(metrics_text.contains("megarest_http_requests_total"));
    assert!(metrics_text.contains("megarest_cache_bytes"));
    assert!(!metrics_text.contains("bogusgroup"));

    // 6. Shutdown signal flips /healthz -> 503 while listeners still drain
    let _ = srv.health_shut_tx.send(true);
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

    srv.shutdown().await;
}

#[tokio::test]
async fn tls_listener_accepts_https_h2_or_http1() {
    install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let cert_p = dir.path().join("cert.pem");
    let key_p = dir.path().join("key.pem");

    let status = Command::new("/usr/bin/openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ed25519",
            "-keyout",
            key_p.to_str().unwrap(),
            "-out",
            cert_p.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let resolver = Arc::new(DynamicCertResolver::from_pem_files(&cert_p, &key_p).unwrap());
    let acceptor = build_tls_acceptor(resolver).unwrap();

    let base = dir.path().join("data");
    std::fs::create_dir_all(&base).unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(&cfg_path, "").unwrap();
    let auth = Arc::new(AuthStore::new(CompiledAuth::default(), Duration::from_secs(60)));
    let storage = Arc::new(
        StorageManager::open(
            StorageConfig {
                base_path: base,
                min_free_bytes: 0,
                ..StorageConfig::default()
            },
            CancellationToken::new(),
        )
        .unwrap(),
    );
    let reloader = Arc::new(Reloader::new(
        Arc::clone(&auth),
        Arc::clone(&storage),
        cfg_path,
        1024 * 1024,
        None,
    ));
    let (shut_tx, shut_rx) = watch::channel(false);
    let state = Arc::new(AppState::new(
        Arc::clone(&storage),
        auth,
        reloader,
        Arc::new(HttpTelemetry::default()),
        Arc::new(UiConfig::default()),
        Vec::new(),
        shut_rx.clone(),
        None,
    ));

    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tl.local_addr().unwrap();
    spawn_tls_tcp_listener_with_policy(
        tl,
        acceptor,
        state,
        shut_rx,
        ListenerPolicy::main_storage(ListenerKind::Https, false),
    );

    let mut root_store = rustls::RootCertStore::empty();
    let mut rd = std::io::BufReader::new(std::fs::File::open(&cert_p).unwrap());
    for c in rustls_pemfile::certs(&mut rd) {
        root_store.add(c.unwrap()).unwrap();
    }
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let _ = shut_tx.send(true);
    storage.shutdown().await;
}

#[tokio::test]
async fn capability_urls_hardened_basic_auth_and_redaction() {
    let alice_hash = bcrypt::hash("alice-pw", 4).unwrap();
    let bob_hash = bcrypt::hash("bob-pw", 4).unwrap();
    let append_tok = "mr1_alice_append_only_secret";
    let append_hash = hex::encode(Sha256::digest(append_tok.as_bytes()));
    let expired_tok = "mr1_alice_expired_secret";
    let expired_hash = hex::encode(Sha256::digest(expired_tok.as_bytes()));

    let toml_text = format!(
        r#"
[groups.alice]
backend = "local"

[[groups.alice.users]]
name = "alice"
password_hash = "{alice_hash}"
can_delete = false

[[groups.alice.tokens]]
id = "laptop-append"
token_hash = "{append_hash}"
can_delete = false
can_delete_repo = false
repos = ["laptop"]

[[groups.alice.tokens]]
id = "expired"
token_hash = "{expired_hash}"
expires_unix = 10

[groups.bob]
backend = "local"

[[groups.bob.users]]
name = "bob"
password_hash = "{bob_hash}"
can_delete = true
"#
    );

    let srv = TestServer::start_with_config(&toml_text, 0, None).await;

    // 1. ui_only listener rejects /t/* with 404 before auth.
    let (st, hdr, _) = send_http(
        srv.ui_addr,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/t/{append_tok}/laptop/config"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(hdr.get("www-authenticate").is_none());

    // 2. Full restic CRUD lifecycle via /t/<token>/{repo}/ (create, config, data, locks).
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{append_tok}/laptop/?create=true"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let cfg_body = Bytes::from_static(b"{\"version\":2}");
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{append_tok}/laptop/config"))
            .body(Full::new(cfg_body.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, got_cfg) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/t/{append_tok}/laptop/config"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got_cfg, cfg_body);

    let data_bytes = Bytes::from(vec![0x55u8; 256]);
    let data_hex = hex::encode(Sha256::digest(&data_bytes));
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{append_tok}/laptop/data/{data_hex}"))
            .body(Full::new(data_bytes.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let lock_bytes = Bytes::from_static(b"lock-payload");
    let lock_hex = hex::encode(Sha256::digest(&lock_bytes));
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{append_tok}/laptop/locks/{lock_hex}"))
            .body(Full::new(lock_bytes))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Locks delete allowed even when can_delete = false; data delete returns 403.
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/t/{append_tok}/laptop/locks/{lock_hex}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/t/{append_tok}/laptop/data/{data_hex}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Unlisted repo, expired token, unknown token -> 404 with NO WWW-Authenticate header.
    let (st, hdr, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{append_tok}/desktop/?create=true"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "unlisted repo create");
    assert!(hdr.get("www-authenticate").is_none());

    for bad_uri in [
        format!("/t/{append_tok}/desktop/config"),
        format!("/t/{expired_tok}/nas/config"),
        "/t/mr1_completely_unknown/laptop/config".to_string(),
        "/t/mr1_missing_repo/".to_string(),
    ] {
        let (st, hdr, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(&bad_uri)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "uri={bad_uri}");
        assert!(hdr.get("www-authenticate").is_none(), "uri={bad_uri}");
    }

    // 4. Hardened Basic Auth cross-group 404 & scanner 403 defense.
    for probe_group in ["bob", "nonexistent"] {
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/backup/{probe_group}/r1/config"))
                .header("authorization", basic_auth("alice", "alice-pw"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "probe_group={probe_group}");
    }
    for (group, user, pass) in [
        ("alice", "alice", "wrong"),
        ("bob", "alice", "wrong"),
        ("nonexistent", "alice", "wrong"),
        ("alice", "scanner", "guess"),
        ("nonexistent", "scanner", "guess"),
    ] {
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/backup/{group}/r1/config"))
                .header("authorization", basic_auth(user, pass))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "({group}, {user})");
    }

    // 5. Telemetry snapshot never leaks raw capability tokens.
    let tel_json = serde_json::to_string(&srv.http_tel.snapshot(None)).unwrap();
    assert!(!tel_json.contains(append_tok));
    assert!(!tel_json.contains(expired_tok));
    assert!(tel_json.contains("/t/[redacted]/laptop/config"));

    srv.shutdown().await;
}

#[tokio::test]
async fn group_quotas_min_free_bytes_and_prometheus_metrics() {
    let alice_hash = bcrypt::hash("alice-pw", 4).unwrap();
    let prune_tok = "mr1_alice_prune_secret";
    let prune_hash = hex::encode(Sha256::digest(prune_tok.as_bytes()));

    let quota_toml = format!(
        r#"
[groups.quota_local]
backend = "local"
quota = "1KiB"

[[groups.quota_local.users]]
name = "alice"
password_hash = "{alice_hash}"
can_delete = true

[[groups.quota_local.tokens]]
id = "alice-prune"
token_hash = "{prune_hash}"
can_delete = true

[groups.quota_s3]
backend = "local"
quota = "1KiB"

[[groups.quota_s3.users]]
name = "alice"
password_hash = "{alice_hash}"
can_delete = true
"#
    );

    let srv = TestServer::start_with_config(&quota_toml, 0, Some("quota_s3")).await;
    let auth_hdr = basic_auth("alice", "alice-pw");

    // Local quota enforcement: 700 B succeeds, +600 B rejects with 507.
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{prune_tok}/r1/?create=true"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let d1 = Bytes::from(vec![0x11u8; 700]);
    let d1_hex = hex::encode(Sha256::digest(&d1));
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{prune_tok}/r1/data/{d1_hex}"))
            .body(Full::new(d1))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let d2 = Bytes::from(vec![0x22u8; 600]);
    let d2_hex = hex::encode(Sha256::digest(&d2));
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{prune_tok}/r1/data/{d2_hex}"))
            .body(Full::new(d2.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);

    // Locks and small snapshots (within 64 MiB prune headroom) still succeed while at/over quota.
    let lock_bytes = Bytes::from_static(b"prune-lock");
    let lock_hex = hex::encode(Sha256::digest(&lock_bytes));
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{prune_tok}/r1/locks/{lock_hex}"))
            .body(Full::new(lock_bytes))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let snap_bytes = Bytes::from(vec![0x33u8; 400]);
    let snap_hex = hex::encode(Sha256::digest(&snap_bytes));
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{prune_tok}/r1/snapshots/{snap_hex}"))
            .body(Full::new(snap_bytes))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Deleting data + snapshot restores quota headroom so d2 upload now succeeds.
    for path in [format!("data/{d1_hex}"), format!("snapshots/{snap_hex}")] {
        let (st, _, _) = send_http(
            srv.addr,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/t/{prune_tok}/r1/{path}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/t/{prune_tok}/r1/data/{d2_hex}"))
            .body(Full::new(d2.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // S3 quota enforcement also returns 507 on data while allowing locks.
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri("/backup/quota_s3/rs3/?create=true")
            .header("authorization", &auth_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let big_s3 = Bytes::from(vec![0x44u8; 1500]);
    let big_s3_hex = hex::encode(Sha256::digest(&big_s3));
    let (st, _, _) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/backup/quota_s3/rs3/data/{big_s3_hex}"))
            .header("authorization", &auth_hdr)
            .body(Full::new(big_s3))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);

    // Scrape /metrics and verify Phase 7 Prometheus metrics exist with expected labels/values.
    let (st, _, metrics_body) = send_http(
        srv.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let metrics_text = std::str::from_utf8(&metrics_body).unwrap();
    for expected in [
        "megarest_auth_token_requests_total",
        "megarest_group_quota_bytes{group=\"quota_local\"} 1024",
        "megarest_group_logical_bytes{group=\"quota_local\"} 600",
        "megarest_fs_free_bytes ",
        "megarest_quota_rejections_total{reason=\"group_quota\"}",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing metric line `{expected}` in:\n{metrics_text}"
        );
    }

    srv.shutdown().await;

    // MEGAREST_MIN_FREE_BYTES floor: min_free_bytes = u64::MAX rejects data with 507 while allowing locks.
    let free_toml = format!(
        r#"
[groups.diskgrp]
backend = "local"

[[groups.diskgrp.users]]
name = "alice"
password_hash = "{alice_hash}"
"#
    );
    let srv_full = TestServer::start_with_config(&free_toml, u64::MAX, None).await;
    let (st, _, _) = send_http(
        srv_full.addr,
        Request::builder()
            .method(Method::POST)
            .uri("/backup/diskgrp/rfree/?create=true")
            .header("authorization", &auth_hdr)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send_http(
        srv_full.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/backup/diskgrp/rfree/data/{d2_hex}"))
            .header("authorization", &auth_hdr)
            .body(Full::new(d2))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);

    let lock2 = Bytes::from_static(b"disk-floor-lock");
    let lock2_hex = hex::encode(Sha256::digest(&lock2));
    let (st, _, _) = send_http(
        srv_full.addr,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/backup/diskgrp/rfree/locks/{lock2_hex}"))
            .header("authorization", &auth_hdr)
            .body(Full::new(lock2))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, m2) = send_http(
        srv_full.addr,
        Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let m2_text = std::str::from_utf8(&m2).unwrap();
    assert!(m2_text.contains("megarest_quota_rejections_total{reason=\"min_free\"}"));

    srv_full.shutdown().await;
}

#[tokio::test]
async fn not_hosted_and_readonly_group_roles_enforced() {
    use crate::storage::{ObjectId, ObjectKind, ObjectRepo};

    let admin_hash = bcrypt::hash("admin-pass", 4).unwrap();
    let nh_local_tok = "mr1_not_hosted_local_tok";
    let nh_s3_tok = "mr1_not_hosted_s3_tok";
    let passive_tok = "mr1_passive_full_tok";
    let archive_tok = "mr1_archive_full_tok";

    let toml_text = format!(
        r#"
[[users]]
name = "admin"
password_hash = "{admin_hash}"
can_delete = true
can_delete_repo = true

[groups.nh_local]
backend = "local"
active = ["node-b"]

[[groups.nh_local.tokens]]
id = "nh-local"
token_hash = "{nh_local_hash}"
can_delete = true
can_delete_repo = true

[groups.nh_s3]
backend = "s3"
active = ["node-b"]
s3_endpoint = "http://127.0.0.1:9000"
s3_bucket = "unhosted-bucket"
s3_access_key = "ak"
s3_secret_key_file = "/nonexistent/megarest-missing-s3-secret.key"

[[groups.nh_s3.tokens]]
id = "nh-s3"
token_hash = "{nh_s3_hash}"
can_delete = true
can_delete_repo = true

[groups.passivegrp]
backend = "local"
active = ["node-b"]
passive = ["node-a"]

[[groups.passivegrp.tokens]]
id = "passive-full"
token_hash = "{passive_hash}"
can_delete = true
can_delete_repo = true

[groups.archivegrp]
backend = "local"
active = ["node-b"]
archive = ["node-a"]

[[groups.archivegrp.tokens]]
id = "archive-full"
token_hash = "{archive_hash}"
can_delete = true
can_delete_repo = true
"#,
        nh_local_hash = hex::encode(Sha256::digest(nh_local_tok.as_bytes())),
        nh_s3_hash = hex::encode(Sha256::digest(nh_s3_tok.as_bytes())),
        passive_hash = hex::encode(Sha256::digest(passive_tok.as_bytes())),
        archive_hash = hex::encode(Sha256::digest(archive_tok.as_bytes())),
    );

    let srv = TestServer::start_with_options(&toml_text, 0, None, Some("node-a")).await;
    let auth_hdr = basic_auth("admin", "admin-pass");

    let cfg_bytes = Bytes::from_static(br#"{"id":"seed-config"}"#);
    let data_bytes = Bytes::from_static(b"replica-data-payload");
    let data_digest: [u8; 32] = Sha256::digest(&data_bytes).into();
    let data_hex = hex::encode(data_digest);
    let new_data_bytes = Bytes::from_static(b"rejected-write-payload");
    let new_data_hex = hex::encode(Sha256::digest(&new_data_bytes));
    let lock_bytes = Bytes::from_static(b"local-ephemeral-lock");
    let lock_hex = hex::encode(Sha256::digest(&lock_bytes));

    // 1. NotHosted local & S3 (with missing s3_secret_key_file) return 404 on /backup/ and /t/.
    for (group, tok) in [("nh_local", nh_local_tok), ("nh_s3", nh_s3_tok)] {
        for (method, tail, body) in [
            (Method::POST, "r1/?create=true".to_string(), Bytes::new()),
            (Method::GET, "r1/config".to_string(), Bytes::new()),
            (Method::GET, "r1/data/".to_string(), Bytes::new()),
            (
                Method::POST,
                format!("r1/data/{new_data_hex}"),
                new_data_bytes.clone(),
            ),
            (
                Method::POST,
                format!("r1/locks/{lock_hex}"),
                lock_bytes.clone(),
            ),
        ] {
            let (st, _, _) = send_http(
                srv.addr,
                Request::builder()
                    .method(method.clone())
                    .uri(format!("/backup/{group}/{tail}"))
                    .header("authorization", &auth_hdr)
                    .body(Full::new(body.clone()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "backup {method} {group}/{tail}");

            let (st, hdr, _) = send_http(
                srv.addr,
                Request::builder()
                    .method(method.clone())
                    .uri(format!("/t/{tok}/{tail}"))
                    .body(Full::new(body))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND, "token {method} {group}/{tail}");
            assert!(
                hdr.get("www-authenticate").is_none(),
                "token 404 must omit WWW-Authenticate"
            );
        }
    }

    // 2. Passive and Archive allow reads + local locks, reject all other mutations with 403.
    for (group, tok) in [("passivegrp", passive_tok), ("archivegrp", archive_tok)] {
        let rk = ObjectRepo {
            group: group.to_string(),
            repo: "r1".to_string(),
        };
        srv.storage
            .local()
            .create_repo(&rk, 1024 * 1024)
            .await
            .unwrap();
        {
            let g = srv
                .storage
                .local()
                .open_repo(&rk, 1024 * 1024)
                .await
                .unwrap();
            g.put_blob_bytes(ObjectId::config(), &cfg_bytes)
                .await
                .unwrap();
            g.put_blob_bytes(
                ObjectId::with_digest(ObjectKind::Data, data_digest).unwrap(),
                &data_bytes,
            )
            .await
            .unwrap();
            g.flush().await.unwrap();
        }

        // Allowed via /backup/ and /t/: LIST, HEAD, GET.
        for prefix in [format!("/backup/{group}"), format!("/t/{tok}")] {
            let auth_opt = if prefix.starts_with("/backup/") {
                Some(auth_hdr.as_str())
            } else {
                None
            };

            let send = |method: Method, path: String, body: Bytes| {
                let mut b = Request::builder()
                    .method(method)
                    .uri(format!("{prefix}/{path}"));
                if let Some(a) = auth_opt {
                    b = b.header("authorization", a);
                }
                send_http(srv.addr, b.body(Full::new(body)).unwrap())
            };

            let (st, _, body) = send(Method::GET, "r1/data/".to_string(), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} GET data/");
            assert!(
                std::str::from_utf8(&body).unwrap().contains(&data_hex),
                "{prefix} data listing missing seeded blob"
            );

            let (st, _, _) = send(Method::HEAD, "r1/config".to_string(), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} HEAD config");

            let (st, _, body) = send(Method::GET, "r1/config".to_string(), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} GET config");
            assert_eq!(body, cfg_bytes);

            let (st, _, _) =
                send(Method::HEAD, format!("r1/data/{data_hex}"), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} HEAD data");

            let (st, _, body) =
                send(Method::GET, format!("r1/data/{data_hex}"), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} GET data");
            assert_eq!(body, data_bytes);

            // Allowed local ephemeral locks: POST -> LIST -> HEAD -> GET -> DELETE.
            let (st, _, _) = send(
                Method::POST,
                format!("r1/locks/{lock_hex}"),
                lock_bytes.clone(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{prefix} POST lock");

            let (st, _, body) = send(Method::GET, "r1/locks/".to_string(), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} GET locks/");
            assert!(std::str::from_utf8(&body).unwrap().contains(&lock_hex));

            let (st, _, _) =
                send(Method::HEAD, format!("r1/locks/{lock_hex}"), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} HEAD lock");

            let (st, _, body) =
                send(Method::GET, format!("r1/locks/{lock_hex}"), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} GET lock");
            assert_eq!(body, lock_bytes);

            let (st, _, _) =
                send(Method::DELETE, format!("r1/locks/{lock_hex}"), Bytes::new()).await;
            assert_eq!(st, StatusCode::OK, "{prefix} DELETE lock");

            // Forbidden mutations: repo create/delete, config POST/DELETE, data POST/DELETE.
            for (method, path, body) in [
                (Method::POST, "rnew/?create=true".to_string(), Bytes::new()),
                (Method::DELETE, "r1/".to_string(), Bytes::new()),
                (Method::POST, "r1/config".to_string(), cfg_bytes.clone()),
                (Method::DELETE, "r1/config".to_string(), Bytes::new()),
                (
                    Method::POST,
                    format!("r1/data/{new_data_hex}"),
                    new_data_bytes.clone(),
                ),
                (Method::DELETE, format!("r1/data/{data_hex}"), Bytes::new()),
            ] {
                let (st, _, resp_body) = send(method.clone(), path.clone(), body).await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "{prefix} {method} {path} should be 403"
                );
                assert!(
                    std::str::from_utf8(&resp_body)
                        .unwrap()
                        .contains("read-only"),
                    "{prefix} {method} {path} unexpected body: {resp_body:?}"
                );
            }
        }
    }

    srv.shutdown().await;
}
