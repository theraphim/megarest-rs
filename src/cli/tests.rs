use std::fs::{self, OpenOptions};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfigFile, AuthStore, CompiledAuth};
use crate::config::{DurabilityMode, StorageConfig, UiConfig};
use crate::http::handlers::AppState;
use crate::http::spawn_plain_tcp_listener_with_policy;
use crate::http::telemetry::{HttpTelemetry, ListenerKind, ListenerPolicy};
use crate::reload::Reloader;
use crate::storage::fd_cache::FdCache;
use crate::storage::local_repo::{LocalRepo, LocalRepoConfig};
use crate::storage::multi_repo::StorageManager;
use crate::storage::pack_format::{PACK_FILE_HEADER_LEN, pack_filename};
use crate::storage::verify::{reindex_repo_dir, verify_repo_dir_with_concurrency};
use crate::storage::{ObjectId, ObjectKind, ObjectRepo, StorageError};

use super::cfgtool::{ConfigArgs, run_config_with_io};
use super::copy::{CopyOptions, Endpoint, run_copy};
use super::hash::{read_password_from_reader, run_hash_with_io, validate_bcrypt_cost};
use super::run_migrate_config_with_io;

#[derive(Parser)]
struct TestCfgCli {
    #[command(flatten)]
    args: ConfigArgs,
}

fn parse_cfg_cli(argv: &[&str]) -> ConfigArgs {
    TestCfgCli::try_parse_from(argv).unwrap().args
}

#[test]
fn hash_command_validates_cost_tty_match_stdin_limit_and_cli_warning() {
    assert!(validate_bcrypt_cost(3).is_err());
    assert!(validate_bcrypt_cost(32).is_err());
    assert_eq!(validate_bcrypt_cost(4).unwrap(), 4);

    // Interactive TTY match & mismatch
    let mut prompt_out = Vec::new();
    let mut r_ok = Cursor::new(b"s3cret!\ns3cret!\n");
    assert_eq!(
        read_password_from_reader(true, &mut r_ok, &mut prompt_out).unwrap(),
        "s3cret!"
    );
    let mut r_bad = Cursor::new(b"one\ntwo\n");
    assert!(read_password_from_reader(true, &mut r_bad, &mut prompt_out).is_err());

    // Non-TTY stdin trims CRLF and caps at 1 KiB
    let mut stdin_big = vec![b'x'; 2000];
    stdin_big.extend_from_slice(b"\r\n");
    let mut r_big = Cursor::new(stdin_big);
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_hash_with_io(None, 4, false, &mut r_big, &mut out, &mut err).unwrap();
    let hash_str = String::from_utf8(out).unwrap();
    let trimmed = hash_str.trim();
    assert!(trimmed.starts_with("$2b$") || trimmed.starts_with("$2a$") || trimmed.starts_with("$2y$"));
    assert!(bcrypt::verify("x".repeat(1024), trimmed).unwrap());
    assert!(err.is_empty());

    // CLI password arg prints warning to stderr
    let mut r_empty = Cursor::new(Vec::<u8>::new());
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    run_hash_with_io(
        Some("arg-pw".to_string()),
        4,
        false,
        &mut r_empty,
        &mut out2,
        &mut err2,
    )
    .unwrap();
    let warn = String::from_utf8(err2).unwrap();
    assert!(warn.contains("process listings"));
    assert!(bcrypt::verify("arg-pw", String::from_utf8(out2).unwrap().trim()).unwrap());
}

#[test]
fn migrate_config_requires_skip_sha1_and_writes_clean_snake_case() {
    let dir = tempfile::tempdir().unwrap();
    let old_path = dir.path().join("old.toml");
    let new_path = dir.path().join("new.toml");

    let bcrypt_hash = bcrypt::hash("good-pw", 4).unwrap();
    fs::write(
        &old_path,
        format!(
            "[[Users]]\nName = \"good\"\nPasswordHash = \"{bcrypt_hash}\"\nCanDelete = true\n\n\
             [[Users]]\nName = \"legacy\"\nPasswordHash = \"0123456789abcdef\"\n\n\
             [Default]\nBackend = \"local\"\nS3UseSSL = true\n\n\
             [Group.alpha]\nBackend = \"s3\"\nS3Endpoint = \"http://127.0.0.1:9000\"\nS3Bucket = \"b\"\n"
        ),
    )
    .unwrap();

    // Without --skip-sha1, fails and MUST NOT write output file
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = run_migrate_config_with_io(&old_path, Some(&new_path), false, false, &mut out, &mut err);
    assert!(res.is_err());
    assert!(!new_path.exists());
    assert!(String::from_utf8(err).unwrap().contains("global:legacy"));

    // With --skip-sha1, succeeds and writes snake_case config preserving bcrypt user
    let mut err2 = Vec::new();
    run_migrate_config_with_io(&old_path, Some(&new_path), false, true, &mut out, &mut err2).unwrap();
    assert!(new_path.is_file());
    let mode = fs::metadata(&new_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);

    let parsed = AuthConfigFile::load(&new_path).unwrap();
    assert_eq!(parsed.users.len(), 1);
    assert_eq!(parsed.users[0].name, "good");
    assert!(parsed.users[0].can_delete);
    assert!(parsed.groups.contains_key("alpha"));
}

#[test]
fn cfgtool_crud_sorting_json_types_and_preserves_0640_mode() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    fs::write(&cfg_path, "").unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o640)).unwrap();

    let cfg_str = cfg_path.to_str().unwrap();
    let mut err = Vec::new();

    // Create groups & users out of order
    let mut out = Vec::new();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "group", "create", "beta", "--backend", "local", "--pack-target-size", "2GiB"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut out,
        &mut err,
    )
    .unwrap();

    // Check 0o640 preserved across atomic rewrite
    assert_eq!(fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o640);

    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "user", "add", "zoe", "--cost", "4", "--can-delete"]),
        false,
        false,
        &mut Cursor::new(b"pw-zoe\n"),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "user", "add", "alice", "--cost", "4"]),
        false,
        false,
        &mut Cursor::new(b"pw-alice\n"),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();

    // Non-TTY plain table must not emit ANSI color codes and sorts deterministically (alice before zoe)
    let mut list_out = Vec::new();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "user", "list"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut list_out,
        &mut err,
    )
    .unwrap();
    let list_txt = String::from_utf8(list_out).unwrap();
    assert!(!list_txt.contains('\x1b'));
    assert!(list_txt.find("alice").unwrap() < list_txt.find("zoe").unwrap());

    // Set permissions & passwd on global user
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "user", "set", "alice", "--can-delete=true", "--can-delete-repo=true"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "user", "passwd", "alice", "--cost", "4"]),
        false,
        false,
        &mut Cursor::new(b"pw-alice-2\n"),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();

    // JSON output uses native booleans & numbers
    let mut json_out = Vec::new();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "--json", "user", "list"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut json_out,
        &mut err,
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    assert_eq!(v[0]["name"], "alice");
    assert!(v[0]["can_delete"].is_boolean() && v[0]["can_delete"] == true);
    assert!(v[0]["can_delete_repo"].is_boolean() && v[0]["can_delete_repo"] == true);

    // Group user CRUD (test --group both before and after subcommand, plus missing --group)
    assert!(
        run_config_with_io(
            parse_cfg_cli(&["cfg", "--config", cfg_str, "group", "user", "list"]),
            false,
            false,
            &mut Cursor::new(b""),
            &mut Vec::new(),
            &mut err,
        )
        .is_err()
    );
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "group", "user", "--group", "beta", "add", "host1", "--cost", "4"]),
        false,
        false,
        &mut Cursor::new(b"pw-host1\n"),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "group", "user", "list", "--group", "beta"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "group", "user", "--group", "beta", "set", "host1", "--can-delete=true"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();

    let mut grp_json = Vec::new();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "--json", "group", "list"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut grp_json,
        &mut err,
    )
    .unwrap();
    let gv: serde_json::Value = serde_json::from_slice(&grp_json).unwrap();
    assert_eq!(gv[0]["name"], "beta");
    assert_eq!(gv[0]["backend"], "local");
    assert_eq!(gv[0]["user_count"].as_u64(), Some(1));

    // Mode still 0o640 at the end; removals clean up cleanly
    assert_eq!(fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o640);

    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "group", "user", "--group", "beta", "remove", "host1"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "group", "remove", "beta"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();
    run_config_with_io(
        parse_cfg_cli(&["cfg", "--config", cfg_str, "user", "remove", "zoe"]),
        false,
        false,
        &mut Cursor::new(b""),
        &mut Vec::new(),
        &mut err,
    )
    .unwrap();

    let final_cfg = AuthConfigFile::load(&cfg_path).unwrap();
    assert_eq!(final_cfg.users.len(), 1);
    assert!(bcrypt::verify("pw-alice-2", &final_cfg.users[0].password_hash).unwrap());
    assert!(final_cfg.groups.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_reindex_checks_active_flock_and_parallel_verify_detects_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("r");
    fs::create_dir_all(repo_dir.join("packs")).unwrap();
    fs::create_dir_all(repo_dir.join("tmp")).unwrap();

    let cfg = LocalRepoConfig {
        pack_target_size: 4096,
        durability: DurabilityMode::GroupCommit,
        group_commit_window: Duration::ZERO,
        stage_mem_limit: 64 * 1024,
        max_upload_size: 16 * 1024 * 1024,
        punch_hole: false,
        punch_hole_min_bytes: 1024 * 1024,
    };
    let repo = LocalRepo::open(&repo_dir, cfg, Arc::new(FdCache::new(32))).unwrap();
    repo.put_blob_bytes(ObjectId::config(), b"cfg").await.unwrap();
    for i in 0..6u8 {
        let payload = vec![0x40 + i; 1500];
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let id = ObjectId::with_digest(ObjectKind::Data, digest).unwrap();
        repo.put_blob_bytes(id, &payload).await.unwrap();
    }

    // While LocalRepo is open, offline reindex must fail with RepoBusy
    let busy = reindex_repo_dir(&repo_dir, false);
    assert!(matches!(busy, Err(StorageError::RepoBusy(_))), "got {busy:?}");

    repo.close().await.unwrap();

    // After closing, remove index.redb and rebuild offline
    fs::remove_file(repo_dir.join("index.redb")).unwrap();
    let (res, rep_opt) = reindex_repo_dir(&repo_dir, true).unwrap();
    assert!(res.rebuilt);
    let rep = rep_opt.unwrap();
    assert_eq!(rep.blobs_verified, 7);
    assert!(rep.corrupt_items.is_empty());

    // Multi-threaded parallel verify passes cleanly
    let rep_par = verify_repo_dir_with_concurrency(&repo_dir, 4).unwrap();
    assert_eq!(rep_par.blobs_verified, 7);
    assert!(rep_par.corrupt_items.is_empty());

    // Flip 1 byte in pack 1 payload and confirm parallel verify detects corruption
    let p1 = repo_dir.join("packs").join(pack_filename(1));
    let mut f = OpenOptions::new().read(true).write(true).open(&p1).unwrap();
    f.seek(SeekFrom::Start((PACK_FILE_HEADER_LEN + 60) as u64)).unwrap();
    f.write_all(&[0xFF]).unwrap();
    drop(f);

    let rep_bad = verify_repo_dir_with_concurrency(&repo_dir, 4).unwrap();
    assert!(!rep_bad.corrupt_items.is_empty());
}

struct CopyTestServer {
    addr: SocketAddr,
    shut_tx: watch::Sender<bool>,
    storage: Arc<StorageManager>,
    _dir: tempfile::TempDir,
}

impl CopyTestServer {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");

        let hash = bcrypt::hash("copy-secret", 4).unwrap();
        fs::write(
            &cfg_path,
            format!(
                "[[users]]\nname = \"copier\"\npassword_hash = \"{hash}\"\ncan_delete = true\ncan_delete_repo = true\n\n\
                 [groups.grp]\nbackend = \"local\"\n"
            ),
        )
        .unwrap();

        let doc = AuthConfigFile::load(&cfg_path).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, &base_path, 1024 * 1024).unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let storage_cfg = StorageConfig {
            base_path,
            pack_target_size: 1024 * 1024,
            group_commit_window: Duration::ZERO,
            min_free_bytes: 0,
            ..StorageConfig::default()
        };
        let storage = Arc::new(StorageManager::open(storage_cfg, CancellationToken::new()).unwrap());
        let reloader = Arc::new(Reloader::new(
            Arc::clone(&auth),
            Arc::clone(&storage),
            cfg_path,
            1024 * 1024,
            None,
        ));

        let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tl.local_addr().unwrap();
        let (shut_tx, shut_rx) = watch::channel(false);
        let app = Arc::new(AppState::new(
            Arc::clone(&storage),
            auth,
            reloader,
            Arc::new(HttpTelemetry::default()),
            Arc::new(UiConfig::default()),
            Vec::new(),
            shut_rx.clone(),
            None,
        ));
        tokio::spawn(spawn_plain_tcp_listener_with_policy(
            tl,
            app,
            shut_rx,
            ListenerPolicy::main_storage(ListenerKind::Http, false),
        ));

        Self {
            addr,
            shut_tx,
            storage,
            _dir: dir,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copy_command_masks_credentials_rejects_bad_auth_and_is_incremental() {
    let ep = Endpoint::parse(
        "http://copier:urlsupersecret@127.0.0.1:9000/backup/grp/repo1/",
        Some("envsupersecret"),
    )
    .unwrap();
    assert_eq!(ep.masked_url(), "http://127.0.0.1:9000/backup/grp/repo1");
    assert!(!ep.masked_url().contains("urlsupersecret"));
    assert!(!ep.masked_url().contains("envsupersecret"));

    let src_srv = CopyTestServer::start().await;
    let dst_srv = CopyTestServer::start().await;

    let src_rk = ObjectRepo {
        group: "grp".to_string(),
        repo: "src_repo".to_string(),
    };
    let dst_rk = ObjectRepo {
        group: "grp".to_string(),
        repo: "dst_repo".to_string(),
    };
    src_srv.storage.local().create_repo(&src_rk, 1024 * 1024).await.unwrap();

    let key_bytes = b"{\"kdf\":\"scrypt\"}";
    let snap_bytes = b"{\"time\":\"2026-12-06\"}";
    let idx_bytes = b"{\"packs\":[]}";
    let data1 = b"first-data-blob-payload";
    let lock_bytes = b"{\"pid\":123}";

    let key_d: [u8; 32] = Sha256::digest(key_bytes).into();
    let snap_d: [u8; 32] = Sha256::digest(snap_bytes).into();
    let idx_d: [u8; 32] = Sha256::digest(idx_bytes).into();
    let data1_d: [u8; 32] = Sha256::digest(data1).into();
    let lock_d: [u8; 32] = Sha256::digest(lock_bytes).into();

    {
        let g = src_srv
            .storage
            .local()
            .open_repo(&src_rk, 1024 * 1024)
            .await
            .unwrap();
        g.put_blob_bytes(ObjectId::config(), b"{\"id\":\"src\"}")
            .await
            .unwrap();
        g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Keys, key_d).unwrap(), key_bytes)
            .await
            .unwrap();
        g.put_blob_bytes(
            ObjectId::with_digest(ObjectKind::Snapshots, snap_d).unwrap(),
            snap_bytes,
        )
        .await
        .unwrap();
        g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Index, idx_d).unwrap(), idx_bytes)
            .await
            .unwrap();
        g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Data, data1_d).unwrap(), data1)
            .await
            .unwrap();
        g.put_blob_bytes(ObjectId::with_digest(ObjectKind::Locks, lock_d).unwrap(), lock_bytes)
            .await
            .unwrap();
    }

    let src_url = format!("http://copier@127.0.0.1:{}/backup/grp/src_repo", src_srv.addr.port());
    let dst_url = format!("http://copier@127.0.0.1:{}/backup/grp/dst_repo", dst_srv.addr.port());

    // 1. Bad destination credentials fail immediately (not masked as 403 skip)
    let bad_auth = run_copy(CopyOptions {
        source: src_url.clone(),
        dest: dst_url.clone(),
        concurrency: 2,
        verify: true,
        create: true,
        src_pass_env: Some("copy-secret".to_string()),
        dst_pass_env: Some("wrong-secret".to_string()),
    })
    .await;
    let err_msg = format!("{:#}", bad_auth.unwrap_err());
    assert!(err_msg.contains("authentication failed"), "unexpected error: {err_msg}");
    assert!(!err_msg.contains("wrong-secret"));

    // 2. Missing dst without --create fails telling operator about --create
    let no_create = run_copy(CopyOptions {
        source: src_url.clone(),
        dest: dst_url.clone(),
        concurrency: 2,
        verify: true,
        create: false,
        src_pass_env: Some("copy-secret".to_string()),
        dst_pass_env: Some("copy-secret".to_string()),
    })
    .await;
    let nc_msg = format!("{:#}", no_create.unwrap_err());
    assert!(nc_msg.contains("--create"), "unexpected error: {nc_msg}");

    // 3. Initial full copy with --create --verify
    let sum1 = run_copy(CopyOptions {
        source: src_url.clone(),
        dest: dst_url.clone(),
        concurrency: 4,
        verify: true,
        create: true,
        src_pass_env: Some("copy-secret".to_string()),
        dst_pass_env: Some("copy-secret".to_string()),
    })
    .await
    .unwrap();
    assert!(sum1.copied_config);
    assert!(!sum1.skipped_config);
    assert_eq!(sum1.copied_objects, 4); // key + snap + index + data1 (locks skipped!)
    assert_eq!(sum1.skipped_objects, 0);

    // Confirm locks were NOT copied and config/data match byte-for-byte
    {
        let dg = dst_srv
            .storage
            .local()
            .open_repo(&dst_rk, 1024 * 1024)
            .await
            .unwrap();
        let cfg_id = ObjectId::config();
        let cfg_len = dg.head_blob(&cfg_id).unwrap();
        assert_eq!(
            &dg.read_blob_range(&cfg_id, 0, cfg_len).await.unwrap()[..],
            b"{\"id\":\"src\"}"
        );
        let d1_id = ObjectId::with_digest(ObjectKind::Data, data1_d).unwrap();
        let d1_len = dg.head_blob(&d1_id).unwrap();
        assert_eq!(
            &dg.read_blob_range(&d1_id, 0, d1_len).await.unwrap()[..],
            data1
        );
        assert!(dg.list_blobs(ObjectKind::Locks).unwrap().is_empty());
    }

    // 4. Incremental resume skips all existing objects
    let sum2 = run_copy(CopyOptions {
        source: src_url.clone(),
        dest: dst_url.clone(),
        concurrency: 4,
        verify: true,
        create: false,
        src_pass_env: Some("copy-secret".to_string()),
        dst_pass_env: Some("copy-secret".to_string()),
    })
    .await
    .unwrap();
    assert!(!sum2.copied_config);
    assert!(sum2.skipped_config);
    assert_eq!(sum2.copied_objects, 0);
    assert_eq!(sum2.skipped_objects, 4);

    // 5. Add one new data blob on src; next run copies only that 1 blob
    let data2 = b"second-incremental-blob";
    let data2_d: [u8; 32] = Sha256::digest(data2).into();
    {
        let sg = src_srv
            .storage
            .local()
            .open_repo(&src_rk, 1024 * 1024)
            .await
            .unwrap();
        sg.put_blob_bytes(ObjectId::with_digest(ObjectKind::Data, data2_d).unwrap(), data2)
            .await
            .unwrap();
    }

    let sum3 = run_copy(CopyOptions {
        source: src_url,
        dest: dst_url,
        concurrency: 4,
        verify: true,
        create: false,
        src_pass_env: Some("copy-secret".to_string()),
        dst_pass_env: Some("copy-secret".to_string()),
    })
    .await
    .unwrap();
    assert!(sum3.skipped_config);
    assert_eq!(sum3.copied_objects, 1);
    assert_eq!(sum3.skipped_objects, 4);

    let _ = src_srv.shut_tx.send(true);
    let _ = dst_srv.shut_tx.send(true);
}

#[test]
fn peer_cli_keygen_init_and_prometheus_metrics() {
    use super::peer::{PeerArgs, PeerCommand, run_peer_with_io};
    use crate::peer::{PeerConnectionState, PeerLinkStatus};
    use crate::storage::peer_state::PEER_STATE_FILENAME;
    use crate::telemetry;

    let dir = tempfile::tempdir().unwrap();
    let certs_dir = dir.path().join("certs");
    let pool_dir = dir.path().join("pool");
    std::fs::create_dir_all(&pool_dir).unwrap();

    // 1. `megarest peer keygen` (default ML-DSA-65) writes 0600 key & prints pin env line.
    let mut out1 = Vec::new();
    run_peer_with_io(
        PeerArgs {
            command: PeerCommand::Keygen {
                out_dir: certs_dir.clone(),
                alg: "ml-dsa-65".to_string(),
                cn: "home-box".to_string(),
                days: 7300,
                force: false,
            },
        },
        &mut out1,
    )
    .unwrap();
    let txt1 = String::from_utf8(out1).unwrap();
    assert!(txt1.contains("ML-DSA-65"));
    assert!(txt1.contains("MEGAREST_PEER_CERT_SHA256="));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(certs_dir.join("peer.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Without --force, existing key files fail closed; with --force + ML-DSA-87, overwrites cleanly.
    assert!(
        run_peer_with_io(
            PeerArgs {
                command: PeerCommand::Keygen {
                    out_dir: certs_dir.clone(),
                    alg: "ml-dsa-87".to_string(),
                    cn: "home-box".to_string(),
                    days: 3650,
                    force: false,
                },
            },
            &mut Vec::new(),
        )
        .is_err()
    );

    let mut out2 = Vec::new();
    run_peer_with_io(
        PeerArgs {
            command: PeerCommand::Keygen {
                out_dir: certs_dir.clone(),
                alg: "ml-dsa-87".to_string(),
                cn: "home-box".to_string(),
                days: 3650,
                force: true,
            },
        },
        &mut out2,
    )
    .unwrap();
    assert!(String::from_utf8(out2).unwrap().contains("ML-DSA-87"));

    // 2. `megarest peer init` initializes `.peer-state.redb` and rejects duplicates.
    let mut init_out = Vec::new();
    run_peer_with_io(
        PeerArgs {
            command: PeerCommand::Init {
                base_path: pool_dir.clone(),
            },
        },
        &mut init_out,
    )
    .unwrap();
    let init_txt = String::from_utf8(init_out).unwrap();
    assert!(init_txt.contains("cluster_epoch: 1"));
    assert!(pool_dir.join(PEER_STATE_FILENAME).is_file());
    assert!(
        run_peer_with_io(
            PeerArgs {
                command: PeerCommand::Init {
                    base_path: pool_dir,
                },
            },
            &mut Vec::new(),
        )
        .is_err()
    );

    // 3. `refresh_peer_metrics` emits the 5 memory-only peer Prometheus gauges.
    let ck = crate::http::load_certified_key_from_pem(
        &certs_dir.join("peer.crt"),
        &certs_dir.join("peer.key"),
    )
    .unwrap();
    let cert_info = crate::x509::from_certified_key(&ck).unwrap();
    telemetry::refresh_peer_metrics(&PeerLinkStatus {
        state: PeerConnectionState::Connected,
        node_id_hex: "00112233".to_string(),
        cluster_epoch: 3,
        standalone_mode: true,
        local_addrs: vec![],
        configured_endpoint: None,
        remote_addr: None,
        peer_node_id_hex: None,
        peer_cluster_epoch: Some(3),
        peer_standalone_mode: Some(false),
        local_cert: cert_info,
        peer_cert: None,
        connected_since_unix: Some(1_700_000_000),
        last_ping_unix: Some(1_700_000_005),
        rtt_ms: Some(12.5),
        remote_free_bytes: Some(1024),
        last_error: None,
        config_version: 7,
        config_conflict: true,
        ui_users_version: 2,
        ui_users_conflict: false,
        peer_config_meta: None,
        peer_ui_users_meta: None,
    });
    let metrics_text = telemetry::render_metrics();
    for line in [
        "megarest_peer_connected 1",
        "megarest_peer_rtt_seconds 0.0125",
        "megarest_peer_cluster_epoch 3",
        "megarest_peer_standalone_mode 1",
        "megarest_peer_needs_rebootstrap 0",
        "megarest_peer_config_version 7",
        "megarest_peer_config_conflict 1",
    ] {
        assert!(
            metrics_text.contains(line),
            "missing peer metric `{line}` in:\n{metrics_text}"
        );
    }
}
