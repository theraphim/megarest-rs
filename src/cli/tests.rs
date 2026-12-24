use std::fs::{self, OpenOptions};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use object_store::memory::InMemory;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfigFile, AuthStore, CompiledAuth};
use crate::config::{BcachefsSnapshotMode, DurabilityMode, StorageConfig, UiConfig};
use crate::config_store::{ConfigStore, ConfigTarget, ConfigValidator};
use crate::http::handlers::AppState;
use crate::http::spawn_plain_tcp_listener_with_policy;
use crate::http::telemetry::{HttpTelemetry, ListenerKind, ListenerPolicy};
use crate::reload::Reloader;
use crate::storage::bcachefs::tests::MockBcachefsBackend;
use crate::storage::fd_cache::FdCache;
use crate::storage::local_repo::{LocalRepo, LocalRepoConfig};
use crate::storage::multi_repo::StorageManager;
use crate::storage::pack_format::{PACK_FILE_HEADER_LEN, pack_filename};
use crate::storage::peer_state::{PeerRepoCursor, PeerStateStore, RepoSyncState};
use crate::storage::verify::{reindex_repo_dir, verify_repo_dir_with_concurrency};
use crate::storage::{ObjectId, ObjectKind, ObjectRepo, StorageError};
use crate::ui::UiHandler;
use crate::ui::users::UiUsersStore;

use super::cfgtool::{ConfigArgs, run_config_with_io, run_config_with_store};
use super::copy::{CopyOptions, Endpoint, run_copy};
use super::hash::{read_password_from_reader, run_hash_with_io, validate_bcrypt_cost};
use super::peer::{
    CONFIRM_BREAK_GLASS, CONFIRM_REBOOTSTRAP, PeerArgs, PeerCommand, PeerConnArgs,
    run_peer_async_with_io, run_peer_with_io,
};
use super::run_migrate_config_with_io;
use super::snapshot::{SnapshotArgs, run_snapshot_with_backend};
use super::ui_user::{UiUserArgs, run_ui_user_with_io, run_ui_user_with_store};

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
        write_lanes: 4,
        stage_mem_limit: 64 * 1024,
        max_upload_size: 16 * 1024 * 1024,
        punch_hole: false,
        punch_hole_min_bytes: 1024 * 1024,
        tombstone_max_age: crate::config::DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_entries: crate::config::DEFAULT_TOMBSTONE_MAX_ENTRIES,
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
        Self::start_with_token(None).await
    }

    async fn start_with_token(raw_token: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("data");
        fs::create_dir_all(&base_path).unwrap();
        let cfg_path = dir.path().join("config.toml");

        let hash = bcrypt::hash("copy-secret", 4).unwrap();
        let tok_toml = match raw_token {
            Some(tok) => {
                let th = hex::encode(Sha256::digest(tok.as_bytes()));
                format!(
                    "\n[[groups.grp.tokens]]\nid = \"copy-tok\"\ntoken_hash = \"{th}\"\ncan_delete = false\ncan_delete_repo = false\n"
                )
            }
            None => String::new(),
        };
        fs::write(
            &cfg_path,
            format!(
                "[[users]]\nname = \"copier\"\npassword_hash = \"{hash}\"\ncan_delete = true\ncan_delete_repo = true\n\n\
                 [groups.grp]\nbackend = \"local\"\n{tok_toml}"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copy_redacts_capability_token_and_surfaces_http_error_body() {
    // 1. Endpoint::masked_url redacts `/t/<token>/` without percent-encoding `[redacted]`.
    let ep = Endpoint::parse(
        "https://backup.stingr.net/t/mr1_supersecret_tok/dniwe/",
        None,
    )
    .unwrap();
    assert_eq!(
        ep.masked_url(),
        "https://backup.stingr.net/t/[redacted]/dniwe"
    );
    assert!(!ep.masked_url().contains("mr1_supersecret_tok"));

    let ep_tok_only = Endpoint::parse("https://backup.stingr.net/t/mr1_supersecret_tok", None).unwrap();
    assert_eq!(
        ep_tok_only.masked_url(),
        "https://backup.stingr.net/t/[redacted]"
    );

    // 2. End-to-end `megarest copy --create --verify` to a capability URL `/t/<token>/<repo>/`.
    let dst_tok = "mr1_copy_dest_secret_tok";
    let src_srv = CopyTestServer::start().await;
    let dst_srv = CopyTestServer::start_with_token(Some(dst_tok)).await;

    let src_rk = ObjectRepo {
        group: "grp".to_string(),
        repo: "src_repo".to_string(),
    };
    let dst_rk = ObjectRepo {
        group: "grp".to_string(),
        repo: "dniwe".to_string(),
    };
    src_srv
        .storage
        .local()
        .create_repo(&src_rk, 1024 * 1024)
        .await
        .unwrap();

    let payload = b"capability-token-copy-blob";
    let payload_d: [u8; 32] = Sha256::digest(payload).into();
    {
        let sg = src_srv
            .storage
            .local()
            .open_repo(&src_rk, 1024 * 1024)
            .await
            .unwrap();
        sg.put_blob_bytes(ObjectId::config(), b"{\"id\":\"cap-src\"}")
            .await
            .unwrap();
        sg.put_blob_bytes(
            ObjectId::with_digest(ObjectKind::Data, payload_d).unwrap(),
            payload,
        )
        .await
        .unwrap();
    }

    let src_url = format!("http://copier@127.0.0.1:{}/backup/grp/src_repo", src_srv.addr.port());
    let dst_tok_url = format!("http://127.0.0.1:{}/t/{dst_tok}/dniwe/", dst_srv.addr.port());

    let sum = run_copy(CopyOptions {
        source: src_url.clone(),
        dest: dst_tok_url,
        concurrency: 4,
        verify: true,
        create: true,
        src_pass_env: Some("copy-secret".to_string()),
        dst_pass_env: None,
    })
    .await
    .unwrap();
    assert!(sum.copied_config);
    assert_eq!(sum.copied_objects, 1);

    {
        let dg = dst_srv
            .storage
            .local()
            .open_repo(&dst_rk, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(
            &dg.read_blob_range(&ObjectId::config(), 0, 16).await.unwrap()[..],
            b"{\"id\":\"cap-src\"}"
        );
        let d_id = ObjectId::with_digest(ObjectKind::Data, payload_d).unwrap();
        assert_eq!(
            &dg.read_blob_range(&d_id, 0, payload.len() as u64).await.unwrap()[..],
            payload
        );
    }

    // 3. HTTP 500 body is surfaced in the error while the capability token remains redacted.
    let mock_tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_tl.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        if let Ok((stream, _)) = mock_tl.accept().await {
            let svc = hyper::service::service_fn(
                |_req: hyper::Request<hyper::body::Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::INTERNAL_SERVER_ERROR)
                            .header("content-type", "text/plain; charset=utf-8")
                            .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                b"I/O error: Read-only file system (os error 30)",
                            )))
                            .unwrap(),
                    )
                },
            );
            let _ = hyper_util::server::conn::auto::Builder::new(
                hyper_util::rt::TokioExecutor::new(),
            )
            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
            .await;
        }
    });

    let err_tok = "mr1_live_secret_do_not_leak";
    let err = run_copy(CopyOptions {
        source: src_url,
        dest: format!("http://{mock_addr}/t/{err_tok}/dniwe/"),
        concurrency: 2,
        verify: true,
        create: true,
        src_pass_env: Some("copy-secret".to_string()),
        dst_pass_env: None,
    })
    .await
    .unwrap_err();
    let err_msg = format!("{err:#}");
    assert!(err_msg.contains("HTTP 500"), "unexpected error: {err_msg}");
    assert!(
        err_msg.contains("Read-only file system (os error 30)"),
        "expected HTTP error body in message: {err_msg}"
    );
    assert!(
        err_msg.contains("/t/[redacted]/dniwe"),
        "expected redacted token path in message: {err_msg}"
    );
    assert!(
        !err_msg.contains(err_tok),
        "capability token leaked into error: {err_msg}"
    );

    mock_task.abort();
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
    assert!(txt1.contains("cert_sha256 = \""));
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
    let peer_name = "peer-b";
    telemetry::refresh_peer_metrics(&PeerLinkStatus {
        peer_name: peer_name.to_string(),
        peer_node_name: peer_name.to_string(),
        state: PeerConnectionState::Connected,
        local_node_id_hex: "00112233".to_string(),
        local_addrs: vec![],
        configured_endpoint: None,
        remote_addr: None,
        peer_node_id_hex: None,
        local_cert: cert_info,
        peer_cert: None,
        peer_group_hellos: vec![],
        sync_config: "bidirectional".to_string(),
        connected_since_unix: Some(1_700_000_000),
        last_ping_unix: Some(1_700_000_005),
        rtt_ms: Some(12.5),
        remote_free_bytes: Some(1024),
        quic_stats: Some(crate::peer::PeerQuicStats {
            rtt_ms: 8.5,
            min_rtt_ms: 6.0,
            cwnd_bytes: 262_144,
            current_mtu: 1452,
            sent_packets: 100,
            lost_packets: 2,
            lost_bytes: 2904,
            congestion_events: 1,
            black_holes_detected: 0,
            udp_tx_datagrams: 120,
            udp_tx_ios: 12,
            udp_tx_bytes: 174_240,
            udp_rx_datagrams: 90,
            udp_rx_ios: 30,
            udp_rx_bytes: 6_480,
            tx_stream_frames: 400,
            rx_stream_frames: 5,
            tx_acks: 4,
            rx_acks: 25,
            tx_data_blocked: 1,
            rx_data_blocked: 0,
            tx_stream_data_blocked: 3,
            rx_stream_data_blocked: 2,
            tx_max_data: 1,
            rx_max_data: 2,
            tx_max_stream_data: 4,
            rx_max_stream_data: 8,
            tx_reset_stream: 0,
            rx_reset_stream: 1,
        }),
        quic_rates: Some(crate::peer::PeerQuicRates {
            window_secs: 5.0,
            tx_bytes_per_sec: 12_500_000.0,
            rx_bytes_per_sec: 250_000.0,
            tx_dgrams_per_sec: 8_600.0,
            rx_dgrams_per_sec: 1_200.0,
            loss_pct: 0.5,
            congestion_events_per_min: 12.0,
            tx_dgrams_per_io: 8.0,
            rx_dgrams_per_tx_ack: 14.0,
        }),
        socket_stats: Some(crate::peer::PeerSocketStats {
            rcvbuf_bytes: 16_777_216,
            sndbuf_bytes: 16_777_216,
            rmem_alloc_bytes: 4096,
            wmem_alloc_bytes: 8192,
            drops: 3,
        }),
        last_error: None,
        config_version: 7,
        config_conflict: true,
        ui_users_version: 2,
        ui_users_conflict: false,
        peer_config_meta: None,
        peer_ui_users_meta: None,
    });
    let pipe_stats = crate::peer::PeerPipelineStats {
        out_in_flight: 2,
        out_blobs: 5,
        out_bytes: 1_048_576,
        out_chunks: 10,
        out_open_index_us: 1_500,
        out_disk_read_us: 25_000,
        out_quic_write_us: 40_000,
        out_finish_us: 500,
        in_in_flight: 1,
        in_blobs: 3,
        in_bytes: 524_288,
        in_read_chunks: 20,
        in_rpc_header_us: 10_000,
        in_quic_read_us: 30_000,
        in_stage_write_us: 15_000,
        in_commit_us: 20_000,
    };
    telemetry::refresh_peer_pipeline_metrics(&crate::peer::PeerPipelineStageSnapshot {
        aggregate: pipe_stats,
        by_peer: std::collections::BTreeMap::from([(peer_name.to_string(), pipe_stats)]),
    });
    telemetry::record_peer_replicated(peer_name, "in", 4, 2048);
    telemetry::record_peer_healed_blob(peer_name);
    telemetry::refresh_replication_metrics(&crate::peer::ReplicationMetricsSnapshot {
        repos: vec![crate::peer::RepoReplicationMetrics {
            peer_name: peer_name.to_string(),
            peer_node_id: [0x22; 16],
            group: "photos".to_string(),
            repo: "r1".to_string(),
            peer_pulled_seq: 10,
            peer_acked_seq: 8,
            peer_known_max_local_seq: 17,
            lag_seqs: 7,
            unsynced_bytes: 4096,
            state: RepoSyncState::CatchingUp,
            last_error: None,
        }],
        ..Default::default()
    });
    telemetry::refresh_group_metrics("photos", 3, true, "active", 2, 1);
    telemetry::record_peer_2pc_op("delete", "committed");

    let metrics_text = telemetry::render_metrics();
    let assert_metric = |name: &str, expected_labels: &[(&str, &str)], expected_value: &str| {
        let want: std::collections::BTreeMap<&str, &str> =
            expected_labels.iter().copied().collect();
        let found = metrics_text.lines().any(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return false;
            }
            if want.is_empty() {
                return trimmed == format!("{name} {expected_value}");
            }
            let Some(rest) = trimmed.strip_prefix(name) else {
                return false;
            };
            let Some(rest) = rest.strip_prefix('{') else {
                return false;
            };
            let Some((labels_str, val_part)) = rest.split_once("} ") else {
                return false;
            };
            if val_part.trim() != expected_value {
                return false;
            }
            let mut got = std::collections::BTreeMap::new();
            for pair in labels_str.split(',') {
                let Some((k, v)) = pair.split_once('=') else {
                    return false;
                };
                let Some(v) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                    return false;
                };
                got.insert(k.trim(), v);
            }
            got == want
        });
        assert!(
            found,
            "missing metric {name}{want:?} = {expected_value} in:\n{metrics_text}"
        );
    };

    for (name, val) in [
        ("megarest_peer_connected", "1"),
        ("megarest_peer_rtt_seconds", "0.0125"),
        ("megarest_peer_config_version", "7"),
        ("megarest_peer_config_conflict", "1"),
        ("megarest_peer_quic_rtt_seconds", "0.0085"),
        ("megarest_peer_quic_min_rtt_seconds", "0.006"),
        ("megarest_peer_quic_cwnd_bytes", "262144"),
        ("megarest_peer_quic_mtu_bytes", "1452"),
        ("megarest_peer_quic_sent_packets", "100"),
        ("megarest_peer_quic_lost_packets", "2"),
        ("megarest_peer_quic_lost_bytes", "2904"),
        ("megarest_peer_quic_congestion_events", "1"),
        ("megarest_peer_quic_black_holes_detected", "0"),
        ("megarest_peer_quic_udp_tx_datagrams", "120"),
        ("megarest_peer_quic_udp_tx_ios", "12"),
        ("megarest_peer_quic_udp_tx_bytes", "174240"),
        ("megarest_peer_quic_udp_rx_datagrams", "90"),
        ("megarest_peer_quic_udp_rx_ios", "30"),
        ("megarest_peer_quic_udp_rx_bytes", "6480"),
        ("megarest_peer_quic_tx_bytes_per_second", "12500000"),
        ("megarest_peer_quic_rx_bytes_per_second", "250000"),
        ("megarest_peer_quic_loss_ratio", "0.5"),
        ("megarest_peer_quic_tx_dgrams_per_io", "8"),
        ("megarest_peer_quic_rx_dgrams_per_tx_ack", "14"),
        ("megarest_peer_udp_socket_rcvbuf_bytes", "16777216"),
        ("megarest_peer_udp_socket_sndbuf_bytes", "16777216"),
        ("megarest_peer_udp_socket_rmem_alloc_bytes", "4096"),
        ("megarest_peer_udp_socket_wmem_alloc_bytes", "8192"),
        ("megarest_peer_udp_socket_drops", "3"),
        ("megarest_peer_healed_blobs_total", "1"),
    ] {
        assert_metric(name, &[("peer", peer_name)], val);
    }

    assert_metric(
        "megarest_peer_quic_frames",
        &[("peer", peer_name), ("dir", "tx"), ("frame", "stream_data_blocked")],
        "3",
    );
    assert_metric(
        "megarest_peer_quic_frames",
        &[("peer", peer_name), ("dir", "rx"), ("frame", "max_stream_data")],
        "8",
    );
    assert_metric("megarest_peer_fetch_in_flight", &[("peer", peer_name), ("dir", "out")], "2");
    assert_metric("megarest_peer_fetch_in_flight", &[("peer", peer_name), ("dir", "in")], "1");
    assert_metric("megarest_peer_fetch_chunks_total", &[("peer", peer_name), ("dir", "out")], "10");
    assert_metric("megarest_peer_fetch_chunks_total", &[("peer", peer_name), ("dir", "in")], "20");
    assert_metric(
        "megarest_peer_fetch_stage_seconds",
        &[("peer", peer_name), ("dir", "out"), ("stage", "quic_write")],
        "0.04",
    );
    assert_metric(
        "megarest_peer_fetch_stage_seconds",
        &[("peer", peer_name), ("dir", "in"), ("stage", "stage_write")],
        "0.015",
    );
    assert_metric(
        "megarest_peer_replicated_blobs_total",
        &[("peer", peer_name), ("dir", "in")],
        "4",
    );
    assert_metric(
        "megarest_peer_replicated_bytes_total",
        &[("peer", peer_name), ("dir", "in")],
        "2048",
    );
    assert_metric(
        "megarest_peer_repo_lag_seqs",
        &[("peer", peer_name), ("group", "photos"), ("repo", "r1")],
        "7",
    );
    assert_metric(
        "megarest_peer_repo_unsynced_bytes",
        &[("peer", peer_name), ("group", "photos"), ("repo", "r1")],
        "4096",
    );
    assert_metric("megarest_group_epoch", &[("group", "photos")], "3");
    assert_metric("megarest_group_needs_rebootstrap", &[("group", "photos")], "1");
    assert_metric(
        "megarest_group_replicas_total",
        &[("group", "photos"), ("role", "active")],
        "2",
    );
    assert_metric(
        "megarest_group_replicas_healthy",
        &[("group", "photos"), ("role", "active")],
        "1",
    );
    assert_metric(
        "megarest_peer_2pc_ops_total",
        &[("op", "delete"), ("result", "committed")],
        "1",
    );

    for removed in [
        "megarest_peer_cluster_epoch",
        "megarest_peer_standalone_mode",
        "megarest_peer_needs_rebootstrap",
    ] {
        assert!(
            !metrics_text.contains(removed),
            "legacy unlabeled metric `{removed}` must not be emitted:\n{metrics_text}"
        );
    }

    for line in [
        "megarest_process_cpu_user_seconds",
        "megarest_process_cpu_system_seconds",
        "megarest_process_cpu_user_percent",
        "megarest_process_cpu_system_percent",
        "megarest_process_resident_memory_bytes",
        "megarest_process_ctx_switches_total{kind=\"voluntary\"}",
    ] {
        assert!(
            metrics_text.contains(line),
            "missing process metric `{line}` in:\n{metrics_text}"
        );
    }
}

#[derive(Parser)]
struct TestUiUserCli {
    #[command(flatten)]
    args: UiUserArgs,
}

fn parse_ui_user_cli(argv: &[&str]) -> UiUserArgs {
    TestUiUserCli::try_parse_from(argv).unwrap().args
}

#[derive(Parser)]
struct TestSnapshotCli {
    #[command(flatten)]
    args: SnapshotArgs,
}

fn parse_snapshot_cli(argv: &[&str]) -> SnapshotArgs {
    TestSnapshotCli::try_parse_from(argv).unwrap().args
}

#[tokio::test]
async fn config_cli_group_settings_tokens_portal_and_s3_config_store_parity() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let cfg_s = cfg_path.to_str().unwrap();

    let run_local = |argv: &[&str], pw_in: &[u8]| -> anyhow::Result<String> {
        let argv_fixed: Vec<&str> = argv
            .iter()
            .map(|&s| if s == "--file" { "--config" } else { s })
            .collect();
        let mut r = Cursor::new(pw_in.to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_config_with_io(parse_cfg_cli(&argv_fixed), false, false, &mut r, &mut out, &mut err)?;
        Ok(String::from_utf8(out).unwrap())
    };

    // Manage replication profiles (`megarest config profile {list, add, set, remove}`)
    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "profile",
            "add",
            "pair",
            "--active",
            "node-a,node-b",
        ],
        b"",
    )
    .unwrap();
    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "profile",
            "add",
            "temp",
            "--active",
            "node-a,node-b",
            "--passive",
            "node-c",
        ],
        b"",
    )
    .unwrap();
    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "profile",
            "set",
            "temp",
            "--passive",
            "none",
            "--archive",
            "node-d",
        ],
        b"",
    )
    .unwrap();
    let prof_json: serde_json::Value = serde_json::from_str(
        &run_local(&["config", "--file", cfg_s, "--json", "profile", "list"], b"").unwrap(),
    )
    .unwrap();
    assert_eq!(prof_json.as_array().unwrap().len(), 2);
    let temp_prof = prof_json
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "temp")
        .unwrap();
    assert_eq!(temp_prof["passive"], serde_json::json!([]));
    assert_eq!(temp_prof["archive"], serde_json::json!(["node-d"]));
    run_local(
        &["config", "--file", cfg_s, "profile", "remove", "temp"],
        b"",
    )
    .unwrap();

    // Create + update group settings
    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "group",
            "create",
            "friends",
            "--profile",
            "pair",
            "--quota",
            "2TiB",
            "--snapshot-schedule",
            "6h",
            "--snapshot-retention",
            "7d:14,30d:6",
        ],
        b"",
    )
    .unwrap();
    assert!(
        run_local(
            &[
                "config",
                "--file",
                cfg_s,
                "group",
                "set",
                "friends",
                "--profile",
                "pair",
                "--active",
                "node-a",
            ],
            b"",
        )
        .is_err()
    );
    assert!(
        run_local(
            &["config", "--file", cfg_s, "profile", "remove", "pair"],
            b"",
        )
        .is_err()
    );
    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "group",
            "set",
            "friends",
            "--quota",
            "4TiB",
            "--snapshot-schedule",
            "12h",
        ],
        b"",
    )
    .unwrap();
    let grp_list_json: serde_json::Value = serde_json::from_str(
        &run_local(&["config", "--file", cfg_s, "--json", "group", "list"], b"").unwrap(),
    )
    .unwrap();
    let friends_json = grp_list_json
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "friends")
        .unwrap();
    assert_eq!(friends_json["replication_profile"], "pair");
    assert!(friends_json.get("replicate").is_none());
    assert!(friends_json.get("local_role").is_some());

    // Group capability token add + list (secret shown once on add, never in list or config.toml)
    let tok_out = run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "--json",
            "group",
            "token",
            "--group",
            "friends",
            "add",
            "laptop-01",
            "--repo",
            "r1",
            "--can-delete",
            "--expires-in",
            "30d",
            "--public-url",
            "https://backup.example.com",
        ],
        b"",
    )
    .unwrap();
    let tok_json: serde_json::Value = serde_json::from_str(&tok_out).unwrap();
    let secret = tok_json["token"].as_str().unwrap().to_string();
    assert!(secret.starts_with("mr1_"));
    assert!(
        tok_json["url_template"]
            .as_str()
            .unwrap()
            .contains(&format!("/t/{secret}/"))
    );

    let list_tok_out = run_local(
        &["config", "--file", cfg_s, "group", "token", "-g", "friends", "list"],
        b"",
    )
    .unwrap();
    assert!(list_tok_out.contains("laptop-01"));
    assert!(!list_tok_out.contains(&secret));
    let raw_cfg = fs::read_to_string(&cfg_path).unwrap();
    assert!(!raw_cfg.contains(&secret));

    // Portal provider + portal user + portal invite CRUD
    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "portal-provider",
            "add",
            "authentik",
            "--kind",
            "oidc",
            "--issuer",
            "https://auth.example.com/application/o/megarest/",
            "--client-id",
            "cid-1",
            "--client-secret",
            "top-secret-val",
        ],
        b"",
    )
    .unwrap();
    let prov_list = run_local(&["config", "--file", cfg_s, "portal-provider", "list"], b"").unwrap();
    assert!(prov_list.contains("authentik"));
    assert!(!prov_list.contains("top-secret-val"));

    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "portal-user",
            "add",
            "Alice",
            "--group",
            "friends",
            "--identity",
            "authentik:alice@example.com",
            "--cost",
            "4",
        ],
        b"portal-pw1\n",
    )
    .unwrap();
    run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "portal-user",
            "set",
            "alice",
            "--add-identity",
            "authentik:ali@example.com",
        ],
        b"",
    )
    .unwrap();

    let inv_json_str = run_local(
        &[
            "config",
            "--file",
            cfg_s,
            "--json",
            "portal-invite",
            "create",
            "bob",
            "--group",
            "friends",
            "--id",
            "inv-bob",
            "--ttl",
            "24h",
        ],
        b"",
    )
    .unwrap();
    let inv_json: serde_json::Value = serde_json::from_str(&inv_json_str).unwrap();
    let inv_sec = inv_json["invite_secret"].as_str().unwrap().to_string();
    assert!(inv_sec.starts_with("mri1_"));
    let inv_list = run_local(&["config", "--file", cfg_s, "portal-invite", "list"], b"").unwrap();
    assert!(inv_list.contains("inv-bob"));
    assert!(!inv_list.contains(&inv_sec));

    // Verify compiled config is 100% valid
    let doc = AuthConfigFile::load(&cfg_path).unwrap();
    let compiled = CompiledAuth::from_file_doc(&doc, dir.path(), 1024 * 1024).unwrap();
    assert_eq!(
        compiled.groups["friends"].replication_profile.as_deref(),
        Some("pair")
    );
    assert_eq!(
        compiled.groups["friends"].active_nodes,
        vec!["node-a", "node-b"]
    );
    assert_eq!(compiled.groups["friends"].quota_bytes, Some(4 * (1u64 << 40)));
    assert_eq!(compiled.groups["friends"].tokens.len(), 1);
    assert!(compiled.portal_providers.contains_key("authentik"));
    assert!(compiled.portal_users.contains_key("alice"));
    assert_eq!(compiled.portal_invites.len(), 1);

    // Revoke token & invite, remove portal-user & provider
    run_local(
        &["config", "--file", cfg_s, "group", "token", "-g", "friends", "revoke", "laptop-01"],
        b"",
    )
    .unwrap();
    run_local(
        &["config", "--file", cfg_s, "portal-invite", "revoke", "inv-bob"],
        b"",
    )
    .unwrap();
    run_local(
        &["config", "--file", cfg_s, "portal-user", "remove", "alice"],
        b"",
    )
    .unwrap();
    run_local(
        &["config", "--file", cfg_s, "portal-provider", "remove", "authentik"],
        b"",
    )
    .unwrap();

    // S3 ConfigStore-backed `megarest config` parity
    let mem = Arc::new(InMemory::new());
    let base_s3 = dir.path().join("s3data");
    fs::create_dir_all(&base_s3).unwrap();
    let store = ConfigStore::s3_from_object_store(
        mem,
        "_cfg".to_string(),
        "test-bkt".to_string(),
        Duration::from_secs(5),
        ConfigValidator::new(base_s3, 1024 * 1024, None),
    );
    let mut r_empty = Cursor::new(Vec::<u8>::new());
    let mut out_s3 = Vec::new();
    let mut err_s3 = Vec::new();
    run_config_with_store(
        parse_cfg_cli(&[
            "config",
            "profile",
            "add",
            "s3pair",
            "--active",
            "node-a,node-b",
        ]),
        &store,
        false,
        false,
        &mut r_empty,
        &mut out_s3,
        &mut err_s3,
    )
    .await
    .unwrap();
    run_config_with_store(
        parse_cfg_cli(&[
            "config",
            "group",
            "create",
            "cloudgrp",
            "--active",
            "node-a,node-b",
            "--passive",
            "node-c",
        ]),
        &store,
        false,
        false,
        &mut r_empty,
        &mut out_s3,
        &mut err_s3,
    )
    .await
    .unwrap();
    let mut out_list = Vec::new();
    run_config_with_store(
        parse_cfg_cli(&["config", "--json", "group", "list"]),
        &store,
        false,
        false,
        &mut Cursor::new(Vec::<u8>::new()),
        &mut out_list,
        &mut err_s3,
    )
    .await
    .unwrap();
    let s3_list_s = String::from_utf8(out_list).unwrap();
    assert!(s3_list_s.contains("cloudgrp"));
}

#[tokio::test]
async fn ui_user_cli_local_0640_and_s3_config_store_parity() {
    let dir = tempfile::tempdir().unwrap();
    let ui_path = dir.path().join("ui-users.toml");
    let ui_s = ui_path.to_str().unwrap();

    let run_local = |argv: &[&str], pw_in: &[u8]| -> anyhow::Result<String> {
        let mut r = Cursor::new(pw_in.to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_ui_user_with_io(parse_ui_user_cli(argv), false, false, &mut r, &mut out, &mut err)?;
        Ok(String::from_utf8(out).unwrap())
    };

    run_local(&["ui-user", "--file", ui_s, "add", "ops1", "--cost", "4"], b"secret1\n").unwrap();
    run_local(&["ui-user", "--file", ui_s, "add", "ops2", "--cost", "4"], b"secret2\n").unwrap();
    let list_json: serde_json::Value = serde_json::from_str(
        &run_local(&["ui-user", "--file", ui_s, "--json", "list"], b"").unwrap(),
    )
    .unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 2);

    let mode = fs::metadata(&ui_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);

    run_local(&["ui-user", "--file", ui_s, "passwd", "ops1", "--cost", "4"], b"rotated1\n").unwrap();
    let store_tbl = UiUsersStore::load(&ui_path).unwrap();
    assert_eq!(store_tbl.verify("ops1", "rotated1").await.unwrap().as_deref(), Some("ops1"));
    assert_eq!(store_tbl.verify("ops1", "secret1").await.unwrap(), None);

    run_local(&["ui-user", "--file", ui_s, "remove", "ops2"], b"").unwrap();
    let store_tbl2 = UiUsersStore::load(&ui_path).unwrap();
    assert_eq!(store_tbl2.snapshot().len(), 1);

    // S3 ConfigStore mode
    let mem = Arc::new(InMemory::new());
    let s3_store = ConfigStore::s3_from_object_store(
        mem,
        "_cfg".to_string(),
        "bkt".to_string(),
        Duration::from_secs(5),
        ConfigValidator::new(dir.path().to_path_buf(), 1024 * 1024, None),
    );
    let mut err_buf = Vec::new();
    let mut out_buf = Vec::new();
    run_ui_user_with_store(
        parse_ui_user_cli(&["ui-user", "add", "cloudadmin", "--cost", "4"]),
        &s3_store,
        false,
        false,
        &mut Cursor::new(b"cloudpw\n".to_vec()),
        &mut out_buf,
        &mut err_buf,
    )
    .await
    .unwrap();
    let snap = s3_store.load(ConfigTarget::UiUsers).await.unwrap();
    let parsed = UiUsersStore::new(crate::ui::users::UiUsersTable::parse(&snap.raw_toml).unwrap());
    assert_eq!(parsed.verify("cloudadmin", "cloudpw").await.unwrap().as_deref(), Some("cloudadmin"));
}

#[tokio::test]
async fn snapshot_cli_init_create_list_restore_delete_with_mock_backend() {
    let dir = tempfile::tempdir().unwrap();
    let base_path = dir.path().join("data");
    fs::create_dir_all(&base_path).unwrap();
    let mock = MockBcachefsBackend::new(true, Some(10 * 1024 * 1024 * 1024));

    // Create plain group repo first so init-group migrates & snapshot captures it.
    let mgr = Arc::new(
        StorageManager::open_with_bcachefs_backend(
            StorageConfig {
                base_path: base_path.clone(),
                pack_target_size: 4096,
                bcachefs_snapshots: BcachefsSnapshotMode::Enabled,
                ..StorageConfig::default()
            },
            CancellationToken::new(),
            Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        )
        .unwrap(),
    );
    let rk = ObjectRepo {
        group: "friends".to_string(),
        repo: "host01".to_string(),
    };
    mgr.local().create_repo(&rk, 4096).await.unwrap();
    {
        let g = mgr.local().open_repo(&rk, 4096).await.unwrap();
        g.put_blob_bytes(ObjectId::config(), b"snap-test-cfg").await.unwrap();
    }
    mgr.shutdown().await;

    let bp_s = base_path.to_str().unwrap();

    let mut out_init = Vec::new();
    run_snapshot_with_backend(
        parse_snapshot_cli(&["snapshot", "--base-path", bp_s, "--json", "init-group", "friends"]),
        BcachefsSnapshotMode::Enabled,
        4096,
        Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        false,
        &mut out_init,
    )
    .await
    .unwrap();

    let mut out_create = Vec::new();
    run_snapshot_with_backend(
        parse_snapshot_cli(&["snapshot", "--base-path", bp_s, "--json", "create", "friends"]),
        BcachefsSnapshotMode::Enabled,
        4096,
        Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        false,
        &mut out_create,
    )
    .await
    .unwrap();
    let created: serde_json::Value = serde_json::from_slice(&out_create).unwrap();
    let snap_name = created["name"].as_str().unwrap().to_string();

    let mut out_list = Vec::new();
    run_snapshot_with_backend(
        parse_snapshot_cli(&["snapshot", "--base-path", bp_s, "--json", "list", "friends"]),
        BcachefsSnapshotMode::Enabled,
        4096,
        Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        false,
        &mut out_list,
    )
    .await
    .unwrap();
    let list_val: serde_json::Value = serde_json::from_slice(&out_list).unwrap();
    assert!(list_val["is_subvolume"].as_bool().unwrap());
    assert_eq!(list_val["snapshots"].as_array().unwrap().len(), 1);

    let mut out_restore = Vec::new();
    run_snapshot_with_backend(
        parse_snapshot_cli(&[
            "snapshot",
            "--base-path",
            bp_s,
            "--json",
            "restore",
            "friends",
            &snap_name,
            "host01",
            "--target",
            "host01-restored",
        ]),
        BcachefsSnapshotMode::Enabled,
        4096,
        Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        false,
        &mut out_restore,
    )
    .await
    .unwrap();
    assert!(base_path.join("friends/host01-restored/packs").is_dir());

    let mut out_del = Vec::new();
    run_snapshot_with_backend(
        parse_snapshot_cli(&[
            "snapshot",
            "--base-path",
            bp_s,
            "--json",
            "delete",
            "friends",
            &snap_name,
        ]),
        BcachefsSnapshotMode::Enabled,
        4096,
        Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        false,
        &mut out_del,
    )
    .await
    .unwrap();
    let mut out_list2 = Vec::new();
    run_snapshot_with_backend(
        parse_snapshot_cli(&["snapshot", "--base-path", bp_s, "--json", "list", "friends"]),
        BcachefsSnapshotMode::Enabled,
        4096,
        Arc::clone(&mock) as Arc<dyn crate::storage::bcachefs::BcachefsBackend>,
        false,
        &mut out_list2,
    )
    .await
    .unwrap();
    let list_val2: serde_json::Value = serde_json::from_slice(&out_list2).unwrap();
    assert_eq!(list_val2["snapshots"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn peer_cli_status_break_glass_rebootstrap_and_live_admin_url() {
    let dir = tempfile::tempdir().unwrap();
    let base_path = dir.path().join("data");
    fs::create_dir_all(&base_path).unwrap();

    // Seed v2 .peer-state.redb + group epoch + peer identity + one cursor
    let colo_id = [0xAA; 16];
    let store = PeerStateStore::init_on_base_path(&base_path).unwrap();
    store.ensure_group_epoch("friends", 1).unwrap();
    store.record_peer_identity("colo", colo_id).unwrap();
    store
        .set_cursor_for_peer(
            colo_id,
            "friends",
            "host01",
            &PeerRepoCursor {
                peer_pulled_seq: 42,
                peer_acked_seq: 40,
                last_full_reconcile_unix: 1_700_000_000,
                last_sync_unix: 1_700_000_010,
                state: RepoSyncState::CatchingUp,
            },
        )
        .unwrap();
    drop(store);

    let call_peer = |cmd: PeerCommand| async {
        let mut r = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_peer_async_with_io(
            PeerArgs { command: cmd },
            false,
            false,
            &mut r,
            &mut out,
            &mut err,
        )
        .await
        .map(|()| String::from_utf8(out).unwrap())
    };

    // Offline status JSON (all peers and filtered by --peer colo)
    let st_s = call_peer(PeerCommand::Status {
        peer: None,
        conn: PeerConnArgs {
            base_path: base_path.clone(),
            json: true,
            ..PeerConnArgs::default()
        },
    })
    .await
    .unwrap();
    let st_v: serde_json::Value = serde_json::from_str(&st_s).unwrap();
    assert_eq!(st_v["mode"], "offline");
    assert_eq!(st_v["cluster_epoch"], 1);
    assert_eq!(st_v["cursors"][0]["peer"], "colo");
    assert_eq!(st_v["cursors"][0]["peer_pulled_seq"], 42);

    let st_filtered = call_peer(PeerCommand::Status {
        peer: Some("colo".into()),
        conn: PeerConnArgs {
            base_path: base_path.clone(),
            json: true,
            ..PeerConnArgs::default()
        },
    })
    .await
    .unwrap();
    let st_fv: serde_json::Value = serde_json::from_str(&st_filtered).unwrap();
    assert_eq!(st_fv["cursors"].as_array().unwrap().len(), 1);
    assert!(
        call_peer(PeerCommand::Status {
            peer: Some("unknown".into()),
            conn: PeerConnArgs {
                base_path: base_path.clone(),
                json: true,
                ..PeerConnArgs::default()
            },
        })
        .await
        .is_err()
    );

    // Offline break-glass: wrong confirm fails, partial fence evicts only one peer, --all enables standalone
    assert!(
        call_peer(PeerCommand::BreakGlass {
            group: "friends".into(),
            fence_peer: Some("colo".into()),
            all: false,
            confirm: "wrong".into(),
            conn: PeerConnArgs {
                base_path: base_path.clone(),
                ..PeerConnArgs::default()
            },
        })
        .await
        .is_err()
    );
    let bg_fence_s = call_peer(PeerCommand::BreakGlass {
        group: "friends".into(),
        fence_peer: Some("colo".into()),
        all: false,
        confirm: CONFIRM_BREAK_GLASS.into(),
        conn: PeerConnArgs {
            base_path: base_path.clone(),
            json: true,
            ..PeerConnArgs::default()
        },
    })
    .await
    .unwrap();
    let bg_fv: serde_json::Value = serde_json::from_str(&bg_fence_s).unwrap();
    assert_eq!(bg_fv["group"], "friends");
    assert_eq!(bg_fv["group_epoch"], 2);
    assert_eq!(bg_fv["standalone_mode"], false);
    assert_eq!(bg_fv["fenced_peers"], serde_json::json!(["colo"]));

    let bg_all_s = call_peer(PeerCommand::BreakGlass {
        group: "friends".into(),
        fence_peer: None,
        all: true,
        confirm: CONFIRM_BREAK_GLASS.into(),
        conn: PeerConnArgs {
            base_path: base_path.clone(),
            json: true,
            ..PeerConnArgs::default()
        },
    })
    .await
    .unwrap();
    let bg_av: serde_json::Value = serde_json::from_str(&bg_all_s).unwrap();
    assert_eq!(bg_av["group_epoch"], 3);
    assert_eq!(bg_av["standalone_mode"], true);

    // Offline rebootstrap: wrong confirm fails, targeted group reset updates epoch & clears fence/standalone
    assert!(
        call_peer(PeerCommand::Rebootstrap {
            group: "friends".into(),
            from: "colo".into(),
            confirm: "nope".into(),
            epoch: Some(5),
            offline: true,
            conn: PeerConnArgs {
                base_path: base_path.clone(),
                ..PeerConnArgs::default()
            },
        })
        .await
        .is_err()
    );
    let rb_s = call_peer(PeerCommand::Rebootstrap {
        group: "friends".into(),
        from: "colo".into(),
        confirm: CONFIRM_REBOOTSTRAP.into(),
        epoch: Some(5),
        offline: true,
        conn: PeerConnArgs {
            base_path: base_path.clone(),
            json: true,
            ..PeerConnArgs::default()
        },
    })
    .await
    .unwrap();
    let rb_v: serde_json::Value = serde_json::from_str(&rb_s).unwrap();
    assert_eq!(rb_v["group"], "friends");
    assert_eq!(rb_v["from"], "colo");
    assert_eq!(rb_v["group_epoch"], 5);
    assert_eq!(rb_v["standalone_mode"], false);
    assert_eq!(rb_v["needs_rebootstrap"], false);
    assert_eq!(rb_v["fenced_peers"], serde_json::json!([]));
    assert_eq!(rb_v["cursors_reset"], 1);
    let reopened = PeerStateStore::open_existing(&base_path).unwrap();
    assert!(reopened.list_cursors_for_peer(colo_id).unwrap().is_empty());

    // Live `--admin-url` test against an in-process Admin UI HTTP listener
    let cfg_path = dir.path().join("config.toml");
    let ui_users_path = dir.path().join("ui-users.toml");
    fs::write(&cfg_path, "[groups.g]\n").unwrap();
    let ui_hash = bcrypt::hash("admin-pw", 4).unwrap();
    fs::write(
        &ui_users_path,
        format!("[[users]]\nusername = \"admin\"\npassword_hash = \"{ui_hash}\"\n"),
    )
    .unwrap();
    let compiled = CompiledAuth::from_file_doc(
        &AuthConfigFile::load(&cfg_path).unwrap(),
        &base_path,
        1024 * 1024,
    )
    .unwrap();
    let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
    let storage = Arc::new(
        StorageManager::open(
            StorageConfig {
                base_path: base_path.clone(),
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
    let ui_users = Arc::new(UiUsersStore::load(&ui_users_path).unwrap());
    let ui_handler = Arc::new(UiHandler::new(
        ui_users,
        Some(b"cli-peer-test-session-secret-32b"),
        Duration::from_secs(3600),
    ));
    let tl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = tl.local_addr().unwrap();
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
        .with_ui_router(ui_handler),
    );
    let srv_h = spawn_plain_tcp_listener_with_policy(
        tl,
        app,
        shut_rx,
        ListenerPolicy::ui_only(ListenerKind::UiHttp),
    );

    let live_s = call_peer(PeerCommand::Status {
        peer: None,
        conn: PeerConnArgs {
            admin_url: Some(format!("http://{ui_addr}")),
            admin_user: "admin".into(),
            admin_password: Some("admin-pw".into()),
            json: true,
            ..PeerConnArgs::default()
        },
    })
    .await
    .unwrap();
    let live_v: serde_json::Value = serde_json::from_str(&live_s).unwrap();
    assert_eq!(live_v["peer_enabled"], false);
    assert_eq!(live_v["peers"], serde_json::json!([]));

    let _ = shut_tx.send(true);
    let _ = srv_h.await;
    storage.shutdown().await;
}

fn seed_v1_peer_state(
    base_path: &std::path::Path,
    node_id: [u8; 16],
    cluster_epoch: u64,
    config_version: u64,
    config_sha256: [u8; 32],
) -> u64 {
    use crate::storage::peer_state::{ClusterMeta, PEER_STATE_FILENAME};
    use std::os::unix::fs::MetadataExt;

    let init_dev = fs::metadata(base_path).unwrap().dev();
    let db_path = base_path.join(PEER_STATE_FILENAME);
    let legacy_meta = ClusterMeta {
        node_id,
        cluster_epoch,
        standalone_mode: false,
        init_dev,
        config_version,
        config_updated_unix: 1_700_000_100,
        config_origin_node: node_id,
        config_sha256,
        config_synced_sha256: config_sha256,
        config_conflict: false,
        ui_users_version: 2,
        ui_users_updated_unix: 1_700_000_050,
        ui_users_origin_node: node_id,
        ui_users_sha256: [0x33; 32],
        ui_users_synced_sha256: [0x33; 32],
        ui_users_conflict: false,
    };

    let db = redb::Database::create(&db_path).unwrap();
    let mut wtxn = db.begin_write().unwrap();
    wtxn.set_durability(redb::Durability::Immediate);
    {
        let tbl_def: redb::TableDefinition<&str, &[u8]> =
            redb::TableDefinition::new("cluster_meta");
        let mut tbl = wtxn.open_table(tbl_def).unwrap();
        let bytes = serde_json::to_vec(&legacy_meta).unwrap();
        tbl.insert("cluster", bytes.as_slice()).unwrap();
    }
    {
        let cur_def: redb::TableDefinition<&[u8], &[u8]> =
            redb::TableDefinition::new("repo_cursors");
        let mut cur_tbl = wtxn.open_table(cur_def).unwrap();
        let cur_bytes = serde_json::to_vec(&PeerRepoCursor {
            peer_pulled_seq: 77,
            peer_acked_seq: 70,
            last_full_reconcile_unix: 1_700_000_000,
            last_sync_unix: 1_700_000_090,
            state: RepoSyncState::Synced,
        })
        .unwrap();
        cur_tbl
            .insert(b"photos\0laptop".as_slice(), cur_bytes.as_slice())
            .unwrap();
    }
    wtxn.commit().unwrap();
    init_dev
}

fn find_v1_backup(path: &std::path::Path) -> std::path::PathBuf {
    let parent = path.parent().unwrap();
    let prefix = format!("{}.v1-backup-", path.file_name().unwrap().to_str().unwrap());
    let mut matches: Vec<_> = fs::read_dir(parent)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect();
    matches.sort();
    matches
        .pop()
        .unwrap_or_else(|| panic!("missing .v1-backup-* for {}", path.display()))
}

#[test]
fn peer_cli_migrate_two_node_dry_run_apply_and_validate() {
    use crate::peer::config::{PeerSyncConfigMode, PeersConfig};
    use crate::storage::peer_state::{PEER_STATE_FILENAME, PEER_STATE_SCHEMA_VERSION};

    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home");
    let colo_dir = dir.path().join("colo");
    let home_base = home_dir.join("pool");
    let colo_base = colo_dir.join("pool");
    fs::create_dir_all(&home_base).unwrap();
    fs::create_dir_all(&colo_base).unwrap();

    let home_pin = "1111111111111111111111111111111111111111111111111111111111111111";
    let colo_pin = "2222222222222222222222222222222222222222222222222222222222222222";
    let home_node_id = [0xA1; 16];
    let colo_node_id = [0xB2; 16];

    // Intentionally different comments & key ordering across the two v1 config.toml files.
    let home_cfg_v1 = r#"# home node v1 config
[meta]
origin_node = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
updated_unix = 1700000100
version = 4

[default]
replicate = true
pack_target_size = "1GiB"
backend = "local"

[groups.scratch]
replicate = false

[groups.photos]
replicate = true

[groups.offsite]
backend = "s3"
s3_endpoint = "https://s3.example.internal"
s3_bucket = "bkt"
s3_access_key = "ak"
s3_secret_key = "sk"
"#;
    let colo_cfg_v1 = r#"# colo node v1 config
[default]
backend = "local"
pack_target_size = "1GiB"
replicate = true

[groups.offsite]
s3_secret_key = "sk"
s3_access_key = "ak"
s3_bucket = "bkt"
s3_endpoint = "https://s3.example.internal"
backend = "s3"

[groups.photos]
replicate = true

[groups.scratch]
replicate = false

[meta]
version = 4
updated_unix = 1700000100
origin_node = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
"#;

    let home_cfg_path = home_dir.join("config.toml");
    let colo_cfg_path = colo_dir.join("config.toml");
    let home_sys_path = home_dir.join("megarest.sysconfig");
    let colo_sys_path = colo_dir.join("megarest.sysconfig");
    let home_peers_out = home_dir.join("peers.toml");
    let colo_peers_out = colo_dir.join("peers.toml");
    fs::write(&home_cfg_path, home_cfg_v1).unwrap();
    fs::write(&colo_cfg_path, colo_cfg_v1).unwrap();

    let home_sys_v1 = format!(
        "MEGAREST_BASE_PATH=\"{}\"\nMEGAREST_AUTH_CONFIG_FILE=\"{}\"\nMEGAREST_PEER_ENDPOINT=\"colo.example:18443\"\nMEGAREST_PEER_CERT_SHA256=\"{}\"\n",
        home_base.display(),
        home_cfg_path.display(),
        colo_pin.to_ascii_uppercase(),
    );
    let colo_sys_v1 = format!(
        "MEGAREST_BASE_PATH=\"{}\"\nMEGAREST_AUTH_CONFIG_FILE=\"{}\"\nMEGAREST_PEER_CERT_SHA256=\"{}\"\n",
        colo_base.display(),
        colo_cfg_path.display(),
        home_pin,
    );
    fs::write(&home_sys_path, &home_sys_v1).unwrap();
    fs::write(&colo_sys_path, &colo_sys_v1).unwrap();

    let home_dev = seed_v1_peer_state(&home_base, home_node_id, 3, 4, [0x44; 32]);
    let colo_dev = seed_v1_peer_state(&colo_base, colo_node_id, 3, 4, [0x44; 32]);
    let home_state_path = home_base.join(PEER_STATE_FILENAME);
    let colo_state_path = colo_base.join(PEER_STATE_FILENAME);
    let home_state_bytes_before = fs::read(&home_state_path).unwrap();
    let colo_state_bytes_before = fs::read(&colo_state_path).unwrap();

    // 1. Missing --local-group-owner fails cleanly listing `scratch`, modifying nothing.
    let missing_err = run_peer_with_io(
        PeerArgs {
            command: PeerCommand::Migrate {
                node_name: "home".into(),
                peer_name: "colo".into(),
                sysconfig: home_sys_path.clone(),
                config_file: None,
                peers_out: home_peers_out.clone(),
                base_path: None,
                peer_cert_sha256: None,
                peer_endpoint: None,
                profile_name: "pair".into(),
                local_group_owners: vec![],
                force: false,
                dry_run: true,
                apply: false,
            },
        },
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(
        format!("{missing_err:#}").contains("scratch"),
        "expected missing local-only group name in error: {missing_err:#}"
    );
    assert!(!home_peers_out.exists());

    // 2. --dry-run succeeds and makes ZERO writes to peers.toml, config.toml, sysconfig, or .peer-state.redb.
    let mut dry_out = Vec::new();
    run_peer_with_io(
        PeerArgs {
            command: PeerCommand::Migrate {
                node_name: "home".into(),
                peer_name: "colo".into(),
                sysconfig: home_sys_path.clone(),
                config_file: None,
                peers_out: home_peers_out.clone(),
                base_path: None,
                peer_cert_sha256: None,
                peer_endpoint: None,
                profile_name: "pair".into(),
                local_group_owners: vec!["scratch=home".into()],
                force: false,
                dry_run: true,
                apply: false,
            },
        },
        &mut dry_out,
    )
    .unwrap();
    let dry_txt = String::from_utf8(dry_out).unwrap();
    assert!(dry_txt.contains("DRY RUN"));
    assert!(dry_txt.contains("node_name = \"home\""));
    assert!(dry_txt.contains("replication_profile = \"pair\""));
    assert!(!home_peers_out.exists());
    assert_eq!(fs::read_to_string(&home_cfg_path).unwrap(), home_cfg_v1);
    assert_eq!(fs::read_to_string(&home_sys_path).unwrap(), home_sys_v1);
    assert_eq!(fs::read(&home_state_path).unwrap(), home_state_bytes_before);

    // 3. --apply on both simulated nodes (home and colo).
    for (self_name, remote_name, sys_p, peers_p) in [
        ("home", "colo", &home_sys_path, &home_peers_out),
        ("colo", "home", &colo_sys_path, &colo_peers_out),
    ] {
        let mut apply_out = Vec::new();
        run_peer_with_io(
            PeerArgs {
                command: PeerCommand::Migrate {
                    node_name: self_name.into(),
                    peer_name: remote_name.into(),
                    sysconfig: sys_p.clone(),
                    config_file: None,
                    peers_out: peers_p.clone(),
                    base_path: None,
                    peer_cert_sha256: None,
                    peer_endpoint: None,
                    profile_name: "pair".into(),
                    local_group_owners: vec!["scratch=home".into()],
                    force: false,
                    dry_run: false,
                    apply: true,
                },
            },
            &mut apply_out,
        )
        .unwrap();
    }

    // Refuse to overwrite existing peers.toml without --force.
    assert!(
        run_peer_with_io(
            PeerArgs {
                command: PeerCommand::Migrate {
                    node_name: "home".into(),
                    peer_name: "colo".into(),
                    sysconfig: home_sys_path.clone(),
                    config_file: None,
                    peers_out: home_peers_out.clone(),
                    base_path: None,
                    peer_cert_sha256: None,
                    peer_endpoint: None,
                    profile_name: "pair".into(),
                    local_group_owners: vec!["scratch=home".into()],
                    force: false,
                    dry_run: false,
                    apply: true,
                },
            },
            &mut Vec::new(),
        )
        .is_err()
    );

    // Verify peers.toml mode 0640 and parsed content.
    assert_eq!(fs::metadata(&home_peers_out).unwrap().permissions().mode() & 0o777, 0o640);
    assert_eq!(fs::metadata(&colo_peers_out).unwrap().permissions().mode() & 0o777, 0o640);
    let hp = PeersConfig::load_from_file(&home_peers_out).unwrap();
    assert_eq!(hp.node_name, "home");
    assert_eq!(hp.peers[0].name, "colo");
    assert_eq!(hp.peers[0].cert_sha256_hex, colo_pin);
    assert_eq!(hp.peers[0].endpoint.as_deref(), Some("colo.example:18443"));
    assert_eq!(hp.peers[0].sync_config, PeerSyncConfigMode::Bidirectional);

    let cp = PeersConfig::load_from_file(&colo_peers_out).unwrap();
    assert_eq!(cp.node_name, "colo");
    assert_eq!(cp.peers[0].name, "home");
    assert_eq!(cp.peers[0].cert_sha256_hex, home_pin);
    assert_eq!(cp.peers[0].endpoint, None);
    assert_eq!(cp.peers[0].sync_config, PeerSyncConfigMode::Bidirectional);

    // Verify rewritten config.toml is BYTE-IDENTICAL across both nodes.
    let home_cfg_v2 = fs::read_to_string(&home_cfg_path).unwrap();
    let colo_cfg_v2 = fs::read_to_string(&colo_cfg_path).unwrap();
    assert_eq!(home_cfg_v2, colo_cfg_v2);
    let cfg_sha: [u8; 32] = Sha256::digest(home_cfg_v2.as_bytes()).into();
    let parsed_v2 = AuthConfigFile::parse(&home_cfg_v2).unwrap();
    assert_eq!(
        parsed_v2.replication_profiles["pair"].active,
        vec!["colo".to_string(), "home".to_string()]
    );
    assert_eq!(
        parsed_v2.default.as_ref().unwrap().replication_profile.as_deref(),
        Some("pair")
    );
    assert_eq!(
        parsed_v2.groups["scratch"].active.as_deref(),
        Some(&["home".to_string()][..])
    );
    assert!(parsed_v2.groups["offsite"].replication_profile.is_none());
    assert!(parsed_v2.groups["offsite"].active.is_none());
    assert_eq!(parsed_v2.meta.as_ref().unwrap().version, 5);
    assert_eq!(parsed_v2.meta.as_ref().unwrap().updated_unix, 1_700_000_100);
    assert_eq!(
        parsed_v2.meta.as_ref().unwrap().origin_node.as_deref(),
        Some("00000000000000000000000000000000")
    );

    // Verify *.v1-backup-* files match the original v1 contents.
    assert_eq!(fs::read_to_string(find_v1_backup(&home_cfg_path)).unwrap(), home_cfg_v1);
    assert_eq!(fs::read_to_string(find_v1_backup(&colo_cfg_path)).unwrap(), colo_cfg_v1);
    assert_eq!(fs::read_to_string(find_v1_backup(&home_sys_path)).unwrap(), home_sys_v1);
    assert_eq!(fs::read_to_string(find_v1_backup(&colo_sys_path)).unwrap(), colo_sys_v1);
    assert_eq!(fs::read(find_v1_backup(&home_state_path)).unwrap(), home_state_bytes_before);
    assert_eq!(fs::read(find_v1_backup(&colo_state_path)).unwrap(), colo_state_bytes_before);

    // Verify sysconfig comments out legacy keys and sets MEGAREST_PEERS_FILE.
    let home_sys_v2 = fs::read_to_string(&home_sys_path).unwrap();
    assert!(home_sys_v2.contains(&format!("MEGAREST_PEERS_FILE=\"{}\"", home_peers_out.display())));
    assert!(home_sys_v2.contains(&format!("# MEGAREST_PEER_ENDPOINT=\"colo.example:18443\"  # migrated to {}", home_peers_out.display())));
    assert!(home_sys_v2.contains("# MEGAREST_PEER_CERT_SHA256="));

    let colo_sys_v2 = fs::read_to_string(&colo_sys_path).unwrap();
    assert!(colo_sys_v2.contains(&format!("MEGAREST_PEERS_FILE=\"{}\"", colo_peers_out.display())));
    assert!(colo_sys_v2.contains("# MEGAREST_PEER_CERT_SHA256="));

    // Verify .peer-state.redb migrated v1 -> v2 on both nodes.
    for (base, expected_id, expected_dev) in [
        (&home_base, home_node_id, home_dev),
        (&colo_base, colo_node_id, colo_dev),
    ] {
        let st = PeerStateStore::open_existing(base).unwrap();
        let nm = st.node_meta();
        assert_eq!(nm.schema_version, PEER_STATE_SCHEMA_VERSION);
        assert_eq!(nm.node_id, expected_id);
        assert_eq!(nm.init_dev, expected_dev);
        assert_eq!(nm.config_version, 5);
        assert_eq!(nm.config_sha256, cfg_sha);
        assert!(!nm.config_conflict);
        let photos_ep = st.get_group_epoch("photos").unwrap().unwrap();
        assert_eq!(photos_ep.group_epoch, 3);
        assert!(!photos_ep.standalone_mode);
        assert!(st.get_group_epoch("scratch").unwrap().is_none());
        assert!(st.list_cursors().unwrap().is_empty());
        assert!(st.list_all_peer_cursors().unwrap().is_empty());
    }

    // Verify `megarest peer validate` succeeds on both migrated nodes.
    for (peers_p, cfg_p, base_p) in [
        (&home_peers_out, &home_cfg_path, &home_base),
        (&colo_peers_out, &colo_cfg_path, &colo_base),
    ] {
        let mut val_out = Vec::new();
        run_peer_with_io(
            PeerArgs {
                command: PeerCommand::Validate {
                    peers_file: peers_p.clone(),
                    config_file: Some(cfg_p.clone()),
                    base_path: base_p.clone(),
                    json: true,
                },
            },
            &mut val_out,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&val_out).unwrap();
        assert_eq!(v["ok"], true);
    }
}
