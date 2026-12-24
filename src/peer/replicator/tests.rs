//! Multi-peer `megarest-peer-v2` integration tests (N-node `ClusterNode` harness).

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthCompileDefaults, AuthConfigFile, AuthStore, CompiledAuth, GroupLocalRole, RequiredPerm};
use crate::config::{PeerConfig, StorageConfig};
use crate::config_store::{ConfigStore, ConfigStoreError, ConfigTarget, ConfigValidator, sha256_bytes};
use crate::peer::{
    PeerKeyAlg, PeerRpcHandler, PeerTransport, PeersConfig, generate_self_signed_peer_cert,
    write_peer_cert_files,
};
use crate::peer::wire::{
    ConfigPushRequest, PeerLockPutRequest, PeerLockPutResponse, PeerOp, PrepareMutationRequest,
    PrepareMutationResponse, PrepareMutationStatus, WireTxMutation, read_typed_frame,
    write_frame_header,
};
use crate::reload::Reloader;
use crate::storage::multi_repo::StorageManager;
use crate::storage::pack_format::NEEDLE_HEADER_LEN_V2;
use crate::storage::peer_state::{PeerStateStore, TxJournalEntry, TxMutation, TxRole, TxState};
use crate::storage::redb_index::{SeqEntryOp, WriteSource};
use crate::storage::{
    CompactOptions, ObjectId, ObjectKind, ObjectRepo, unix_now_secs,
};
use crate::ui::users::{UiUserFileEntry, UiUsersStore, UiUsersTable};

use super::{PeerReplicationEngine, SyncOpError, TokenBucket, rpc_config_push};

struct NodeCert {
    dir: TempDir,
    sha_hex: String,
}

fn make_cert(cn: &str) -> NodeCert {
    let dir = TempDir::new().unwrap();
    let cert = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, cn, 365).unwrap();
    write_peer_cert_files(dir.path(), &cert, true).unwrap();
    NodeCert {
        dir,
        sha_hex: cert.sha256_hex,
    }
}

fn bind_udp() -> (UdpSocket, String) {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let addr = udp.local_addr().unwrap().to_string();
    (udp, addr)
}

struct ClusterNode {
    storage: Arc<StorageManager>,
    peer_state: Arc<PeerStateStore>,
    auth: Arc<AuthStore>,
    ui_users: Arc<UiUsersStore>,
    config_store: Arc<ConfigStore>,
    reloader: Arc<Reloader>,
    repl: Arc<PeerReplicationEngine>,
    transport: Arc<PeerTransport>,
    cfg_path: PathBuf,
    root_dir: TempDir,
    cert_dir: PathBuf,
}

impl ClusterNode {
    #[allow(clippy::too_many_arguments)]
    async fn start(
        node_name: &str,
        peers_toml: &str,
        write_cfg_toml: Option<&str>,
        write_ui_users_toml: Option<&str>,
        bind_udp_sock: Option<UdpSocket>,
        cert_dir: PathBuf,
        existing_root: Option<TempDir>,
    ) -> Self {
        Self::start_with_opts(
            node_name,
            peers_toml,
            write_cfg_toml,
            write_ui_users_toml,
            0,
            Duration::from_secs(5),
            crate::config::DEFAULT_TOMBSTONE_MAX_ENTRIES,
            bind_udp_sock,
            cert_dir,
            existing_root,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_opts(
        node_name: &str,
        peers_toml: &str,
        write_cfg_toml: Option<&str>,
        write_ui_users_toml: Option<&str>,
        min_free_bytes: u64,
        sync_timeout: Duration,
        tombstone_max_entries: usize,
        bind_udp_sock: Option<UdpSocket>,
        cert_dir: PathBuf,
        existing_root: Option<TempDir>,
    ) -> Self {
        let root_dir = existing_root.unwrap_or_else(|| TempDir::new().unwrap());
        let data_dir = root_dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = root_dir.path().join("config.toml");
        let ui_users_path = root_dir.path().join("ui-users.toml");
        if let Some(toml_text) = write_cfg_toml {
            std::fs::write(&cfg_path, toml_text).unwrap();
        }
        if let Some(ui_text) = write_ui_users_toml {
            std::fs::write(&ui_users_path, ui_text).unwrap();
        }

        let peer_state = if data_dir.join(".peer-state.redb").is_file() {
            Arc::new(PeerStateStore::open_existing(&data_dir).unwrap())
        } else {
            Arc::new(PeerStateStore::init_on_base_path(&data_dir).unwrap())
        };

        let peers_cfg = PeersConfig::from_toml_str(peers_toml).unwrap();
        assert_eq!(peers_cfg.node_name, node_name);
        let peers_handle = Arc::new(ArcSwap::from_pointee(Some(peers_cfg.clone())));

        let validator = ConfigValidator::new(data_dir.clone(), 1024 * 1024, None)
            .with_peers_config(Some(node_name.to_string()), Arc::clone(&peers_handle));
        let config_store = ConfigStore::local_with_peer(
            cfg_path.clone(),
            ui_users_path.clone(),
            Arc::clone(&peer_state),
            validator,
        );
        let cfg_snap = config_store.load(ConfigTarget::Config).await.unwrap();
        let ui_snap_opt = match config_store.load(ConfigTarget::UiUsers).await {
            Ok(s) => Some(s),
            Err(ConfigStoreError::NotFound(_)) => None,
            Err(e) => panic!("unexpected load ui-users error: {e}"),
        };
        config_store
            .sync_startup_peer_meta(ConfigTarget::Config, Some(&cfg_snap))
            .unwrap();
        config_store
            .sync_startup_peer_meta(ConfigTarget::UiUsers, ui_snap_opt.as_ref())
            .unwrap();

        let doc = AuthConfigFile::parse(&cfg_snap.raw_toml).unwrap();
        let compiled = CompiledAuth::from_file_doc_with_local_node(
            &doc,
            &data_dir,
            1024 * 1024,
            AuthCompileDefaults::default(),
            Some(node_name),
            Some(&peers_cfg),
        )
        .unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        let ui_table = match &ui_snap_opt {
            Some(s) => UiUsersTable::parse(&s.raw_toml).unwrap(),
            None => UiUsersTable::default(),
        };
        let ui_users = Arc::new(UiUsersStore::new(ui_table));

        let storage_cfg = StorageConfig {
            base_path: data_dir,
            pack_target_size: 1024 * 1024,
            group_commit_window: Duration::ZERO,
            min_free_bytes,
            tombstone_max_entries,
            ..StorageConfig::default()
        };
        let cancel = CancellationToken::new();
        let storage = Arc::new(StorageManager::open(storage_cfg, cancel.clone()).unwrap());
        storage.sync_groups(&auth.snapshot(), false).await.unwrap();

        let udp_vec = match bind_udp_sock {
            Some(u) => {
                u.set_nonblocking(true).unwrap();
                vec![u]
            }
            None => Vec::new(),
        };

        let peer_cfg = PeerConfig {
            enabled: true,
            peers_file: None,
            listen_quic: Vec::new(),
            tls_cert_file: Some(cert_dir.join("peer.crt")),
            tls_key_file: Some(cert_dir.join("peer.key")),
            concurrency: 4,
            max_bandwidth_bytes_per_sec: 0,
            sync_timeout,
            reconcile_interval: Duration::ZERO,
            two_pc_lease: Duration::from_secs(10),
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
                        Ok(s) => Ok(format!("loaded {} UI users", u.reload_from_str(&s.raw_toml)?)),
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

        let free_storage = Arc::clone(&storage);
        let free_fn = Arc::new(move || free_storage.cached_free_bytes());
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
            udp_vec,
            free_fn,
            group_hellos_fn,
            Arc::clone(&repl) as Arc<dyn PeerRpcHandler>,
            cancel.child_token(),
        )
        .await
        .unwrap();
        repl.attach_transport(&transport);
        repl.spawn_background_tasks().await;

        Self {
            storage,
            peer_state,
            auth,
            ui_users,
            config_store,
            reloader,
            repl,
            transport,
            cfg_path,
            root_dir,
            cert_dir,
        }
    }

    async fn stop_preserve_disk(self) -> (TempDir, PathBuf) {
        let Self {
            storage,
            peer_state,
            auth,
            ui_users,
            config_store,
            reloader,
            repl,
            transport,
            root_dir,
            cert_dir,
            ..
        } = self;
        repl.cancel();
        transport.shutdown().await;
        repl.shutdown().await;
        storage.shutdown().await;
        drop(reloader);
        drop(config_store);
        drop(repl);
        drop(transport);
        drop(auth);
        drop(ui_users);
        drop(storage);
        drop(peer_state);
        (root_dir, cert_dir)
    }

    async fn shutdown(self) {
        let _ = self.stop_preserve_disk().await;
    }

    fn node_id(&self) -> [u8; 16] {
        self.peer_state.node_meta().node_id
    }

    async fn put_local_blob(&self, rk: &ObjectRepo, kind: ObjectKind, data: &[u8]) -> (ObjectId, [u8; 32]) {
        let dig: [u8; 32] = Sha256::digest(data).into();
        let id = if kind == ObjectKind::Config {
            ObjectId::config()
        } else {
            ObjectId::with_digest(kind, dig).unwrap()
        };
        let g = self.storage.local().open_repo(rk, 1024 * 1024).await.unwrap();
        g.put_blob_bytes(id, data).await.unwrap();
        g.flush().await.unwrap();
        let max_seq = g.max_seq().unwrap_or(0);
        drop(g);
        self.repl.notify_local_write(rk, max_seq);
        (id, dig)
    }

    async fn has_blob(&self, rk: &ObjectRepo, id: &ObjectId) -> bool {
        let Ok(g) = self.storage.local().open_repo(rk, 1024 * 1024).await else {
            return false;
        };
        g.head_blob(id).is_ok()
    }

    async fn get_blob(&self, rk: &ObjectRepo, id: &ObjectId) -> Option<Bytes> {
        let g = self.storage.local().open_repo(rk, 1024 * 1024).await.ok()?;
        let sz = g.head_blob(id).ok()?;
        g.read_blob_range(id, 0, sz).await.ok()
    }
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting after {timeout:?}");
}

fn two_node_cfg_toml(quota_friends: Option<&str>) -> String {
    let pass_hash = bcrypt::hash("secret123", 4).unwrap();
    let quota_line = quota_friends
        .map(|q| format!("quota = \"{q}\"\n"))
        .unwrap_or_default();
    format!(
        r#"
[replication_profiles.pair]
active = ["home", "colo"]

[default]
replication_profile = "pair"

[groups.friends]
backend = "local"
{quota_line}
[[groups.friends.users]]
name = "alice"
password_hash = "{pass_hash}"
can_delete = true
can_delete_repo = true

[groups.localonly]
backend = "local"
active = ["home"]

[[groups.localonly.users]]
name = "alice"
password_hash = "{pass_hash}"
can_delete = true
can_delete_repo = true
"#
    )
}

fn peer_block(name: &str, cert_hex: &str, endpoint: Option<&str>, sync_config: &str, extra: &str) -> String {
    let ep = endpoint
        .map(|e| format!("endpoint = \"{e}\"\n"))
        .unwrap_or_default();
    format!(
        "[[peers]]\nname = \"{name}\"\ncert_sha256 = \"{cert_hex}\"\n{ep}sync_config = \"{sync_config}\"\n{extra}\n"
    )
}

// -----------------------------------------------------------------------------
// 1. 3-node tiered fleet (home active, colo active, nas passive, unhosted S3)
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_node_tiered_fleet_and_unhosted_s3_without_secret_file() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let missing_secret = "/nonexistent/megarest-test/s3-secret.key";
    let cfg = format!(
        r#"
[groups.shared]
backend = "local"
active = ["home", "colo"]
passive = ["nas"]
[[groups.shared.users]]
name = "u"
password_hash = "{pass_hash}"

[groups.homeonly]
backend = "local"
active = ["home"]
[[groups.homeonly.users]]
name = "u"
password_hash = "{pass_hash}"

[groups.clouds3]
backend = "s3"
active = ["home"]
s3_endpoint = "http://127.0.0.1:9000"
s3_bucket = "bkt"
s3_access_key = "ak"
s3_secret_key_file = "{missing_secret}"
"#
    );

    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let c_nas = make_cert("nas");
    let (udp_colo, addr_colo) = bind_udp();
    let (udp_nas, addr_nas) = bind_udp();

    let peers_home = format!(
        "node_name = \"home\"\n\n{}{}",
        peer_block("colo", &c_colo.sha_hex, Some(&addr_colo), "bidirectional", ""),
        peer_block("nas", &c_nas.sha_hex, Some(&addr_nas), "push", "")
    );
    let peers_colo = format!(
        "node_name = \"colo\"\n\n{}{}",
        peer_block("home", &c_home.sha_hex, None, "bidirectional", ""),
        peer_block("nas", &c_nas.sha_hex, Some(&addr_nas), "push", "")
    );
    let peers_nas = format!(
        "node_name = \"nas\"\n\n{}{}",
        peer_block("home", &c_home.sha_hex, None, "pull", ""),
        peer_block("colo", &c_colo.sha_hex, None, "pull", "")
    );

    // Note: colo & nas validate config.toml cleanly even though missing_secret doesn't exist!
    // Write a temp secret only for home's clouds3 group.
    let s3_dir = TempDir::new().unwrap();
    let s3_sec = s3_dir.path().join("s3.secret");
    std::fs::write(&s3_sec, "supersecret").unwrap();
    let cfg_home = cfg.replace(missing_secret, s3_sec.to_str().unwrap());

    let nas = ClusterNode::start("nas", &peers_nas, Some(&cfg), None, Some(udp_nas), c_nas.dir.path().to_path_buf(), None).await;
    let colo = ClusterNode::start("colo", &peers_colo, Some(&cfg), None, Some(udp_colo), c_colo.dir.path().to_path_buf(), None).await;
    let home = ClusterNode::start("home", &peers_home, Some(&cfg_home), None, None, c_home.dir.path().to_path_buf(), None).await;

    assert_eq!(home.auth.snapshot().groups["shared"].local_role, GroupLocalRole::Active);
    assert_eq!(colo.auth.snapshot().groups["shared"].local_role, GroupLocalRole::Active);
    assert_eq!(nas.auth.snapshot().groups["shared"].local_role, GroupLocalRole::Passive);
    assert_eq!(colo.auth.snapshot().groups["homeonly"].local_role, GroupLocalRole::NotHosted);
    assert_eq!(nas.auth.snapshot().groups["homeonly"].local_role, GroupLocalRole::NotHosted);
    assert_eq!(colo.auth.snapshot().groups["clouds3"].local_role, GroupLocalRole::NotHosted);
    assert!(nas.config_store.is_read_only());
    assert!(!colo.config_store.is_read_only());

    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();
    home.transport.wait_connected("nas", Duration::from_secs(5)).await.unwrap();
    colo.transport.wait_connected("nas", Duration::from_secs(5)).await.unwrap();

    let rk = ObjectRepo { group: "shared".into(), repo: "r1".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();
    let (d1, _) = home.put_local_blob(&rk, ObjectKind::Data, b"tiered-blob-1").await;

    wait_until(Duration::from_secs(5), || async {
        colo.has_blob(&rk, &d1).await && nas.has_blob(&rk, &d1).await
    }).await;

    // Local-only group stays strictly absent on colo and nas.
    let solo = ObjectRepo { group: "homeonly".into(), repo: "s1".into() };
    home.storage.local().create_repo(&solo, 1024 * 1024).await.unwrap();
    let (ds, _) = home.put_local_blob(&solo, ObjectKind::Data, b"solo-only").await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(home.has_blob(&solo, &ds).await);
    assert!(!colo.has_blob(&solo, &ds).await);
    assert!(!nas.has_blob(&solo, &ds).await);

    home.shutdown().await;
    colo.shutdown().await;
    nas.shutdown().await;
}

// -----------------------------------------------------------------------------
// 2. Relay forwarding (home -> colo -> nas, NO direct home-nas link)
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_forwarding_puts_and_deletes_via_colo_without_direct_link() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let cfg = format!(
        r#"
[groups.relay]
backend = "local"
active = ["home", "colo"]
passive = ["nas"]
[[groups.relay.users]]
name = "u"
password_hash = "{pass_hash}"
can_delete = true
"#
    );

    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let c_nas = make_cert("nas");
    let (udp_colo, addr_colo) = bind_udp();

    // home <-> colo <-> nas (NO direct home <-> nas link!)
    let peers_home = format!(
        "node_name = \"home\"\n\n{}",
        peer_block("colo", &c_colo.sha_hex, Some(&addr_colo), "bidirectional", "")
    );
    let peers_colo = format!(
        "node_name = \"colo\"\n\n{}{}",
        peer_block("home", &c_home.sha_hex, None, "bidirectional", ""),
        peer_block("nas", &c_nas.sha_hex, None, "push", "")
    );
    let peers_nas = format!(
        "node_name = \"nas\"\n\n{}",
        peer_block("colo", &c_colo.sha_hex, Some(&addr_colo), "pull", "")
    );

    let colo = ClusterNode::start("colo", &peers_colo, Some(&cfg), None, Some(udp_colo), c_colo.dir.path().to_path_buf(), None).await;
    let home = ClusterNode::start("home", &peers_home, Some(&cfg), None, None, c_home.dir.path().to_path_buf(), None).await;
    let nas = ClusterNode::start("nas", &peers_nas, Some(&cfg), None, None, c_nas.dir.path().to_path_buf(), None).await;

    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();
    nas.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();
    assert!(!home.transport.is_connected("nas"));

    let rk = ObjectRepo { group: "relay".into(), repo: "r1".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();
    let (d1, _) = home.put_local_blob(&rk, ObjectKind::Data, b"relayed-put-payload").await;

    wait_until(Duration::from_secs(5), || async {
        colo.has_blob(&rk, &d1).await && nas.has_blob(&rk, &d1).await
    }).await;

    // Echo suppression: colo excludes home's own blob when queried by home, but includes it for nas!
    {
        let gc = colo.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        let (_, _, for_home, _) = gc.list_seq_since_for_peer(Some(home.node_id()), 0, 100).unwrap();
        assert!(!for_home.iter().any(|e| e.sha256 == d1.id));
        let (_, _, for_nas, _) = gc.list_seq_since_for_peer(Some(nas.node_id()), 0, 100).unwrap();
        assert!(for_nas.iter().any(|e| e.op == SeqEntryOp::Put && e.sha256 == d1.id));
    }

    // Delete on home -> 2PC commits on colo with source=home -> relayed via SeqEntry::Delete to nas!
    home.repl.sync_delete_blob(&rk, d1).await.unwrap();
    wait_until(Duration::from_secs(5), || async {
        !home.has_blob(&rk, &d1).await && !colo.has_blob(&rk, &d1).await && !nas.has_blob(&rk, &d1).await
    }).await;

    home.shutdown().await;
    colo.shutdown().await;
    nas.shutdown().await;
}

// -----------------------------------------------------------------------------
// 3. Federated friend peering (sync_config = "none", remapped groups, RBAC)
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federated_friend_peering_remapped_groups_and_rpc_authorization() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let cfg_colo = format!(
        r#"
[groups.photos]
backend = "local"
active = ["colo"]
[[groups.photos.users]]
name = "u"
password_hash = "{pass_hash}"

[groups.secret]
backend = "local"
active = ["colo"]
[[groups.secret.users]]
name = "u"
password_hash = "{pass_hash}"
"#
    );
    let cfg_bob = format!(
        r#"
[groups.from-paul-photos]
backend = "local"
active = ["bob"]
[[groups.from-paul-photos.users]]
name = "bob"
password_hash = "{pass_hash}"
"#
    );

    let c_colo = make_cert("colo");
    let c_bob = make_cert("bob");
    let (udp_colo, addr_colo) = bind_udp();

    let peers_colo = format!(
        r#"
node_name = "colo"

[[peers]]
name = "bob"
cert_sha256 = "{}"
sync_config = "none"

[[peers.groups]]
local = "photos"
remote = "from-paul-photos"
role = "passive_target"
"#,
        c_bob.sha_hex
    );
    let peers_bob = format!(
        r#"
node_name = "bob"

[[peers]]
name = "colo"
cert_sha256 = "{}"
endpoint = "{addr_colo}"
sync_config = "none"

[[peers.groups]]
local = "from-paul-photos"
remote = "from-paul-photos"
role = "passive_source"
"#,
        c_colo.sha_hex
    );

    let colo = ClusterNode::start("colo", &peers_colo, Some(&cfg_colo), None, Some(udp_colo), c_colo.dir.path().to_path_buf(), None).await;
    let bob = ClusterNode::start("bob", &peers_bob, Some(&cfg_bob), None, None, c_bob.dir.path().to_path_buf(), None).await;

    colo.transport.wait_connected("bob", Duration::from_secs(5)).await.unwrap();
    bob.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();

    // Paul writes to local "photos"; Bob pulls into local "from-paul-photos"!
    let rk_colo = ObjectRepo { group: "photos".into(), repo: "album".into() };
    let rk_bob = ObjectRepo { group: "from-paul-photos".into(), repo: "album".into() };
    colo.storage.local().create_repo(&rk_colo, 1024 * 1024).await.unwrap();
    let (d1, _) = colo.put_local_blob(&rk_colo, ObjectKind::Data, b"paul-vacation-photo").await;

    wait_until(Duration::from_secs(5), || async {
        bob.has_blob(&rk_bob, &d1).await
    }).await;

    // 1. Bob's ConfigPush must be rejected with config_sync_forbidden.
    let bad_toml = "[default]\n".to_string();
    let push_resp = rpc_config_push(
        &bob.transport,
        "colo",
        &ConfigPushRequest {
            target: "config".to_string(),
            version: 99,
            updated_unix: unix_now_secs(),
            origin_node: bob.node_id(),
            sender_node_id: bob.node_id(),
            prev_sha256: [0; 32],
            base_sha256: [0; 32],
            recent_sha256s: Vec::new(),
            payload_sha256: sha256_bytes(bad_toml.as_bytes()),
            payload_toml: bad_toml,
        },
    )
    .await
    .unwrap();
    assert!(!push_resp.ok);
    assert_eq!(push_resp.code.as_deref(), Some("config_sync_forbidden"));

    // 2. Bob's PrepareMutation on mapped group must be rejected with forbidden_role.
    let (mut s, mut r) = bob.transport.open_bi("colo").await.unwrap();
    write_frame_header(
        &mut s,
        PeerOp::PrepareMutation,
        &PrepareMutationRequest {
            tx_id: [0xaa; 16],
            group: "from-paul-photos".to_string(),
            repo: "album".to_string(),
            group_epoch: 1,
            expected_peer_max_seq: 10,
            lease_ms: 5000,
            mutation: WireTxMutation::SoftDeleteRepo,
        },
    )
    .await
    .unwrap();
    s.finish().unwrap();
    let prep_resp: PrepareMutationResponse = read_typed_frame(&mut r, PeerOp::PrepareMutation).await.unwrap();
    assert!(!prep_resp.ok);
    assert_eq!(prep_resp.status, PrepareMutationStatus::Error);
    assert!(prep_resp.message.unwrap_or_default().contains("forbidden_role"));

    // 3. Bob's PeerLockPut on mapped group must be rejected with forbidden_role.
    let (mut s, mut r) = bob.transport.open_bi("colo").await.unwrap();
    let lock_bytes = b"bob-evil-lock";
    let lock_sha = hex::encode(Sha256::digest(lock_bytes));
    write_frame_header(
        &mut s,
        PeerOp::PeerLockPut,
        &PeerLockPutRequest {
            group: "from-paul-photos".to_string(),
            repo: "album".to_string(),
            sha256_hex: lock_sha,
            payload_len: lock_bytes.len() as u64,
        },
    )
    .await
    .unwrap();
    s.write_all(lock_bytes).await.unwrap();
    s.finish().unwrap();
    let lock_resp: PeerLockPutResponse = read_typed_frame(&mut r, PeerOp::PeerLockPut).await.unwrap();
    assert!(!lock_resp.ok);
    assert!(lock_resp.error.unwrap_or_default().contains("forbidden_role"));

    // 4. Bob's PrepareMutation on unmapped group "secret" must be rejected with forbidden_group.
    let (mut s, mut r) = bob.transport.open_bi("colo").await.unwrap();
    write_frame_header(
        &mut s,
        PeerOp::PrepareMutation,
        &PrepareMutationRequest {
            tx_id: [0xbb; 16],
            group: "secret".to_string(),
            repo: "album".to_string(),
            group_epoch: 1,
            expected_peer_max_seq: 10,
            lease_ms: 5000,
            mutation: WireTxMutation::CreateRepo,
        },
    )
    .await
    .unwrap();
    s.finish().unwrap();
    let sec_resp: PrepareMutationResponse = read_typed_frame(&mut r, PeerOp::PrepareMutation).await.unwrap();
    assert!(!sec_resp.ok);
    assert!(sec_resp.message.unwrap_or_default().contains("forbidden_group"));

    bob.shutdown().await;
    colo.shutdown().await;
}

// -----------------------------------------------------------------------------
// 4. 3-active 2PC commit, partial abort on 1 killed peer, concurrent contention
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_active_two_pc_commit_partial_abort_and_contention_backoff() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let cfg = format!(
        r#"
[groups.crit]
backend = "local"
active = ["home", "colo", "office"]
[[groups.crit.users]]
name = "u"
password_hash = "{pass_hash}"
can_delete = true
can_delete_repo = true
"#
    );

    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let c_off = make_cert("office");
    let (udp_colo, addr_colo) = bind_udp();
    let (udp_off, addr_off) = bind_udp();

    let p_home = format!(
        "node_name = \"home\"\n\n{}{}",
        peer_block("colo", &c_colo.sha_hex, Some(&addr_colo), "bidirectional", ""),
        peer_block("office", &c_off.sha_hex, Some(&addr_off), "bidirectional", "")
    );
    let p_colo = format!(
        "node_name = \"colo\"\n\n{}{}",
        peer_block("home", &c_home.sha_hex, None, "bidirectional", ""),
        peer_block("office", &c_off.sha_hex, Some(&addr_off), "bidirectional", "")
    );
    let p_off = format!(
        "node_name = \"office\"\n\n{}{}",
        peer_block("home", &c_home.sha_hex, None, "bidirectional", ""),
        peer_block("colo", &c_colo.sha_hex, None, "bidirectional", "")
    );

    let office = ClusterNode::start("office", &p_off, Some(&cfg), None, Some(udp_off), c_off.dir.path().to_path_buf(), None).await;
    let colo = ClusterNode::start("colo", &p_colo, Some(&cfg), None, Some(udp_colo), c_colo.dir.path().to_path_buf(), None).await;
    let home = ClusterNode::start("home", &p_home, Some(&cfg), None, None, c_home.dir.path().to_path_buf(), None).await;

    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();
    home.transport.wait_connected("office", Duration::from_secs(5)).await.unwrap();
    colo.transport.wait_connected("office", Duration::from_secs(5)).await.unwrap();

    let rk = ObjectRepo { group: "crit".into(), repo: "r1".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();
    home.repl.sync_put_config(&rk, Bytes::from_static(br#"{"id":"crit"}"#)).await.unwrap();

    let (d1, _) = home.put_local_blob(&rk, ObjectKind::Data, b"blob-one").await;
    let (d2, _) = colo.put_local_blob(&rk, ObjectKind::Data, b"blob-two").await;
    let (d3, _) = office.put_local_blob(&rk, ObjectKind::Data, b"blob-three").await;
    wait_until(Duration::from_secs(5), || async {
        home.has_blob(&rk, &d2).await && home.has_blob(&rk, &d3).await
            && colo.has_blob(&rk, &d1).await && colo.has_blob(&rk, &d3).await
            && office.has_blob(&rk, &d1).await && office.has_blob(&rk, &d2).await
    }).await;

    // Concurrent deletes on two different coordinators complete cleanly without deadlock!
    let r_h = Arc::clone(&home.repl);
    let r_c = Arc::clone(&colo.repl);
    let rk_h = rk.clone();
    let rk_c = rk.clone();
    let (res_h, res_c) = tokio::join!(
        r_h.sync_delete_blob(&rk_h, d1),
        r_c.sync_delete_blob(&rk_c, d2),
    );
    res_h.unwrap();
    res_c.unwrap();
    assert!(!home.has_blob(&rk, &d1).await && !colo.has_blob(&rk, &d1).await && !office.has_blob(&rk, &d1).await);
    assert!(!home.has_blob(&rk, &d2).await && !colo.has_blob(&rk, &d2).await && !office.has_blob(&rk, &d2).await);

    // Kill office -> delete d3 must return Offline503 with ZERO partial divergence!
    office.shutdown().await;
    wait_until(Duration::from_secs(3), || async {
        !home.transport.is_connected("office")
    }).await;

    let err = home.repl.sync_delete_blob(&rk, d3).await.unwrap_err();
    assert!(matches!(err, SyncOpError::Offline503(_)), "got {err:?}");
    assert!(home.has_blob(&rk, &d3).await);
    assert!(colo.has_blob(&rk, &d3).await);

    colo.shutdown().await;
    home.shutdown().await;
}

// -----------------------------------------------------------------------------
// 5. 2PC participant crash recovery via QueryTx
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_pc_participant_crash_recovery_via_query_tx() {
    let cfg = two_node_cfg_toml(None);
    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let (udp_colo, addr_colo) = bind_udp();

    let p_home = format!("node_name = \"home\"\n\n{}", peer_block("colo", &c_colo.sha_hex, Some(&addr_colo), "bidirectional", ""));
    let p_colo = format!("node_name = \"colo\"\n\n{}", peer_block("home", &c_home.sha_hex, None, "bidirectional", ""));

    let colo = ClusterNode::start("colo", &p_colo, Some(&cfg), None, Some(udp_colo), c_colo.dir.path().to_path_buf(), None).await;
    let home = ClusterNode::start("home", &p_home, Some(&cfg), None, None, c_home.dir.path().to_path_buf(), None).await;
    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();

    let rk = ObjectRepo { group: "friends".into(), repo: "rrec".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();
    let (d_commit, d_commit_sha) = home.put_local_blob(&rk, ObjectKind::Data, b"tx-committed-blob").await;
    let (d_abort, d_abort_sha) = home.put_local_blob(&rk, ObjectKind::Data, b"tx-unknown-blob").await;
    wait_until(Duration::from_secs(5), || async {
        colo.has_blob(&rk, &d_commit).await && colo.has_blob(&rk, &d_abort).await
    }).await;

    // Disconnect colo (preserve disk) and inject two unresolved Prepared entries on colo:
    //  - tx_committed: coordinator (home) durably recorded Committed
    //  - tx_unknown:   coordinator (home) has no record (crashed pre-decision)
    let (disk_colo, cert_colo_dir) = colo.stop_preserve_disk().await;
    let (udp_colo2, addr_colo2) = bind_udp();
    let home_id = home.node_id();
    let tx_committed_id = [0x10u8; 16];
    let tx_unknown_id = [0x20u8; 16];

    home.peer_state.put_tx(&TxJournalEntry {
        tx_id: tx_committed_id,
        role: TxRole::Coordinator,
        coordinator_node_id: home_id,
        group: rk.group.clone(),
        repo: rk.repo.clone(),
        group_epoch: 1,
        mutation: TxMutation::DeleteBlob { kind: ObjectKind::Data as u8, sha256: Some(d_commit_sha) },
        state: TxState::Committed,
        lease_expires_unix_ms: 0,
        staged_path: None,
        updated_unix: unix_now_secs(),
    }).unwrap();
    // Delete locally on home as coordinator did after persisting Committed.
    {
        let gh = home.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        gh.delete_blob_with_source(&d_commit, WriteSource::Local).await.unwrap();
        gh.flush().await.unwrap();
    }

    // Seed unresolved Prepared rows directly into colo's .peer-state.redb before restart.
    {
        let ps = PeerStateStore::open_existing(&disk_colo.path().join("data")).unwrap();
        ps.put_tx(&TxJournalEntry {
            tx_id: tx_committed_id,
            role: TxRole::Participant,
            coordinator_node_id: home_id,
            group: rk.group.clone(),
            repo: rk.repo.clone(),
            group_epoch: 1,
            mutation: TxMutation::DeleteBlob { kind: ObjectKind::Data as u8, sha256: Some(d_commit_sha) },
            state: TxState::Prepared,
            lease_expires_unix_ms: 1, // expired lease must STILL resolve via QueryTx!
            staged_path: None,
            updated_unix: unix_now_secs(),
        }).unwrap();
        ps.put_tx(&TxJournalEntry {
            tx_id: tx_unknown_id,
            role: TxRole::Participant,
            coordinator_node_id: home_id,
            group: rk.group.clone(),
            repo: rk.repo.clone(),
            group_epoch: 1,
            mutation: TxMutation::DeleteBlob { kind: ObjectKind::Data as u8, sha256: Some(d_abort_sha) },
            state: TxState::Prepared,
            lease_expires_unix_ms: 1,
            staged_path: None,
            updated_unix: unix_now_secs(),
        }).unwrap();
    }

    let p_home2 = format!("node_name = \"home\"\n\n{}", peer_block("colo", &c_colo.sha_hex, Some(&addr_colo2), "bidirectional", ""));
    let (disk_home, cert_home_dir) = home.stop_preserve_disk().await;
    let colo2 = ClusterNode::start("colo", &p_colo, None, None, Some(udp_colo2), cert_colo_dir, Some(disk_colo)).await;
    let home2 = ClusterNode::start("home", &p_home2, None, None, None, cert_home_dir, Some(disk_home)).await;

    home2.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();
    colo2.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();

    wait_until(Duration::from_secs(5), || async {
        colo2.peer_state.get_tx(tx_committed_id).ok().flatten().is_some_and(|t| t.state == TxState::Committed)
            && colo2.peer_state.get_tx(tx_unknown_id).ok().flatten().is_some_and(|t| t.state == TxState::Aborted)
    }).await;

    assert!(!colo2.has_blob(&rk, &d_commit).await);
    assert!(colo2.has_blob(&rk, &d_abort).await);

    home2.shutdown().await;
    colo2.shutdown().await;
}

// -----------------------------------------------------------------------------
// 6. Per-group break-glass --fence-peer isolates only fenced group
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_group_break_glass_fence_peer_isolates_only_fenced_group() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let cfg = format!(
        r#"
[groups.critical]
backend = "local"
active = ["home", "colo", "office"]
[[groups.critical.users]]
name = "u"
password_hash = "{pass_hash}"
can_delete = true

[groups.healthy]
backend = "local"
active = ["home", "colo", "office"]
[[groups.healthy.users]]
name = "u"
password_hash = "{pass_hash}"
can_delete = true
"#
    );

    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let c_off = make_cert("office");
    let (udp_home, addr_home) = bind_udp();
    let (udp_colo, addr_colo) = bind_udp();

    let p_home = format!(
        "node_name = \"home\"\n\n{}{}",
        peer_block("colo", &c_colo.sha_hex, Some(&addr_colo), "bidirectional", ""),
        peer_block("office", &c_off.sha_hex, None, "bidirectional", "")
    );
    let p_colo = format!(
        "node_name = \"colo\"\n\n{}{}",
        peer_block("home", &c_home.sha_hex, None, "bidirectional", ""),
        peer_block("office", &c_off.sha_hex, None, "bidirectional", "")
    );
    let p_off = format!(
        "node_name = \"office\"\n\n{}{}",
        peer_block("home", &c_home.sha_hex, Some(&addr_home), "bidirectional", ""),
        peer_block("colo", &c_colo.sha_hex, Some(&addr_colo), "bidirectional", "")
    );

    let home = ClusterNode::start("home", &p_home, Some(&cfg), None, Some(udp_home), c_home.dir.path().to_path_buf(), None).await;
    let colo = ClusterNode::start("colo", &p_colo, Some(&cfg), None, Some(udp_colo), c_colo.dir.path().to_path_buf(), None).await;
    let office = ClusterNode::start("office", &p_off, Some(&cfg), None, None, c_off.dir.path().to_path_buf(), None).await;

    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();
    home.transport.wait_connected("office", Duration::from_secs(5)).await.unwrap();
    colo.transport.wait_connected("office", Duration::from_secs(5)).await.unwrap();

    let rk_crit = ObjectRepo { group: "critical".into(), repo: "r1".into() };
    let rk_ok = ObjectRepo { group: "healthy".into(), repo: "r1".into() };
    home.repl.sync_create_repo(&rk_crit).await.unwrap();
    home.repl.sync_create_repo(&rk_ok).await.unwrap();
    let (dc, _) = home.put_local_blob(&rk_crit, ObjectKind::Data, b"crit-data").await;
    let (dh, _) = home.put_local_blob(&rk_ok, ObjectKind::Data, b"healthy-data").await;
    wait_until(Duration::from_secs(5), || async {
        colo.has_blob(&rk_crit, &dc).await && office.has_blob(&rk_crit, &dc).await
            && colo.has_blob(&rk_ok, &dh).await && office.has_blob(&rk_ok, &dh).await
    }).await;

    // Stop office (preserve disk at epoch 1 for both groups).
    let (disk_off, cert_off_dir) = office.stop_preserve_disk().await;
    wait_until(Duration::from_secs(3), || async {
        !home.transport.is_connected("office") && !colo.transport.is_connected("office")
    }).await;

    // Fence office ONLY from "critical" on both surviving active nodes.
    let h_ep = home.repl.enable_group_break_glass_fence_peer("critical", "office").await.unwrap();
    let c_ep = colo.repl.enable_group_break_glass_fence_peer("critical", "office").await.unwrap();
    assert_eq!(h_ep.group_epoch, 2);
    assert_eq!(c_ep.group_epoch, 2);
    assert_eq!(home.repl.group_epoch_state("healthy").group_epoch, 1);

    // Surviving home <-> colo continue 2PC deletes on "critical"!
    home.repl.sync_delete_blob(&rk_crit, dc).await.unwrap();
    assert!(!home.has_blob(&rk_crit, &dc).await && !colo.has_blob(&rk_crit, &dc).await);

    // Restart office: office dials home & colo; ONLY "critical" enters NeedsRebootstrap while "healthy" stays healthy!
    let office2 = ClusterNode::start("office", &p_off, None, None, None, cert_off_dir, Some(disk_off)).await;
    office2.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();
    office2.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();
    wait_until(Duration::from_secs(5), || async {
        office2.repl.is_group_needs_rebootstrap("critical")
    }).await;
    assert!(!office2.repl.is_group_needs_rebootstrap("healthy"));
    assert_eq!(office2.repl.group_epoch_state("healthy").group_epoch, 1);
    assert!(home.repl.is_group_fenced_for_peer("critical", "office"));

    // Targeted rebootstrap of ONLY "critical" clears NeedsRebootstrap, adopts epoch 2, and removes dc!
    let reb = office2.repl.rebootstrap_group_from_peer("critical", "home", None).await.unwrap();
    assert_eq!(reb.group_epoch, 2);
    assert!(!reb.needs_rebootstrap);
    assert!(!office2.has_blob(&rk_crit, &dc).await);
    assert!(office2.has_blob(&rk_ok, &dh).await);

    office2.shutdown().await;
    colo.shutdown().await;
    home.shutdown().await;
}

// -----------------------------------------------------------------------------
// 7. Unified causal MRDEL002 delete ordering & tombstones_truncated reconcile
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unified_delete_ordering_and_tombstones_truncated_reconcile_on_passive() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let cfg = format!(
        r#"
[groups.syncdel]
backend = "local"
active = ["home"]
passive = ["nas"]
[[groups.syncdel.users]]
name = "u"
password_hash = "{pass_hash}"
can_delete = true
"#
    );

    let c_home = make_cert("home");
    let c_nas = make_cert("nas");
    let (udp_home, addr_home) = bind_udp();
    let p_home = format!("node_name = \"home\"\n\n{}", peer_block("nas", &c_nas.sha_hex, None, "push", ""));
    let p_nas = format!("node_name = \"nas\"\n\n{}", peer_block("home", &c_home.sha_hex, Some(&addr_home), "pull", ""));

    let home = ClusterNode::start_with_opts(
        "home",
        &p_home,
        Some(&cfg),
        None,
        0,
        Duration::from_secs(5),
        1,
        Some(udp_home),
        c_home.dir.path().to_path_buf(),
        None,
    )
    .await;
    let nas = ClusterNode::start("nas", &p_nas, Some(&cfg), None, None, c_nas.dir.path().to_path_buf(), None).await;
    nas.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();

    let rk = ObjectRepo { group: "syncdel".into(), repo: "r1".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();
    let (d1, _) = home.put_local_blob(&rk, ObjectKind::Data, b"keep-me").await;
    let (d2, _) = home.put_local_blob(&rk, ObjectKind::Data, b"delete-me-causally").await;
    let (d3, _) = home.put_local_blob(&rk, ObjectKind::Data, b"delete-me-trunc-1").await;
    let (d4, _) = home.put_local_blob(&rk, ObjectKind::Data, b"delete-me-trunc-2").await;
    wait_until(Duration::from_secs(5), || async {
        nas.has_blob(&rk, &d1).await
            && nas.has_blob(&rk, &d2).await
            && nas.has_blob(&rk, &d3).await
            && nas.has_blob(&rk, &d4).await
    }).await;

    // Delete d2 on home -> passive nas applies SeqEntry::Delete!
    home.repl.sync_delete_blob(&rk, d2).await.unwrap();
    wait_until(Duration::from_secs(5), || async {
        !nas.has_blob(&rk, &d2).await
    }).await;
    assert!(nas.has_blob(&rk, &d1).await);

    // Disconnect nas, delete d3 and d4 on home, compact home with tombstone_max_entries = 1
    // so min_retained_delete_seq advances past nas's cursor.
    let (disk_nas, cert_nas_dir) = nas.stop_preserve_disk().await;
    wait_until(Duration::from_secs(3), || async {
        !home.transport.is_connected("nas")
    }).await;
    home.repl.sync_delete_blob(&rk, d3).await.unwrap();
    home.repl.sync_delete_blob(&rk, d4).await.unwrap();
    {
        let gh = home.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        let _ = gh
            .compact(
                CompactOptions {
                    target_vol_id: None,
                    dead_ratio_threshold: 0.0,
                    min_reclaimable_bytes: 0,
                    seal_active_if_dirty: true,
                },
                CancellationToken::new(),
                None,
            )
            .await
            .unwrap();
        assert!(gh.compact_deletes_log(1).await.unwrap());
        assert!(gh.min_retained_delete_seq() > 0);
    }

    // Reconnect nas: tombstones_truncated triggers destructive full-set reconcile!
    let nas2 = ClusterNode::start("nas", &p_nas, None, None, None, cert_nas_dir, Some(disk_nas)).await;
    nas2.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();
    wait_until(Duration::from_secs(5), || async {
        !nas2.has_blob(&rk, &d3).await && !nas2.has_blob(&rk, &d4).await
    }).await;
    assert!(nas2.has_blob(&rk, &d1).await);

    // Soft-delete repo on home -> passive nas observes soft_deleted_repos and moves to .trash-*!
    home.repl.sync_soft_delete_repo(&rk).await.unwrap();
    wait_until(Duration::from_secs(5), || async {
        !nas2.storage.local().repo_exists_on_disk(&rk)
    }).await;

    nas2.shutdown().await;
    home.shutdown().await;
}

// -----------------------------------------------------------------------------
// 8. Archive mode (ignore_deletes = true) ignores deletes & soft-deleted repos
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archive_mode_ignores_blob_deletes_and_repo_soft_deletes() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let cfg = format!(
        r#"
[groups.arch]
backend = "local"
active = ["home"]
archive = ["nas"]
[[groups.arch.users]]
name = "u"
password_hash = "{pass_hash}"
can_delete = true
can_delete_repo = true
"#
    );

    let c_home = make_cert("home");
    let c_nas = make_cert("nas");
    let (udp_home, addr_home) = bind_udp();
    let p_home = format!("node_name = \"home\"\n\n{}", peer_block("nas", &c_nas.sha_hex, None, "push", ""));
    let p_nas = format!("node_name = \"nas\"\n\n{}", peer_block("home", &c_home.sha_hex, Some(&addr_home), "pull", ""));

    let home = ClusterNode::start("home", &p_home, Some(&cfg), None, Some(udp_home), c_home.dir.path().to_path_buf(), None).await;
    let nas = ClusterNode::start("nas", &p_nas, Some(&cfg), None, None, c_nas.dir.path().to_path_buf(), None).await;
    nas.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();

    assert_eq!(nas.auth.snapshot().groups["arch"].local_role, GroupLocalRole::Archive);

    let rk = ObjectRepo { group: "arch".into(), repo: "r1".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();
    let (d1, _) = home.put_local_blob(&rk, ObjectKind::Data, b"immutable-archive-blob").await;
    wait_until(Duration::from_secs(5), || async {
        nas.has_blob(&rk, &d1).await
    }).await;

    // Delete blob on home, then add d2 -> archive keeps d1 AND still pulls d2!
    home.repl.sync_delete_blob(&rk, d1).await.unwrap();
    let (d2, _) = home.put_local_blob(&rk, ObjectKind::Data, b"new-blob-after-delete").await;
    wait_until(Duration::from_secs(5), || async {
        nas.has_blob(&rk, &d2).await
    }).await;
    assert!(nas.has_blob(&rk, &d1).await, "archive must retain deleted blob");

    // Soft-delete repo on home -> archive MUST retain repo!
    home.repl.sync_soft_delete_repo(&rk).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(nas.storage.local().repo_exists_on_disk(&rk));
    assert!(nas.has_blob(&rk, &d1).await);

    nas.shutdown().await;
    home.shutdown().await;
}

// -----------------------------------------------------------------------------
// 9. 3-node ConfigStore gossip (A -> B -> C + delayed A -> C, no conflict) + read-only follower
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_node_config_gossip_and_pull_only_read_only_rejection() {
    let pass_hash = bcrypt::hash("pw", 4).unwrap();
    let init_cfg = format!(
        r#"
[meta]
version = 1
updated_unix = 1700000000

[groups.fleet]
backend = "local"
active = ["a", "b"]
passive = ["c"]
[[groups.fleet.users]]
name = "alice"
password_hash = "{pass_hash}"
"#
    );
    let ui_h1 = bcrypt::hash("ui-pw1", 4).unwrap();
    let init_ui = format!(
        "[meta]\nversion = 1\nupdated_unix = 1700000000\n\n[[users]]\nusername = \"ops1\"\npassword_hash = \"{ui_h1}\"\n"
    );

    let c_a = make_cert("a");
    let c_b = make_cert("b");
    let c_c = make_cert("c");
    let (udp_b, addr_b) = bind_udp();
    let (udp_c, addr_c) = bind_udp();

    let p_a = format!(
        "node_name = \"a\"\n\n{}{}",
        peer_block("b", &c_b.sha_hex, Some(&addr_b), "bidirectional", ""),
        peer_block("c", &c_c.sha_hex, Some(&addr_c), "push", "")
    );
    let p_b = format!(
        "node_name = \"b\"\n\n{}{}",
        peer_block("a", &c_a.sha_hex, None, "bidirectional", ""),
        peer_block("c", &c_c.sha_hex, Some(&addr_c), "push", "")
    );
    let p_c = format!(
        "node_name = \"c\"\n\n{}{}",
        peer_block("a", &c_a.sha_hex, None, "pull", ""),
        peer_block("b", &c_b.sha_hex, None, "pull", "")
    );

    let node_c = ClusterNode::start("c", &p_c, Some(&init_cfg), Some(&init_ui), Some(udp_c), c_c.dir.path().to_path_buf(), None).await;
    let node_b = ClusterNode::start("b", &p_b, Some(&init_cfg), Some(&init_ui), Some(udp_b), c_b.dir.path().to_path_buf(), None).await;
    let node_a = ClusterNode::start("a", &p_a, Some(&init_cfg), Some(&init_ui), None, c_a.dir.path().to_path_buf(), None).await;

    node_a.transport.wait_connected("b", Duration::from_secs(5)).await.unwrap();
    node_a.transport.wait_connected("c", Duration::from_secs(5)).await.unwrap();
    node_b.transport.wait_connected("c", Duration::from_secs(5)).await.unwrap();

    // Follower node_c MUST reject local config edits as ReadOnly.
    assert!(node_c.config_store.is_read_only());
    let ro_err = node_c
        .config_store
        .update_auth_config(0, |_| Ok(()))
        .await
        .unwrap_err();
    assert!(matches!(ro_err, ConfigStoreError::ReadOnly(_)));

    // Edit on A -> gossips to B & C; edit again (v3) with zero false conflicts.
    let v1_sha = sha256_bytes(std::fs::read_to_string(&node_a.cfg_path).unwrap().as_bytes());
    let bob_hash = bcrypt::hash("bob-pw", 4).unwrap();
    let res2 = node_a
        .config_store
        .update_auth_config(0, |doc| {
            doc.users.push(crate::auth::UserConfig {
                name: "bob".to_string(),
                password_hash: bob_hash.clone(),
                can_delete: false,
                can_delete_repo: false,
            });
            Ok(())
        })
        .await
        .unwrap();
    assert!(res2.peer_pushed, "{:?}", res2.peer_push_error);
    let v2_toml = std::fs::read_to_string(&node_a.cfg_path).unwrap();
    let v2_sha = res2.snapshot.sha256;

    let carol_hash = bcrypt::hash("carol-pw", 4).unwrap();
    let res3 = node_a
        .config_store
        .update_auth_config(0, |doc| {
            doc.users.push(crate::auth::UserConfig {
                name: "carol".to_string(),
                password_hash: carol_hash.clone(),
                can_delete: false,
                can_delete_repo: false,
            });
            Ok(())
        })
        .await
        .unwrap();
    assert!(res3.peer_pushed, "{:?}", res3.peer_push_error);

    wait_until(Duration::from_secs(5), || async {
        node_b.auth.verify_request("fleet", "carol", "carol-pw", RequiredPerm::ReadWrite).await.is_ok()
            && node_c.auth.verify_request("fleet", "carol", "carol-pw", RequiredPerm::ReadWrite).await.is_ok()
    }).await;

    // Replay delayed v2 push from A -> C: must return ok with already_superseded and NO conflict!
    let delayed_resp = rpc_config_push(
        &node_a.transport,
        "c",
        &ConfigPushRequest {
            target: "config".to_string(),
            version: res2.snapshot.meta.version,
            updated_unix: res2.snapshot.meta.updated_unix,
            origin_node: node_a.node_id(),
            sender_node_id: node_a.node_id(),
            prev_sha256: v1_sha,
            base_sha256: v1_sha,
            recent_sha256s: vec![v1_sha, v2_sha],
            payload_sha256: v2_sha,
            payload_toml: v2_toml,
        },
    )
    .await
    .unwrap();
    assert!(delayed_resp.ok);
    assert!(!delayed_resp.conflict);
    assert_eq!(delayed_resp.code.as_deref(), Some("already_superseded"));
    assert!(!node_c.peer_state.node_meta().config_conflict);

    // UI users gossip propagates cleanly as well.
    let ui_ops2 = bcrypt::hash("ops2-pw", 4).unwrap();
    node_a
        .config_store
        .update_ui_users(0, |doc| {
            doc.users.push(UiUserFileEntry {
                username: "ops2".to_string(),
                password_hash: ui_ops2.clone(),
            });
            Ok(())
        })
        .await
        .unwrap();
    wait_until(Duration::from_secs(5), || async {
        node_c.ui_users.verify("ops2", "ops2-pw").await.ok().flatten().as_deref() == Some("ops2")
    }).await;

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unidirectional_push_reconciles_unversioned_v0_ui_users_on_connect() {
    let cfg = two_node_cfg_toml(None);

    // Part A: push -> pull reconciles unversioned v0 ui-users.toml over RPM template.
    let c_evac = make_cert("evac");
    let c_arcane = make_cert("arcane");
    let (udp_evac, addr_evac) = bind_udp();
    let p_evac = format!(
        "node_name = \"evac\"\n\n{}",
        peer_block("arcane", &c_arcane.sha_hex, None, "push", "")
    );
    let p_arcane = format!(
        "node_name = \"arcane\"\n\n{}",
        peer_block("evac", &c_evac.sha_hex, Some(&addr_evac), "pull", "")
    );
    let ops_hash = bcrypt::hash("ops-pw", 4).unwrap();
    let evac_ui = format!("[[users]]\nusername = \"ops-admin\"\npassword_hash = {ops_hash:?}\n");
    let arcane_ui = include_str!("../../../megarest.ui-users.toml");

    let evac = ClusterNode::start(
        "evac",
        &p_evac,
        Some(&cfg),
        Some(&evac_ui),
        Some(udp_evac),
        c_evac.dir.path().to_path_buf(),
        None,
    )
    .await;
    let arcane = ClusterNode::start(
        "arcane",
        &p_arcane,
        Some(&cfg),
        Some(arcane_ui),
        None,
        c_arcane.dir.path().to_path_buf(),
        None,
    )
    .await;

    arcane
        .transport
        .wait_connected("evac", Duration::from_secs(5))
        .await
        .unwrap();
    evac.transport
        .wait_connected("arcane", Duration::from_secs(5))
        .await
        .unwrap();

    wait_until(Duration::from_secs(5), || async {
        arcane
            .ui_users
            .verify("ops-admin", "ops-pw")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("ops-admin")
            && arcane.peer_state.node_meta().ui_users_sha256
                == evac.peer_state.node_meta().ui_users_sha256
    })
    .await;

    let evac_sha = evac.peer_state.node_meta().ui_users_sha256;
    let arcane_sha = arcane.peer_state.node_meta().ui_users_sha256;
    assert_eq!(arcane_sha, evac_sha);
    assert!(!arcane.peer_state.node_meta().ui_users_conflict);
    assert!(!evac.peer_state.node_meta().ui_users_conflict);
    assert_eq!(
        evac.transport
            .peer_target_meta("arcane", true)
            .unwrap()
            .sha256,
        evac_sha
    );
    assert_eq!(
        arcane
            .transport
            .peer_target_meta("evac", true)
            .unwrap()
            .sha256,
        arcane_sha
    );

    arcane.shutdown().await;
    evac.shutdown().await;

    // Part B: bidirectional <-> bidirectional preserves both differing unversioned v0 files.
    let c_a = make_cert("a");
    let c_b = make_cert("b");
    let (udp_a, addr_a) = bind_udp();
    let p_a = format!(
        "node_name = \"a\"\n\n{}",
        peer_block("b", &c_b.sha_hex, None, "bidirectional", "")
    );
    let p_b = format!(
        "node_name = \"b\"\n\n{}",
        peer_block("a", &c_a.sha_hex, Some(&addr_a), "bidirectional", "")
    );
    let alice_hash = bcrypt::hash("alice-pw", 4).unwrap();
    let bob_hash = bcrypt::hash("bob-pw", 4).unwrap();
    let a_ui = format!("[[users]]\nusername = \"alice\"\npassword_hash = {alice_hash:?}\n");
    let b_ui = format!("[[users]]\nusername = \"bob\"\npassword_hash = {bob_hash:?}\n");

    let node_a = ClusterNode::start(
        "a",
        &p_a,
        Some(&cfg),
        Some(&a_ui),
        Some(udp_a),
        c_a.dir.path().to_path_buf(),
        None,
    )
    .await;
    let node_b = ClusterNode::start(
        "b",
        &p_b,
        Some(&cfg),
        Some(&b_ui),
        None,
        c_b.dir.path().to_path_buf(),
        None,
    )
    .await;

    node_b
        .transport
        .wait_connected("a", Duration::from_secs(5))
        .await
        .unwrap();
    node_a
        .transport
        .wait_connected("b", Duration::from_secs(5))
        .await
        .unwrap();

    node_a.repl.reconcile_configs_for_peer("b").await;
    node_b.repl.reconcile_configs_for_peer("a").await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        node_a
            .ui_users
            .verify("alice", "alice-pw")
            .await
            .ok()
            .flatten()
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        node_b
            .ui_users
            .verify("bob", "bob-pw")
            .await
            .ok()
            .flatten()
            .as_deref(),
        Some("bob")
    );
    assert!(!node_a.peer_state.node_meta().ui_users_conflict);
    assert!(!node_b.peer_state.node_meta().ui_users_conflict);

    node_b.shutdown().await;
    node_a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unidirectional_push_v0_overrides_follower_self_bumped_v1_and_recent_sha() {
    let cfg = two_node_cfg_toml(None);
    let c_evac = make_cert("evac");
    let c_arcane = make_cert("arcane");
    let (udp_arcane, _addr_arcane) = bind_udp();

    let p_arcane = format!(
        "node_name = \"arcane\"\n\n{}",
        peer_block("evac", &c_evac.sha_hex, None, "pull", "")
    );

    let ops_hash = bcrypt::hash("ops-pw", 4).unwrap();
    let evac_ui = format!("[[users]]\nusername = \"ops-admin\"\npassword_hash = {ops_hash:?}\n");
    let evac_sha = sha256_bytes(evac_ui.as_bytes());
    let local_hash = bcrypt::hash("local-pw", 4).unwrap();
    let local_ui = format!("[[users]]\nusername = \"local-only\"\npassword_hash = {local_hash:?}\n");
    let arcane_template_ui = include_str!("../../../megarest.ui-users.toml");

    // 1. Start arcane on the RPM template, stop, inject a local edit + self-bumped v1
    //    and evac's SHA in recent_ui_users_sha256s, then restart to verify startup healing.
    let arcane_initial = ClusterNode::start(
        "arcane",
        &p_arcane,
        Some(&cfg),
        Some(arcane_template_ui),
        Some(udp_arcane),
        c_arcane.dir.path().to_path_buf(),
        None,
    )
    .await;
    let arcane_node_id = arcane_initial.node_id();
    let (arcane_root, arcane_cert_dir) = arcane_initial.stop_preserve_disk().await;

    std::fs::write(arcane_root.path().join("ui-users.toml"), &local_ui).unwrap();
    let local_sha = sha256_bytes(local_ui.as_bytes());
    {
        let ps = PeerStateStore::open_existing(&arcane_root.path().join("data")).unwrap();
        ps.update_node_meta(|m| {
            m.ui_users_version = 1;
            m.ui_users_updated_unix = unix_now_secs();
            m.ui_users_origin_node = arcane_node_id;
            m.ui_users_sha256 = sha256_bytes(arcane_template_ui.as_bytes());
            m.recent_ui_users_sha256s = vec![evac_sha];
            Ok(())
        })
        .unwrap();
    }

    let (udp_arcane_re, addr_arcane_re) = bind_udp();
    let p_evac = format!(
        "node_name = \"evac\"\n\n{}",
        peer_block("arcane", &c_arcane.sha_hex, Some(&addr_arcane_re), "push", "")
    );
    let arcane = ClusterNode::start(
        "arcane",
        &p_arcane,
        None,
        None,
        Some(udp_arcane_re),
        arcane_cert_dir,
        Some(arcane_root),
    )
    .await;
    assert_eq!(
        arcane.peer_state.node_meta().ui_users_version,
        0,
        "read-only follower must not self-bump unversioned ui-users.toml on startup"
    );
    assert_eq!(arcane.peer_state.node_meta().ui_users_sha256, local_sha);
    assert_eq!(
        arcane
            .ui_users
            .verify("local-only", "local-pw")
            .await
            .ok()
            .flatten()
            .as_deref(),
        Some("local-only")
    );

    // 2. Simulate an unhealed follower advertising self-originated v1 with evac_sha in recent_shas,
    //    then connect evac (v0, sync_config = "push").
    arcane
        .peer_state
        .update_node_meta(|m| {
            m.ui_users_version = 1;
            m.ui_users_updated_unix = unix_now_secs();
            m.ui_users_origin_node = arcane_node_id;
            m.ui_users_sha256 = local_sha;
            if !m.recent_ui_users_sha256s.contains(&evac_sha) {
                m.recent_ui_users_sha256s.push(evac_sha);
            }
            Ok(())
        })
        .unwrap();

    let evac = ClusterNode::start(
        "evac",
        &p_evac,
        Some(&cfg),
        Some(&evac_ui),
        None,
        c_evac.dir.path().to_path_buf(),
        None,
    )
    .await;

    evac.transport
        .wait_connected("arcane", Duration::from_secs(5))
        .await
        .unwrap();
    arcane
        .transport
        .wait_connected("evac", Duration::from_secs(5))
        .await
        .unwrap();

    wait_until(Duration::from_secs(5), || async {
        arcane
            .ui_users
            .verify("ops-admin", "ops-pw")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("ops-admin")
            && arcane.peer_state.node_meta().ui_users_sha256 == evac_sha
    })
    .await;

    assert_eq!(arcane.peer_state.node_meta().ui_users_version, 0);
    assert!(!arcane.peer_state.node_meta().ui_users_conflict);
    assert!(!evac.peer_state.node_meta().ui_users_conflict);
    assert_eq!(
        evac.transport
            .peer_target_meta("arcane", true)
            .unwrap()
            .sha256,
        evac_sha
    );
    assert_eq!(
        arcane
            .transport
            .peer_target_meta("evac", true)
            .unwrap()
            .sha256,
        evac_sha
    );

    evac.shutdown().await;
    arcane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passive_bootstrap_with_concurrency_one_does_not_deadlock() {
    let cfg = r#"
[groups.media]
backend = "local"
active = ["evac"]
passive = ["arcane"]
"#;
    let c_evac = make_cert("evac");
    let c_arcane = make_cert("arcane");
    let (udp_evac, addr_evac) = bind_udp();
    let p_evac = format!(
        "node_name = \"evac\"\n\n{}",
        peer_block("arcane", &c_arcane.sha_hex, None, "push", "")
    );
    let p_arcane = format!(
        "node_name = \"arcane\"\n\n{}",
        peer_block("evac", &c_evac.sha_hex, Some(&addr_evac), "pull", "concurrency = 1\n")
    );

    let evac = ClusterNode::start(
        "evac",
        &p_evac,
        Some(cfg),
        None,
        Some(udp_evac),
        c_evac.dir.path().to_path_buf(),
        None,
    )
    .await;

    let r1 = ObjectRepo {
        group: "media".into(),
        repo: "r1".into(),
    };
    let r2 = ObjectRepo {
        group: "media".into(),
        repo: "r2".into(),
    };
    evac.repl.sync_create_repo(&r1).await.unwrap();
    evac.repl.sync_create_repo(&r2).await.unwrap();
    let (d1, _) = evac
        .put_local_blob(&r1, ObjectKind::Data, b"repo-one-payload")
        .await;
    let (d2, _) = evac
        .put_local_blob(&r2, ObjectKind::Data, b"repo-two-payload")
        .await;

    let arcane = ClusterNode::start(
        "arcane",
        &p_arcane,
        Some(cfg),
        None,
        None,
        c_arcane.dir.path().to_path_buf(),
        None,
    )
    .await;

    arcane
        .transport
        .wait_connected("evac", Duration::from_secs(5))
        .await
        .unwrap();
    evac.transport
        .wait_connected("arcane", Duration::from_secs(5))
        .await
        .unwrap();

    wait_until(Duration::from_secs(5), || async {
        arcane.has_blob(&r1, &d1).await && arcane.has_blob(&r2, &d2).await
    })
    .await;

    let evac_id = evac.node_id();
    wait_until(Duration::from_secs(5), || async {
        let c1 = arcane
            .peer_state
            .get_cursor_for_peer(evac_id, "media", "r1")
            .ok()
            .flatten();
        let c2 = arcane
            .peer_state
            .get_cursor_for_peer(evac_id, "media", "r2")
            .ok()
            .flatten();
        c1.is_some_and(|c| c.state == crate::storage::peer_state::RepoSyncState::Synced)
            && c2.is_some_and(|c| c.state == crate::storage::peer_state::RepoSyncState::Synced)
    })
    .await;

    let snap = arcane.repl.metrics_snapshot();
    for m in snap.repos {
        assert!(m.last_error.is_none(), "unexpected repo error: {:?}", m);
    }

    arcane.shutdown().await;
    evac.shutdown().await;
}

// -----------------------------------------------------------------------------
// 10. Active-only locks, consistent-prefix barrier, self-heal, bootstrap & shutdown
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consistent_prefix_barrier_halts_index_and_snapshots_if_data_fetch_fails() {
    let cfg = two_node_cfg_toml(None);
    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let (udp_home, addr_home) = bind_udp();
    let p_home = format!("node_name = \"home\"\n\n{}", peer_block("colo", &c_colo.sha_hex, None, "bidirectional", ""));
    let p_colo = format!("node_name = \"colo\"\n\n{}", peer_block("home", &c_home.sha_hex, Some(&addr_home), "bidirectional", ""));

    let home = ClusterNode::start("home", &p_home, Some(&cfg), None, Some(udp_home), c_home.dir.path().to_path_buf(), None).await;
    let colo = ClusterNode::start("colo", &p_colo, Some(&cfg), None, None, c_colo.dir.path().to_path_buf(), None).await;
    colo.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();
    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();

    let rk = ObjectRepo { group: "friends".into(), repo: "rbar".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();
    home.repl.sync_put_config(&rk, Bytes::from_static(br#"{"id":"rbar"}"#)).await.unwrap();

    let (disk_colo, cert_colo_dir) = colo.stop_preserve_disk().await;
    wait_until(Duration::from_secs(3), || async { !home.transport.is_connected("colo") }).await;

    let (d_id, _) = home.put_local_blob(&rk, ObjectKind::Data, &vec![0x55u8; 2048]).await;
    let (idx_id, _) = home.put_local_blob(&rk, ObjectKind::Index, b"bar-index").await;
    let (snap_id, _) = home.put_local_blob(&rk, ObjectKind::Snapshots, b"bar-snap").await;

    let (pack_path, needle_off, _) = {
        let g = home.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        g.debug_blob_disk_location(&d_id).unwrap()
    };
    let mut f = OpenOptions::new().read(true).write(true).open(&pack_path).unwrap();
    let mut orig = [0u8; 1];
    f.seek(SeekFrom::Start(needle_off + NEEDLE_HEADER_LEN_V2 as u64)).unwrap();
    f.read_exact(&mut orig).unwrap();
    f.seek(SeekFrom::Start(needle_off + NEEDLE_HEADER_LEN_V2 as u64)).unwrap();
    f.write_all(&[orig[0] ^ 0xff]).unwrap();
    f.flush().unwrap();
    home.storage.fd_cache().invalidate_prefix(pack_path.parent().unwrap());
    home.storage.cache().invalidate_repo(&rk);

    let colo2 = ClusterNode::start("colo", &p_colo, None, None, None, cert_colo_dir, Some(disk_colo)).await;
    colo2.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();
    assert!(colo2.repl.pull_repo_delta_from_peer("home", &rk).await.is_err());
    assert!(!colo2.has_blob(&rk, &idx_id).await);
    assert!(!colo2.has_blob(&rk, &snap_id).await);

    f.seek(SeekFrom::Start(needle_off + NEEDLE_HEADER_LEN_V2 as u64)).unwrap();
    f.write_all(&orig).unwrap();
    f.flush().unwrap();
    home.storage.fd_cache().invalidate_prefix(pack_path.parent().unwrap());
    home.storage.cache().invalidate_repo(&rk);

    colo2.repl.pull_repo_delta_from_peer("home", &rk).await.unwrap();
    assert!(colo2.has_blob(&rk, &d_id).await);
    assert!(colo2.has_blob(&rk, &idx_id).await);
    assert!(colo2.has_blob(&rk, &snap_id).await);

    colo2.shutdown().await;
    home.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locks_union_mirror_and_active_first_self_healing() {
    let cfg = two_node_cfg_toml(None);
    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let (udp_home, addr_home) = bind_udp();
    let p_home = format!("node_name = \"home\"\n\n{}", peer_block("colo", &c_colo.sha_hex, None, "bidirectional", ""));
    let p_colo = format!("node_name = \"colo\"\n\n{}", peer_block("home", &c_home.sha_hex, Some(&addr_home), "bidirectional", ""));

    let home = ClusterNode::start("home", &p_home, Some(&cfg), None, Some(udp_home), c_home.dir.path().to_path_buf(), None).await;
    let colo = ClusterNode::start("colo", &p_colo, Some(&cfg), None, None, c_colo.dir.path().to_path_buf(), None).await;
    colo.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();
    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();

    let rk = ObjectRepo { group: "friends".into(), repo: "rlock".into() };
    home.repl.sync_create_repo(&rk).await.unwrap();

    let l1 = b"lock-from-home";
    let l1_dig: [u8; 32] = Sha256::digest(l1).into();
    {
        let g_home = home.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        g_home
            .put_blob_bytes(ObjectId::with_digest(ObjectKind::Locks, l1_dig).unwrap(), l1)
            .await
            .unwrap();
    }
    home.repl.mirror_lock_put(&rk, l1_dig, l1).await;
    let l1_id = ObjectId::with_digest(ObjectKind::Locks, l1_dig).unwrap();
    assert!(colo.has_blob(&rk, &l1_id).await);
    let got_lock = colo.repl.fallback_lock_get(&rk, l1_dig).await.unwrap();
    assert_eq!(&got_lock[..], l1);
    let union = colo.repl.union_lock_list(&rk, Vec::new()).await;
    assert!(union.iter().any(|e| e.name == hex::encode(l1_dig)));
    assert!(home.repl.mirror_lock_delete(&rk, l1_dig).await);

    // Self-heal induced bit-rot on colo from home.
    let payload = vec![0x77u8; 4096];
    let (d_id, _) = home.put_local_blob(&rk, ObjectKind::Data, &payload).await;
    wait_until(Duration::from_secs(5), || async { colo.has_blob(&rk, &d_id).await }).await;
    let (p, off, _) = {
        let g = colo.storage.local().open_repo(&rk, 1024 * 1024).await.unwrap();
        g.debug_blob_disk_location(&d_id).unwrap()
    };
    let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
    f.seek(SeekFrom::Start(off + NEEDLE_HEADER_LEN_V2 as u64)).unwrap();
    f.write_all(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
    f.flush().unwrap();
    colo.storage.fd_cache().invalidate_prefix(Path::new(&p).parent().unwrap());
    colo.storage.cache().invalidate_repo(&rk);

    let vrep = colo.repl.verify_and_heal_repo(&rk, 1024 * 1024, CancellationToken::new()).await.unwrap();
    assert_eq!(vrep.corrupt_found, 1);
    assert_eq!(vrep.blobs_healed, 1);
    assert_eq!(colo.get_blob(&rk, &d_id).await.unwrap().as_ref(), payload.as_slice());

    let p_home_stats = home.repl.peer_pipeline_stats_snapshot("colo");
    let p_colo_stats = colo.repl.peer_pipeline_stats_snapshot("home");
    assert!(p_home_stats.out_blobs >= 1);
    assert!(p_colo_stats.in_blobs >= 1);
    assert_eq!(colo.repl.reconcile_now(Some("home"), Some("friends"), Some(&rk)).await.unwrap(), 1);

    colo.shutdown().await;
    home.shutdown().await;
}

#[tokio::test]
async fn token_bucket_acquire_observes_cancel_when_unthrottled() {
    let tb = TokenBucket::new(0);
    let cancel = CancellationToken::new();
    assert!(tb.acquire(1024, &cancel).await);
    assert!(tb.acquire(0, &cancel).await);
    cancel.cancel();
    assert!(!tb.acquire(1024, &cancel).await);
    assert!(!tb.acquire(0, &cancel).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_aborts_in_flight_replication_promptly() {
    let cfg = two_node_cfg_toml(Some("500MiB"));
    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let (udp_home, addr_home) = bind_udp();
    let p_home = format!("node_name = \"home\"\n\n{}", peer_block("colo", &c_colo.sha_hex, None, "bidirectional", ""));
    let p_colo = format!("node_name = \"colo\"\n\n{}", peer_block("home", &c_home.sha_hex, Some(&addr_home), "bidirectional", ""));

    let home = ClusterNode::start("home", &p_home, Some(&cfg), None, Some(udp_home), c_home.dir.path().to_path_buf(), None).await;
    let rk = ObjectRepo { group: "friends".into(), repo: "rshut".into() };
    home.storage.local().create_repo(&rk, 32 * 1024 * 1024).await.unwrap();
    let gh = home.storage.local().open_repo(&rk, 32 * 1024 * 1024).await.unwrap();
    for i in 0..64u8 {
        let mut payload = vec![i.wrapping_mul(17).wrapping_add(1); 256 * 1024];
        payload[0] = i;
        let dig: [u8; 32] = Sha256::digest(&payload).into();
        gh.put_blob_bytes(ObjectId::with_digest(ObjectKind::Data, dig).unwrap(), &payload).await.unwrap();
    }
    gh.flush().await.unwrap();
    drop(gh);

    let colo = ClusterNode::start("colo", &p_colo, Some(&cfg), None, None, c_colo.dir.path().to_path_buf(), None).await;
    colo.transport.wait_connected("home", Duration::from_secs(5)).await.unwrap();
    home.transport.wait_connected("colo", Duration::from_secs(5)).await.unwrap();

    let repl_c = Arc::clone(&colo.repl);
    let task = tokio::spawn(async move { repl_c.bootstrap_repo_from_peer("home", &rk, false).await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), async {
        colo.repl.cancel();
        colo.transport.shutdown().await;
        colo.repl.shutdown().await;
        colo.storage.shutdown().await;
    })
    .await
    .expect("colo shutdown hung during active replication");
    let _ = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("bootstrap_repo_from_peer did not abort promptly");
    assert!(started.elapsed() < Duration::from_secs(3));

    home.shutdown().await;
}

// -----------------------------------------------------------------------------
// 14. Mixed MRPK0001/MRPK0002 + MRDEL001/MRDEL002 compaction & full reindex
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_v1_v2_pack_and_deletes_compact_and_full_reindex() {
    use crate::config::{DEFAULT_TOMBSTONE_MAX_AGE, DurabilityMode};
    use crate::storage::fd_cache::FdCache;
    use crate::storage::local_repo::{LocalRepo, LocalRepoConfig};
    use crate::storage::pack_format::{
        DeletesLogHeader, DeletesLogVersion, NeedleHeader, PackFileHeader, pack_filename,
        read_deletes_log_header,
    };

    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("mixed-v1-v2-repo");
    let packs_dir = repo_dir.join("packs");
    std::fs::create_dir_all(&packs_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("tmp")).unwrap();

    // Seed unsealed legacy MRPK0001 pack 1 with v1_keep (seq 1) and v1_del (seq 2).
    let v1_keep = vec![0x1Au8; 3000];
    let v1_keep_sha = sha256_bytes(&v1_keep);
    let v1_keep_id = ObjectId::with_digest(ObjectKind::Data, v1_keep_sha).unwrap();
    let v1_del = vec![0x1Bu8; 100];
    let v1_del_sha = sha256_bytes(&v1_del);
    let v1_del_id = ObjectId::with_digest(ObjectKind::Data, v1_del_sha).unwrap();
    {
        let mut pf = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(packs_dir.join(pack_filename(1)))
            .unwrap();
        pf.write_all(&PackFileHeader::new_v1(1).encode()).unwrap();
        let nh1 = NeedleHeader::new(ObjectKind::Data, 1, v1_keep.len() as u64, v1_keep_sha).unwrap();
        pf.write_all(&nh1.encode_v1().unwrap()).unwrap();
        pf.write_all(&v1_keep).unwrap();
        let nh2 = NeedleHeader::new(ObjectKind::Data, 2, v1_del.len() as u64, v1_del_sha).unwrap();
        pf.write_all(&nh2.encode_v1().unwrap()).unwrap();
        pf.write_all(&v1_del).unwrap();
        pf.sync_data().unwrap();
    }

    // Seed legacy MRDEL001 deletes.log header.
    {
        let mut df = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(repo_dir.join("deletes.log"))
            .unwrap();
        df.write_all(&DeletesLogHeader::new_v1(1).encode_v1()).unwrap();
        df.sync_data().unwrap();
    }

    let cfg = LocalRepoConfig {
        pack_target_size: 4096,
        durability: DurabilityMode::GroupCommit,
        group_commit_window: Duration::ZERO,
        write_lanes: 1,
        stage_mem_limit: 64 * 1024,
        max_upload_size: 64 * 1024 * 1024,
        punch_hole: false,
        punch_hole_min_bytes: 1024 * 1024,
        tombstone_max_age: DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_entries: 2,
    };
    let fd_cache = Arc::new(FdCache::new(32));
    let repo = LocalRepo::open(&repo_dir, cfg, fd_cache).unwrap();

    // Legacy MRPK0001 blobs read cleanly.
    assert_eq!(
        repo.read_blob_range(&v1_keep_id, 0, v1_keep.len() as u64)
            .await
            .unwrap()
            .as_ref(),
        v1_keep.as_slice()
    );
    assert_eq!(
        repo.read_blob_range(&v1_del_id, 0, v1_del.len() as u64)
            .await
            .unwrap()
            .as_ref(),
        v1_del.as_slice()
    );

    // Append new MRPK0002 blobs across separate packs (write_lanes = 1, 3000B each).
    let peer_x = [0xAAu8; 16];
    let peer_y = [0xBBu8; 16];
    let v2_peer = vec![0x2Au8; 3000];
    let v2_peer_id = ObjectId::with_digest(ObjectKind::Data, sha256_bytes(&v2_peer)).unwrap();
    let v2_del_old = vec![0x2Bu8; 3000];
    let v2_del_old_id =
        ObjectId::with_digest(ObjectKind::Data, sha256_bytes(&v2_del_old)).unwrap();
    let v2_del_new = vec![0x2Cu8; 3000];
    let v2_del_new_id =
        ObjectId::with_digest(ObjectKind::Data, sha256_bytes(&v2_del_new)).unwrap();
    let v2_local_keep = vec![0x2Du8; 3000];
    let v2_local_keep_id =
        ObjectId::with_digest(ObjectKind::Data, sha256_bytes(&v2_local_keep)).unwrap();

    repo.put_replicated_blob_bytes(v2_peer_id, &v2_peer, WriteSource::Peer(peer_x))
        .await
        .unwrap();
    repo.put_blob_bytes(v2_del_old_id, &v2_del_old).await.unwrap();
    repo.put_replicated_blob_bytes(v2_del_new_id, &v2_del_new, WriteSource::Peer(peer_y))
        .await
        .unwrap();
    repo.put_blob_bytes(v2_local_keep_id, &v2_local_keep)
        .await
        .unwrap();

    // Deleting v1_del upgrades MRDEL001 -> MRDEL002; deleting v2_del_old & v2_del_new unlinks
    // their empty sealed packs leaving logical vol_id = 0 tombstones.
    assert_eq!(
        repo.delete_blob(&v1_del_id).await.unwrap(),
        v1_del.len() as u64
    );
    let del_v1_seq = repo
        .list_seq_since_for_peer(None, 0, 100)
        .unwrap()
        .2
        .into_iter()
        .find(|e| e.op == SeqEntryOp::Delete && e.sha256 == v1_del_id.id)
        .expect("v1_del Delete entry must exist")
        .seq;
    assert!(del_v1_seq > 0);
    let mut f_hdr = std::fs::File::open(repo_dir.join("deletes.log")).unwrap();
    assert_eq!(
        read_deletes_log_header(&mut f_hdr).unwrap().version,
        DeletesLogVersion::V2
    );
    drop(f_hdr);

    assert_eq!(
        repo.delete_blob(&v2_del_old_id).await.unwrap(),
        v2_del_old.len() as u64
    );
    assert_eq!(
        repo.delete_blob_with_source(&v2_del_new_id, WriteSource::Peer(peer_y))
            .await
            .unwrap(),
        v2_del_new.len() as u64
    );

    // Compact pack 1 (preserves v1_keep seq + drops v1_del needle), then compact deletes.log
    // to convert v1_del into a logical tombstone and trim 3 -> tombstone_max_entries (2).
    repo.compact(
        CompactOptions {
            target_vol_id: None,
            dead_ratio_threshold: 0.0,
            min_reclaimable_bytes: 0,
            seal_active_if_dirty: true,
        },
        CancellationToken::new(),
        None,
    )
    .await
    .unwrap();
    let _ = repo.compact_deletes_log(1).await.unwrap();

    let min_ret_before = repo.min_retained_delete_seq();
    assert_eq!(min_ret_before, del_v1_seq);
    let max_local_before = repo.max_local_seq().unwrap();
    let (_, _, entries_before, _) = repo.list_seq_since_for_peer(None, 0, 100).unwrap();
    assert!(
        entries_before
            .iter()
            .any(|e| e.op == SeqEntryOp::Put && e.sha256 == v1_keep_id.id && e.seq == 1)
    );
    assert!(
        entries_before.iter().any(|e| {
            e.op == SeqEntryOp::Put
                && e.sha256 == v2_peer_id.id
                && e.source == WriteSource::Peer(peer_x)
        })
    );
    assert!(entries_before.iter().any(|e| {
        e.op == SeqEntryOp::Delete
            && e.sha256 == v2_del_old_id.id
            && e.source == WriteSource::Local
    }));
    assert!(entries_before.iter().any(|e| {
        e.op == SeqEntryOp::Delete
            && e.sha256 == v2_del_new_id.id
            && e.source == WriteSource::Peer(peer_y)
    }));
    assert!(
        !entries_before
            .iter()
            .any(|e| e.op == SeqEntryOp::Delete && e.sha256 == v1_del_id.id)
    );

    // Full reindex reconstructs both Put and Delete entries with exact seqs, origins,
    // max_local_seq, and min_retained_delete_seq.
    let _ = repo.reindex().await.unwrap();
    assert_eq!(repo.max_local_seq().unwrap(), max_local_before);
    assert_eq!(repo.min_retained_delete_seq(), min_ret_before);
    let (_, min_ret_after, entries_after, _) = repo.list_seq_since_for_peer(None, 0, 100).unwrap();
    assert_eq!(min_ret_after, min_ret_before);
    assert_eq!(entries_after, entries_before);

    for (id, expected) in [
        (&v1_keep_id, &v1_keep),
        (&v2_peer_id, &v2_peer),
        (&v2_local_keep_id, &v2_local_keep),
    ] {
        assert_eq!(
            repo.read_blob_range(id, 0, expected.len() as u64)
                .await
                .unwrap()
                .as_ref(),
            expected.as_slice()
        );
    }

    repo.close().await.unwrap();
}

// -----------------------------------------------------------------------------
// 15. peer_node_id-keyed state survives peer rename & ML-DSA cert rotation
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_node_id_keyed_state_survives_rename_and_cert_rotation() {
    use crate::storage::peer_state::RepoSyncState;

    let cfg = two_node_cfg_toml(None);
    let c_home = make_cert("home");
    let c_colo = make_cert("colo");
    let (udp_home, addr_home) = bind_udp();
    let p_home = format!(
        "node_name = \"home\"\n\n{}",
        peer_block("colo", &c_colo.sha_hex, None, "bidirectional", "")
    );
    let p_colo = format!(
        "node_name = \"colo\"\n\n{}",
        peer_block("home", &c_home.sha_hex, Some(&addr_home), "bidirectional", "")
    );

    let home = ClusterNode::start(
        "home",
        &p_home,
        Some(&cfg),
        None,
        Some(udp_home),
        c_home.dir.path().to_path_buf(),
        None,
    )
    .await;
    let colo = ClusterNode::start(
        "colo",
        &p_colo,
        Some(&cfg),
        None,
        None,
        c_colo.dir.path().to_path_buf(),
        None,
    )
    .await;
    home.transport
        .wait_connected("colo", Duration::from_secs(5))
        .await
        .unwrap();
    colo.transport
        .wait_connected("home", Duration::from_secs(5))
        .await
        .unwrap();

    let colo_id = colo.node_id();
    let rk = ObjectRepo {
        group: "friends".into(),
        repo: "rrename".into(),
    };
    colo.repl.sync_create_repo(&rk).await.unwrap();
    let (d1, _) = colo
        .put_local_blob(&rk, ObjectKind::Data, b"before-rename")
        .await;
    wait_until(Duration::from_secs(5), || async {
        home.has_blob(&rk, &d1).await
            && home
                .peer_state
                .get_cursor_for_peer(colo_id, "friends", "rrename")
                .unwrap()
                .is_some_and(|c| c.peer_pulled_seq > 0 && c.state == RepoSyncState::Synced)
    })
    .await;

    // Push a config edit so home records a non-zero peer_config_sync entry for colo_id.
    let bob_hash = bcrypt::hash("bob-pw", 4).unwrap();
    let cfg_res = home
        .config_store
        .update_auth_config(0, |doc| {
            doc.users.push(crate::auth::UserConfig {
                name: "bob".to_string(),
                password_hash: bob_hash.clone(),
                can_delete: false,
                can_delete_repo: false,
            });
            Ok(())
        })
        .await
        .unwrap();
    assert!(cfg_res.peer_pushed, "{:?}", cfg_res.peer_push_error);
    wait_until(Duration::from_secs(5), || async {
        colo.auth
            .verify_request("friends", "bob", "bob-pw", RequiredPerm::ReadWrite)
            .await
            .is_ok()
    })
    .await;

    assert_eq!(
        home.peer_state.peer_node_id_by_name("colo").unwrap(),
        Some(colo_id)
    );
    let cursor_before = home
        .peer_state
        .get_cursor_for_peer(colo_id, "friends", "rrename")
        .unwrap()
        .unwrap();
    assert!(cursor_before.peer_pulled_seq > 0);
    let sync_before = home
        .peer_state
        .get_peer_config_sync(colo_id)
        .unwrap()
        .unwrap();
    assert_ne!(sync_before.config_synced_sha256, [0u8; 32]);

    // Stop colo, rotate its ML-DSA cert, and rename "colo" -> "colo-renamed" on home.
    let (disk_colo, _) = colo.stop_preserve_disk().await;
    wait_until(Duration::from_secs(3), || async {
        !home.transport.is_connected("colo")
    })
    .await;

    let c_colo_new = make_cert("colo-renamed");
    assert_ne!(c_colo_new.sha_hex, c_colo.sha_hex);
    let p_home_new_toml = format!(
        "node_name = \"home\"\n\n{}",
        peer_block(
            "colo-renamed",
            &c_colo_new.sha_hex,
            None,
            "bidirectional",
            ""
        )
    );
    let p_home_new = PeersConfig::from_toml_str(&p_home_new_toml).unwrap();
    let cfg_renamed_toml = std::fs::read_to_string(&home.cfg_path)
        .unwrap()
        .replace("\"colo\"", "\"colo-renamed\"");
    let doc_renamed = AuthConfigFile::parse(&cfg_renamed_toml).unwrap();
    let compiled_home_new = CompiledAuth::from_file_doc_with_local_node(
        &doc_renamed,
        &home.root_dir.path().join("data"),
        1024 * 1024,
        AuthCompileDefaults::default(),
        Some("home"),
        Some(&p_home_new),
    )
    .unwrap();
    home.auth.reload(compiled_home_new);
    let diff = home.transport.reload_peers(&p_home_new).await.unwrap();
    assert_eq!(diff.removed, vec!["colo".to_string()]);
    assert_eq!(diff.added, vec!["colo-renamed".to_string()]);
    home.repl.on_peers_reloaded();

    // Restart colo with the rotated cert on the same disk (same node_id).
    let colo2 = ClusterNode::start(
        "colo",
        &p_colo,
        None,
        None,
        None,
        c_colo_new.dir.path().to_path_buf(),
        Some(disk_colo),
    )
    .await;
    assert_eq!(colo2.node_id(), colo_id);
    home.transport
        .wait_connected("colo-renamed", Duration::from_secs(5))
        .await
        .unwrap();

    // Identity, repo_cursors, and peer_config_sync survive intact under colo_id.
    assert_eq!(home.transport.peer_node_id("colo-renamed"), Some(colo_id));
    assert_eq!(home.peer_state.peer_node_id_by_name("colo").unwrap(), None);
    assert_eq!(
        home.peer_state.peer_node_id_by_name("colo-renamed").unwrap(),
        Some(colo_id)
    );
    let cursor_after = home
        .peer_state
        .get_cursor_for_peer(colo_id, "friends", "rrename")
        .unwrap()
        .unwrap();
    assert_eq!(cursor_after.peer_pulled_seq, cursor_before.peer_pulled_seq);
    assert_eq!(cursor_after.state, RepoSyncState::Synced);
    let sync_after = home
        .peer_state
        .get_peer_config_sync(colo_id)
        .unwrap()
        .unwrap();
    assert_eq!(sync_after, sync_before);

    // Incremental replication continues seamlessly without re-bootstrap.
    let (d2, _) = colo2
        .put_local_blob(&rk, ObjectKind::Data, b"after-rename-and-rotate")
        .await;
    wait_until(Duration::from_secs(5), || async {
        home.has_blob(&rk, &d2).await
            && home
                .peer_state
                .get_cursor_for_peer(colo_id, "friends", "rrename")
                .unwrap()
                .is_some_and(|c| c.peer_pulled_seq > cursor_before.peer_pulled_seq)
    })
    .await;

    let metrics = home.repl.metrics_snapshot();
    assert!(
        metrics
            .repos
            .iter()
            .any(|m| m.peer_name == "colo-renamed" && m.peer_node_id == colo_id && m.repo == "rrename")
    );
    assert!(!metrics.repos.iter().any(|m| m.peer_name == "colo"));

    colo2.shutdown().await;
    home.shutdown().await;
}
