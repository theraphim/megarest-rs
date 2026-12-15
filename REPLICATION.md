# `megarest` (Rust) — 2-Node Replication, Stateless S3 Mode, Multi-Tenant Auth, User Portal & `bcachefs` Snapshots

This document specifies the 2-node active-backup replication, post-quantum QUIC peer transport, capability-URL + group-hidden multi-tenant auth, self-service User Portal (`/portal/`), pluggable replicated/S3 `ConfigStore`, S3-native locks, per-group quotas, and direct-ioctl `bcachefs` subvolume snapshot architecture extending [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md).

> **Document Status:** Design specification (planned Phases 7–13 building on the completed single-node Phases 1–6 in [`DESIGN.md`](DESIGN.md)).

---

## 1. Overview, Deployment Profiles & Client Routing

The same `megarest` binary cleanly supports three first-class deployment profiles with zero mandatory feature lock-in:

1. **Canonical single-node mode (`MEGAREST_PEER_ENABLED=false`, default):**
   - Local `.mrpk` packs on any Linux filesystem (`ext4`, `xfs`, `bcachefs`), single-node `backend = "s3"`, or mixed per-group backends — with zero peer configuration, zero `.peer-state.redb` / `megarest peer init`, and zero QUIC listener/certs.
   - Multi-tenant capability URLs (`/t/<token>/{repo}/`), `404` group-hiding Basic Auth, the tenant User Portal (`/portal/`), per-group quotas, `MEGAREST_MIN_FREE_BYTES`, in-UI `config.toml` / `ui-users.toml` editing, and direct-ioctl `bcachefs` snapshots (when on `bcachefs`) all function independently in single-node mode.
2. **2-node Home ↔ Colo local-pack cluster on `bcachefs` (`MEGAREST_PEER_ENABLED=true`):**
   - Two machines (e.g., Home and Colo) running independent `bcachefs` pools and `.mrpk` pack engines, connected over a post-quantum QUIC mTLS peer link, replicating local groups continuously via `seq` cursors while coordinating `DELETE`/repo lifecycle synchronously and keeping `config.toml` + `ui-users.toml` in sync over QUIC.
3. **Stateless multi-frontend S3 mode ("point `megarest` at S3 and that's it"):**
   - Multiple stateless `megarest` instances fronting one S3 bucket/endpoint with S3-native locks (`{prefix}/{repo}/locks/{64hex}`), S3-stored `config.toml` + `ui-users.toml` + shared `ui-session.secret` (with conditional `If-Match` CAS writes) + shared User Portal (`/portal/`), requiring **zero local persistent disk** when all groups use `backend = "s3"`.

```mermaid
flowchart LR
    HomeClients["Home LAN Clients"] -->|"Split-horizon DNS -> Home (failover -> Colo)"| HomeHTTPS["Home: HTTPS /t/{tok}/{repo}/ or /backup/{g}/{r}/"]
    Friends["Friends / External Clients"] -->|"Health-checked DNS -> Colo (failover -> Home)"| ColoHTTPS["Colo: HTTPS /t/{tok}/{repo}/ or /backup/{g}/{r}/"]

    HomeHTTPS --> HomeEngine["Home LocalRepo Engine (.mrpk + index.redb on bcachefs)"]
    ColoHTTPS --> ColoEngine["Colo LocalRepo Engine (.mrpk + index.redb on bcachefs)"]

    HomeEngine <-->|"QUIC mTLS (megarest-peer-v1): ML-DSA-65/87 + ML-KEM-1024"| ColoEngine

    HomeEngine -.->|"RO kernel ioctl snapshots"| HomeSnaps[".snapshots/{group}/{ts}/ (bcachefs)"]
    ColoEngine -.->|"RO kernel ioctl snapshots"| ColoSnaps[".snapshots/{group}/{ts}/ (bcachefs)"]
```

### 1.1 2-Node Topology & Client Failover

- **Per-client / per-repo preferred node with failover:** Both Home and Colo are writable primary targets for their preferred clients (for example, Home LAN machines write to Home at LAN speed; friends write to Colo), and either side seamlessly accepts backups and restores when the peer is down.
- **Stock `restic` / `rustic` compatibility (single URL):** Both nodes expose `/t/<token>/{repo}/` (capability URLs) and `/backup/{group}/{repo}/` (Basic Auth) over HTTPS for a shared hostname (such as `backup.example.com`) using valid certificates hot-reloaded via `DynamicCertResolver`.
  - Home LAN uses split-horizon DNS resolving the shared hostname to Home (falling back to Colo if Home is down).
  - External DNS uses health-checked DNS resolving to Colo, automatically flipping to Home on a Colo outage.
- **Independent storage pools:** Each node maintains its own `.mrpk` pack files, `deletes.log`, and disposable `index.redb` on its own `bcachefs` pool. Compaction (`compact`) and sparse hole-punching (`FALLOC_FL_PUNCH_HOLE`) run locally on each machine without transferring rewritten multi-GiB pack files over the WAN.

### 1.2 Core Guarantees

1. **Zero WAN latency on bulk `POST` uploads:** Client `POST` requests (`data`, `index`, `snapshots`, `keys`) commit locally via `writer_actor` group-commit `fdatasync` and immediately return `200 OK`. Replication runs asynchronously via per-repo `seq` cursors, tolerating a small steady-state loss window (typically seconds) while achieving local disk/LAN upload speeds.
2. **100% backup & restore availability during single-node outages:** Either surviving node serves `GET`, `HEAD`, `LIST`, `locks`, and immutable `POST` uploads when its peer is offline.
3. **Zero chunk-resurrection or split-brain corruption:** Non-lock `DELETE` (`forget` / `prune`), repository creation (`?create=true`), `config` singleton writes, and repository soft-deletes (`DELETE .../{repo}/`) require synchronous peer coordination in 2-node mode and reject with `503 Service Unavailable` when the peer is offline or lagging (overridable only via explicit break-glass standalone mode with `cluster_epoch` fencing).
4. **Zero changes to `.mrpk` or `deletes.log` binary formats:** All replication tracking lives in `index.redb` (`seq_index`) and `$MEGAREST_BASE_PATH/.peer-state.redb`. Existing `.mrpk` (`MRPK0001`/`MRND`/`MRTOC001`/`MRPKEND1`) and `deletes.log` (`MRDEL001`/`MRDL`) files remain 100% compatible.

---

## 2. Post-Quantum QUIC Peer Transport & Authentication (`ALPN = megarest-peer-v1`)

When `MEGAREST_PEER_ENABLED=true`, the two nodes communicate over a dedicated raw `quinn` QUIC listener and dialer (`ALPN = megarest-peer-v1`) directly across the public Internet (or VPN, if configured), completely isolated from the `/backup/` / `/t/` restic HTTP surface and Admin UI.

### 2.1 Cryptographic Suite & `Cargo.toml` Provider Migration

Following the December 2, 2026 NSA/ONCD/CISA advisories and industry migration away from 256-bit elliptic curves (`Ed25519`, `X25519`, `P-256`), `megarest-rs` eliminates 256-bit ECC on the peer transport and migrates its TLS stack from `ring` to **`aws-lc-rs`**:

| Layer | Selection | Notes |
|---|---|---|
| TLS / QUIC provider | `aws-lc-rs` (via `rustls >= 0.23.44`, `tokio-rustls`, `quinn` `rustls-aws-lc-rs`, `reqwest`) | Replaces `ring`; statically linked into the `megarest` binary with zero runtime shared-library dependencies. Also enables post-quantum hybrid key exchange on the main HTTPS listener. |
| Peer identity signatures | **Pinned self-signed ML-DSA-65** (FIPS 204 default) or **ML-DSA-87** | Generated via `megarest peer keygen`. Avoids Ed25519/P-256 and eliminates ACME/public CA expiry fragility on the peer link. |
| Peer key exchange (TLS 1.3) | **ML-KEM** (`SecP384r1MLKEM1024` / `MLKEM1024`, FIPS 203) | Configured explicitly on the peer `aws-lc-rs` `CryptoProvider`; 256-bit curves (`X25519`, `SECP256R1`) are omitted from the peer key-exchange list. |
| Certificate verification | **Mutual TLS (mTLS) + exact leaf SHA-256 pin** | Custom `ServerCertVerifier` and `ClientCertVerifier` verify the TLS 1.3 ML-DSA handshake signature and require `Sha256(leaf_cert_der) == MEGAREST_PEER_CERT_SHA256`. Unauthorized scanners fail at the TLS handshake before any application state is allocated. |

- **Certificate generation (`rcgen`):** `megarest peer keygen` generates a fresh ML-DSA-65 (or `--alg ml-dsa-87`) self-signed X.509 certificate and PKCS#8 private key (`0600`) with a long validity window (e.g., 20 years), printing the node's `MEGAREST_PEER_CERT_SHA256` pin for placement on the peer.
- **X.509 parser extension ([`src/x509.rs`](src/x509.rs)):** Extend `TlsCertInfo` with `sig_alg: String` and `key_alg: String` and add OID recognition for:
  - ML-DSA-44 (`2.16.840.1.101.3.4.3.17`)
  - ML-DSA-65 (`2.16.840.1.101.3.4.3.18`)
  - ML-DSA-87 (`2.16.840.1.101.3.4.3.19`)
  - ECDSA P-384 (`1.3.132.0.34`, `secp384r1`)
  so both HTTPS certificates and peer ML-DSA certificates display accurate algorithm metadata in the Admin UI.

### 2.2 Systemd Packet Socket & Bidirectional NAT-Friendly Connection Lifecycle

Because Home may sit behind residential NAT or a dynamic IP address while Colo has a static public IP:

1. **Systemd packet socket activation (`systemd/megarest-peer@.socket`):**
   - Packaged servers use a dedicated systemd datagram socket unit mirroring `crabfiler-quic@.socket`:
     ```ini
     [Socket]
     ListenDatagram=%I
     Service=megarest.service
     FileDescriptorName=peer-quic
     ```
   - `collect_listeners` in [`src/server.rs`](src/server.rs) inspects `sd_notify::listen_fds_with_names(true)` and matches `FileDescriptorName=peer-quic` (or `SOCK_DGRAM`) to hand the pre-bound `UdpSocket` directly to `quinn::Endpoint::new(...)`.
   - `MEGAREST_LISTEN_PEER_QUIC` remains available as an optional non-systemd/dev UDP bind fallback (`collect_listeners`). A dial-only Home node simply does not enable `megarest-peer@.socket` and sets only `MEGAREST_PEER_ENDPOINT`.
2. **Symmetric bidirectional multiplexing:** Once a single authenticated `quinn::Connection` is established (regardless of which side initiated the UDP dial), **both** nodes start stream accept loops and open outbound bidirectional streams over that same connection.
3. **Dual-dial tie-breaking:** If both nodes dial simultaneously and form two active connections, `Hello`/`HelloAck` compares persistent `node_id` (`[u8; 16]`): the node with the lexicographically higher `node_id` keeps its outbound connection, and the duplicate connection is closed cleanly.
4. **Liveness & migration:** QUIC keepalives fire every `5s` (`max_idle_timeout = 15s`) to keep NAT bindings open; `quinn` connection migration handles Home WAN IP changes mid-connection; reconnect uses exponential backoff (`1s` to `30s`) with jitter.
5. **No head-of-line blocking:** Every RPC and blob transfer uses its own independent QUIC bidirectional stream, so a `PeerDelete` or `Ping` RPC never stalls behind concurrent multi-MiB `FetchBlob` streams.

### 2.3 Wire Framing (`megarest-peer-v1`)

Every bidirectional stream carries one request message from initiator to responder and one response stream back:

```text
+---------------+-------------+-------------------+------------------------------+
| version: u8=1 | op_tag: u8  | header_len: u32le | header_json (UTF-8 JSON)     |
+---------------+-------------+-------------------+------------------------------+
| optional payload bytes (exact length declared in header_json.payload_len)     |
+--------------------------------------------------------------------------------+
```

- Large payloads (`FetchBlob`, `PeerPutConfig`, `PeerLockPut`, `ConfigPush`) stream in **`256 KiB` chunks** directly from pack `pread_exact` / staging files without full-object RAM buffering and validate `Sha256` incrementally.
- `header_len` is bounded (e.g., `<= 16 MiB` for listing headers; bulk listings paginate via `limit` / `after_seq` / `after_key`).

| `op_tag` | Name | Initiator -> Responder | Payload / Response Behavior |
|---|---|---|---|
| `0x01` | `Hello` / `HelloAck` | Connection handshake | Exchanges `protocol_version`, `node_id`, `cluster_epoch`, `standalone_mode`, `config_version`, `config_updated_unix`, `config_origin_node`, `config_sha256`, `ui_users_version`, `ui_users_updated_unix`, `ui_users_origin_node`, `ui_users_sha256`, and `replicated_groups`. Rejects peer on `cluster_epoch` mismatch (sets local/peer state to `NeedsRebootstrap`). |
| `0x02` | `Ping` | Health / RTT probe | Returns timestamp + remote disk `free_bytes` + active sync summary for UI/metrics. |
| `0x03` | `ListRepos` | Discovery / bootstrap | Lists all existing `{group}/{repo}` directories inside replicated local groups (excluding `.trash-*`). |
| `0x04` | `ListSeqSince` | Cursor puller | `{ group, repo, after_seq, limit }`. Returns `max_seq` and ordered `SeqEntry` records (`seq`, `kind`, `sha256`, `payload_len`) where `origin == Local`. |
| `0x05` | `ListKindHashes` | Full-set bootstrap / anti-entropy | `{ group, repo, kind, after_hex, limit }`. Paginated sorted list of `(sha256, payload_len)` (or config digest) for reconciling missing objects. |
| `0x06` | `FetchBlob` | Replication / self-heal | `{ group, repo, kind, sha256_hex }`. Streams `{ ok, payload_len, sha256_hex }` followed by raw blob bytes (`NotFound` mapped cleanly). |
| `0x07` | `SeqNotify` | Push wake-up hint | `{ group, repo, max_local_seq }`. Coalesced hint waking the peer's puller immediately instead of waiting for poll interval. |
| `0x10` | `PeerDelete` | Sync non-lock `DELETE` | `{ group, repo, kind, sha256_hex, expected_peer_max_seq }`. Verifies peer `max_local_seq <= expected_peer_max_seq` (no unseen concurrent local writes) and commits durable tombstone (`deletes.log` `fdatasync`). |
| `0x11` | `PeerCreateRepo` | Sync `POST ?create=true` | `{ group, repo }`. Creates `{group}/{repo}` on peer or succeeds idempotently if identical empty repo exists. |
| `0x12` | `PeerPutConfig` | Sync `POST /config` | `{ group, repo, expected_seq, payload_len, sha256_hex }` + raw `config` bytes. Ensures identical singleton `config` across both nodes. |
| `0x13` | `PeerSoftDeleteRepo` | Sync `DELETE .../{repo}/` | `{ group, repo }`. Atomically renames peer `{group}/{repo}` -> `.trash-{repo}-{unixnano}`; returns `409` if peer repo has active refs/compaction. |
| `0x20` | `PeerLockPut` | Online lock mirror | `{ group, repo, sha256_hex, payload_len }` + lock bytes. |
| `0x21` | `PeerLockDelete` | Online lock mirror | `{ group, repo, sha256_hex }`. |
| `0x22` | `PeerLockList` | Online lock visibility | `{ group, repo }` -> list of peer lock `64hex` IDs. |
| `0x23` | `PeerLockGet` | Online lock fallback | `{ group, repo, sha256_hex }` -> raw lock bytes when lock resides only on peer. |
| `0x30` | `ConfigPush` | Replicated TOML config | `{ target: "config" \| "ui_users", version, updated_unix, origin_node, prev_sha256, payload_len, sha256_hex }` + raw TOML bytes. |

---

## 3. Storage Metadata Extensions (`.mrpk`-Compatible)

### 3.1 Immutable On-Disk Pack & Tombstone Formats

The binary formats in [`src/storage/pack_format.rs`](src/storage/pack_format.rs) (`MRPK0001` pack header, 64-byte `MRND` needle header, `MRTOC001` / `MRPKEND1` footer, and `MRDEL001` / `MRDL` `deletes.log`) remain **completely unchanged**. Because every `NeedleHeader` and `TocEntry` already carries `seq: u64`, replication introduces zero pack migration overhead.

### 3.2 `index.redb` Schema v2 (`INDEX_SCHEMA_VERSION = 2`)

[`src/storage/redb_index.rs`](src/storage/redb_index.rs) bumps `INDEX_SCHEMA_VERSION` from `1` to `2` (automatically triggering a `< 2s` TOC-only rebuild of existing v1 `index.redb` files on first open) and adds one derived table:

| Table | Key | Value | Purpose |
|---|---|---|---|
| `seq_index` | `u64` (`seq`) | `[origin: u8][kind: u8][id_len: u8][sha256: 0\|32B]` (`3` bytes for `config`, `35` bytes otherwise) | Ordered delta feed for `ListSeqSince`. `origin = 0` (`Local`) for client writes; `origin = 1` (`Replicated`) for blobs pulled from peer (suppressing echo loops). |

Key invariants on `seq_index`:
- **Write atomicity:** `writer_actor` inserts `(seq -> entry)` in the same `redb` write transaction that updates `blobs`, `packs`, and `meta.watermark`. When `DeleteBlob` deletes a blob, its `seq_index` entry is pruned (or skipped during `ListSeqSince` if absent from `blobs`).
- **Compaction neutrality:** `CompactSwap` preserves `loc.seq` on rewritten needles (already enforced in [`src/storage/local_repo.rs`](src/storage/local_repo.rs)) and never mutates `seq_index` or generates new `Local` sequence numbers, so local compaction never triggers WAN re-replication.
- **Disposable rebuild behavior:** On a full `index.redb` rebuild from `.mrpk` TOCs (`full_reindex`), `seq_index` is repopulated from surviving needles' `seq` values with `origin = Local`. Because `ListSeqSince` consumer pulls skip any `(kind, sha256)` already present on the peer, a post-reindex scan at worst performs fast metadata hash comparison rather than transferring payloads.

### 3.3 Cluster State Database (`$MEGAREST_BASE_PATH/.peer-state.redb`)

Used **only when `MEGAREST_PEER_ENABLED=true`** and stored inside `$MEGAREST_BASE_PATH`, `.peer-state.redb` persists cluster identity, fencing state, config/ui-users replication metadata, and per-repo pull progress:

| Table | Key | Value | Purpose |
|---|---|---|---|
| `cluster_meta` | `&str` | Binary / JSON value | Stores `node_id: [u8; 16]`, `cluster_epoch: u64` (starts at `1`), `standalone_mode: bool`, `init_dev: u64` (device ID guard), `config_version: u64`, `config_updated_unix: u64`, `config_origin_node: [u8; 16]`, `config_sha256: [u8; 32]`, `config_conflict: bool`, and matching `ui_users_{version,updated_unix,origin_node,sha256,conflict}` fields. |
| `repo_cursors` | `[group]\0[repo]` | `PeerRepoCursor` | Tracks `peer_pulled_seq: u64` (highest remote `seq` applied locally), `peer_acked_seq: u64` (last `local_seq` confirmed pulled by peer), `last_full_reconcile_unix: u64`, `last_sync_unix: u64`, and `state` (`Synced` \| `CatchingUp` \| `Bootstrapping` \| `NeedsRebootstrap`). |

### 3.4 Unmounted-Disk Safety Guard

When `MEGAREST_PEER_ENABLED=true`, an operator runs `megarest peer init` once after mounting the `bcachefs` storage pool at `$MEGAREST_BASE_PATH`. This creates `.peer-state.redb` (generating `node_id` and recording `stat().st_dev` / `fs_uuid` metadata). On every `serve` startup with `MEGAREST_PEER_ENABLED=true`:
- If `$MEGAREST_BASE_PATH/.peer-state.redb` is missing, `megarest` **fails startup immediately** with an actionable error instead of treating an empty mountpoint on `/` as a blank replica and pulling terabytes onto the root filesystem.
- An explicitly initialized empty disk *with* `.peer-state.redb` triggers automatic empty-disk bootstrap cleanly.
- Single-node deployments (`MEGAREST_PEER_ENABLED=false`) never check or create `.peer-state.redb`.

---

## 4. Replication Engine & Consistency Protocol

### 4.1 Consistency Truth Table

For replicated groups (`backend = "local"`, `replicate = true`, and `MEGAREST_PEER_ENABLED=true`), applying identically whether accessed via `/t/<token>/{repo}/...` or `/backup/{group}/{repo}/...`:

| HTTP Operation | Peer Online & Repo Caught Up | Peer Offline or Repo Lagging | Break-Glass Standalone Mode |
|---|---|---|---|
| `GET` / `HEAD` / `LIST` (all non-lock kinds) | Local (`200` / `206` / `404`); auto-heals from peer on local `EIO` or SHA-256 mismatch | Local (`200` / `206` / `404`) | Local (`200` / `206` / `404`) |
| `POST` (`data`, `index`, `snapshots`, `keys`) | Local commit (`origin=Local`) -> `200 OK`; streamed async over QUIC | Local commit (`origin=Local`) -> `200 OK`; queued via `seq_index` | Local commit -> `200 OK` |
| `POST` / `DELETE` / `LIST` on `locks/*` | Best-effort mirror `POST`/`DELETE` (`2s` timeout); `LIST` unions local + peer; `GET` falls back to peer | Local-only `locks` (safe: non-lock `DELETE` is blocked) | Local-only `locks` |
| `DELETE` (`data`, `index`, `snapshots`, `keys`, `config`) | **Synchronous peer-first delete** (`PeerDelete` then local `DeleteBlob` -> `200 OK` / `404`) | **`503 Service Unavailable`** (`Retry-After: 30`) | Local delete -> `200 OK` (bumps `cluster_epoch` at activation) |
| `POST .../{repo}/?create=true` | **Synchronous `PeerCreateRepo`** then local create -> `200 OK` | **`503 Service Unavailable`** | Local create -> `200 OK` |
| `POST .../{repo}/config` | **Synchronous `PeerPutConfig`** then local write -> `200 OK` | **`503 Service Unavailable`** | Local write -> `200 OK` |
| `DELETE .../{repo}/` (soft-delete) | **Synchronous `PeerSoftDeleteRepo`** then local `.trash-*` rename (`409` if busy on either) | **`503 Service Unavailable`** | Local `.trash-*` rename -> `200 OK` |

Non-replicated local groups (`replicate = false`), single-node instances (`MEGAREST_PEER_ENABLED=false`), and S3-backed groups (`backend = "s3"`) never replicate or consult the peer and retain pure single-node / stateless S3 behavior.

### 4.2 Continuous Async Pull & Consistent-Prefix Ordering

Every replicated repo runs a coalesced pull pipeline driven by `SeqNotify` (and a fallback `30s` sweep timer when connected):

```mermaid
sequenceDiagram
    participant C as Restic Client
    participant A as Node A (Preferred)
    participant B as Node B (Peer)

    C->>A: POST data/abc... (chunk)
    A->>A: fdatasync .mrpk (seq=101, origin=Local)
    A-->>C: 200 OK
    A-)B: SeqNotify (repo, max_local_seq=101)
    B->>A: ListSeqSince(after_seq=100)
    A-->>B: [{seq:101, kind:data, sha:abc}, {seq:102, kind:index, sha:def}, {seq:103, kind:snapshots, sha:999}]
    B->>B: Filter out locally existing (kind, sha256)
    par Concurrent Data/Keys Fetch (MEGAREST_PEER_CONCURRENCY, rate-limited)
        B->>A: FetchBlob(data/abc)
        A-->>B: raw bytes (streamed & SHA-256 verified)
        B->>B: PutReplicatedBlob(origin=Replicated)
    end
    Note over B: Consistent-Prefix Barrier: all data/keys < 102 durable before index/snapshots
    B->>A: FetchBlob(index/def) then FetchBlob(snapshots/999)
    B->>B: Commit index/snapshots & advance peer_pulled_seq = 103
```

Key design details:
1. **Echo suppression:** Blobs written by replication use `PutReplicatedBlob` (`origin = Replicated`), so they never appear in `ListSeqSince` responses and never bounce back to the sender.
2. **Consistent-prefix ordering barrier:** Within a `ListSeqSince` batch, `Data` and `Keys` blobs transfer concurrently (up to `MEGAREST_PEER_CONCURRENCY`, default `16`) subject to the token-bucket rate limiter (`MEGAREST_PEER_MAX_BANDWIDTH`). `Index`, `Snapshots`, and `Config` entries wait behind a barrier until **every** lower-`seq` `Data` and `Keys` entry has committed locally. Thus, if Node A dies mid-backup, Node B always holds a consistent prefix (no `snapshot` or `index` pointing at missing `data` packs).
3. **Resilient partial-batch progress:** `peer_pulled_seq` advances only through the highest contiguous `seq` whose barrier is satisfied.
4. **Inbound replication quota exemption:** Incoming replicated objects bypass per-group `quota` checks (subject only to `MEGAREST_MIN_FREE_BYTES`) so a group that exceeded quota during a partition still converges without deadlocking replication.

### 4.3 Synchronous Peer-First Non-Lock `DELETE`

To guarantee that an un-replicated tombstone can never vanish in a crash and later corrupt a restic repository:

1. HTTP handler acquires a per-repo async `sync_delete_lock` (preventing concurrent local `POST`/`DELETE` mutations from racing the catch-up check).
2. Verifies the QUIC peer is connected, epochs match, and **both directions** of `(group, repo)` are caught up (`local.peer_pulled_seq >= peer.max_local_seq` and `peer_acked_seq >= local.max_local_seq`). If behind, waits up to `MEGAREST_PEER_SYNC_TIMEOUT` (`5s` default) while triggering an immediate pull/push flush; on timeout or disconnect, returns **`503 Service Unavailable`** with `Retry-After: 30`.
3. Sends `PeerDelete { group, repo, kind, sha256_hex, expected_peer_max_seq }` over QUIC:
   - Peer checks its own `sync_delete_lock`, confirms no unseen local writes exist (`peer.max_local_seq <= expected_peer_max_seq`), and executes durable `DeleteBlob` (`deletes.log` `fdatasync`).
   - Returns `Deleted` or `NotFound` (both are safe if local also matches) or `Conflict` (if peer raced ahead, re-sync and retry/reject `503`).
4. Local node executes `writer_actor` `DeleteBlob` (`deletes.log` `fdatasync`) and returns **`200 OK`** (or `404` if missing on both).

**Crash safety proof:** Because the peer commits its tombstone *before* the local node commits its tombstone or replies `200 OK` to `restic`/`rustic`:
- Crash before peer commit -> neither node deleted the blob (clean retry by `restic prune`).
- Crash after peer commit, before local commit -> `restic prune` failed/retried; meanwhile peer has already deleted it, and anti-entropy / retry converges cleanly. Because `restic` only deletes `data` packs *after* writing and indexing snapshots that no longer reference them, the peer has already committed those newer snapshots/indexes before `PeerDelete` passed the catch-up barrier.
- **No un-replicated tombstones can ever exist on a surviving node.**

### 4.4 Online `locks/*` Visibility

When both nodes are online, `restic`/`rustic` locks remain visible across both nodes to eliminate a `backup` on Home racing a `forget --prune` on Colo during a DNS failover transition:
- `POST /locks/{id}`: commits locally, then mirrors via `PeerLockPut` (`2s` timeout; logged warning if peer misses, since non-lock `DELETE` still checks full peer health).
- `DELETE /locks/{id}`: deletes locally and sends `PeerLockDelete` (`404` only if absent on *both* nodes).
- `GET /locks/`: merges sorted union of local locks and `PeerLockList` (falling back to local-only when peer is offline).
- `GET /locks/{id}`: checks local `locks` table, falling back to `PeerLockGet` when online.

### 4.5 Disaster Recovery, Epoch Fencing & Self-Healing

1. **Automatic empty-disk bootstrap:** When a newly initialized node (`.peer-state.redb` exists, local replicated repo set is empty) connects to its peer, it calls `ListRepos` and creates missing local repos marked `sync_state = Bootstrapping`. For each repo, it runs a full-set diff via `ListKindHashes` in strict dependency order (`config` -> `keys` -> `data` -> `index` -> `snapshots`), then marks `peer_pulled_seq = peer.max_local_seq` and transitions to `Synced`.
2. **Periodic anti-entropy reconciliation:** Every `MEGAREST_PEER_RECONCILE_INTERVAL` (`24h` default, jittered) or on operator trigger (`megarest peer resync` / UI button), nodes exchange sorted `ListKindHashes` pages for replicated repos to detect and repair any missing objects missed by cursor bugs or manual offline edits.
3. **Break-glass standalone mode & `cluster_epoch` fencing:**
   - If one machine suffers permanent hardware loss, the operator triggers `megarest peer break-glass` (or Admin UI typed confirmation `"ENABLE STANDALONE MODE"`).
   - This atomically increments `cluster_epoch` (`epoch + 1`) and sets `standalone_mode = true` in `.peer-state.redb`, re-enabling `DELETE`, `?create=true`, `/config`, and repo soft-delete on the surviving node.
   - If the old "dead" machine ever boots later with a stale `cluster_epoch < peer.cluster_epoch`, `Hello`/`HelloAck` detects the mismatch, **refuses all replication and sync RPCs**, and places the stale node into `NeedsRebootstrap` (exposed in `/status`, `/peer`, and Prometheus). The operator must explicitly reconcile or run `megarest peer rebootstrap` (which wipes/resyncs from the higher-epoch peer and adopts the new `cluster_epoch`) so stale pre-prune blobs can never silently resurrect.
4. **Automatic read-time & `verify` self-healing:**
   - During local `GET` / `Range` reads or `verify` / background compaction on a replicated repo, if `bcachefs` returns `EIO` (checksum failure on a non-redundant disk) or SHA-256 verification fails while the peer is online and has a matching `cluster_epoch`:
     1. Fetch the object from the peer via `FetchBlob`.
     2. Verify `Sha256(bytes) == expected_sha256`.
     3. Append a fresh verified needle via `writer_actor` (`origin = Replicated`) and append a tombstone for the corrupt `(old_vol_id, old_needle_offset)` in `deletes.log` (never reading the corrupt disk offset again).
     4. Evict stale entries from `FdCache` and `S3FifoCache`, log a `tracing::warn!` repair event, increment `megarest_peer_healed_blobs_total`, and serve the client request transparently (`200` / `206`).

### 4.6 Strict Lock Hierarchy (Zero Deadlocks)

Extending the invariant in [`DESIGN.md`](DESIGN.md):

```text
sync_delete_lock (async) -> compact_lock -> writer_actor -> io_lock.read() / io_lock.write()
```

- **Hard rule:** Neither `writer_actor` nor `io_lock` (`.read()` or `.write()`) is **ever** held across any QUIC network RPC or `.await` point. Synchronous peer RPCs (`PeerDelete`, `PeerCreateRepo`, `PeerPutConfig`, `PeerSoftDeleteRepo`) finish *before* acquiring `compact_lock` / submitting to `writer_actor`.

---

## 5. Multi-Tenant Auth, Pluggable `ConfigStore`, S3-Native Locks & Quotas

### 5.1 Multi-Tenant Auth: Capability URLs + Hardened Basic Auth

To give friends a friction-free backup experience and ensure zero cross-tenant information leaks, `megarest` supports **two complementary stock-client authentication methods** routing into the exact same group/repo engine:

#### A. Opaque Capability URLs (`/t/<token>/{repo}/{path...}`) — Recommended for Friends

- You generate a scoped capability token for a friend's group (`[[groups.<name>.tokens]]` in `config.toml`) and hand them a single standard `rest:` URL:
  ```text
  rest:https://backup.example.com/t/mr1_9fK3vX8pL2qR7wZ4nM6bT1cY5hJ0dS2a/laptop/
  ```
- **Zero client friction:** Works natively in stock `restic`, `rustic`, Backrest, and Vorta with no username/password, no URL-encoding headaches, and no custom header flags. You can issue separate tokens per device or role (e.g. an append-only backup token with `can_delete = false` vs. a prune token with `can_delete = true`).
- **Complete tenant isolation:** `{group}` does not appear in the URL path at all, making other groups structurally unaddressable. Unknown, revoked, or expired tokens — or tokens scoped to specific `repos` hitting an unlisted repo — return **`404 Not Found`** (never `401` + `WWW-Authenticate: Basic`).
- **Constant-time `O(1)` lookup:** Tokens carry a prefix (`mr1_`) + 192 bits of entropy (`base64url` no-pad); `config.toml` stores only `token_hash = "<64-hex sha256(raw_token)>"`. Requests hash the presented token and look it up in `AuthStore` with zero bcrypt CPU overhead (verified with constant-time comparison).
- **Mandatory log & telemetry redaction:** [`src/http/telemetry.rs`](src/http/telemetry.rs), `tracing` spans, Prometheus labels, and Admin UI `/requests` MUST scrub `/t/<token>/...` to `/t/[redacted]/...` before recording or printing. Any reverse proxy in front of `megarest` should be configured not to log raw `/t/` request paths.
- **Route separation:** Capability URLs use `/t/<token>/{repo}/{path...}` while Basic Auth stays strictly on `/backup/{group}/{repo}/{path...}`. We deliberately do **not** overload `/backup/{repo}/` so group and repo paths never collide.

#### B. Hardened Group-Hidden Basic Auth (`/backup/{group}/{repo}/{path...}`)

Fixes the existing group-enumeration oracle in [`src/http/handlers.rs`](src/http/handlers.rs) and [`src/auth/mod.rs`](src/auth/mod.rs):
- **Cross-group invisibility (`404 Not Found`):** If an authenticated group-scoped user probes another existing group (e.g., Alice's valid credentials against `/backup/bob/repo/`), `megarest` returns **`404 Not Found`** — completely indistinguishable from a non-existent group.
- **External scanner defense:** If credentials are invalid or the username does not exist, `verify_request` runs constant-time dummy bcrypt regardless of whether `{group}` exists in `config.toml`, returning a uniform **`403 Forbidden`** (or `401 Unauthorized` when the `Authorization: Basic` header is missing). Scanners can no longer distinguish existing vs. non-existing groups by status code or latency.
- **Intra-group `403`:** `403 Forbidden` is returned to an authenticated tenant only for intra-group permission denials (`DELETE` without `can_delete`, repo delete without `can_delete_repo`, or immutable object overwrite).

### 5.2 Extended `config.toml` Schema (`#[serde(deny_unknown_fields)]`)

[`src/auth/mod.rs`](src/auth/mod.rs) extends `AuthConfigFile`, `DefaultConfig`, and `GroupConfig` while preserving strict `#[serde(deny_unknown_fields)]` validation and full backward compatibility with existing single-node configs:

```toml
[meta]
version = 12
updated_unix = 1796694000
origin_node = "a1b2c3d4e5f60718293a4b5c6d7e8f90"

[[users]]
name = "backup-admin"
password_hash = "$2b$12$..."
can_delete = true
can_delete_repo = true

# Human User Portal accounts (cannot authenticate to /backup/ or /t/)
[[portal_users]]
username = "alice"
password_hash = "$2b$12$..."    # bcrypt-only; optional when SSO-only
groups = ["friends-alice"]      # 1+ declared groups; validated at compile time
identities = [                  # pre-authorized SSO allowlist (email requires verified=true)
  "google:alice@gmail.com",
  "github:alicehandle",
]
pinned_identities = [           # immutable provider IDs auto-pinned on first match / invite redeem
  "google:sub:108239401234567890",
  "github:id:42195",
]

# Multi-provider OAuth2 / OIDC identity providers for /portal/
[[portal_providers]]
id = "google"                   # URL slug: /portal/auth/google/{start,callback}
kind = "google"                 # "oidc" | "google" | "github"
display_name = "Google"
client_id = "12345-abc.apps.googleusercontent.com"
client_secret_env = "MEGAREST_SSO_GOOGLE_SECRET" # or client_secret_file / client_secret

[[portal_providers]]
id = "github"
kind = "github"
display_name = "GitHub"
client_id = "Ov23liAbCdEf1234"
client_secret_file = "/etc/megarest/github-oauth.secret"

# Optional private OIDC provider (groups_claim / group_prefix allowed ONLY for kind = "oidc")
# [[portal_providers]]
# id = "authentik"
# kind = "oidc"
# display_name = "Homelab SSO"
# issuer = "https://auth.example.com/application/o/megarest/"
# client_id = "..."
# client_secret_env = "MEGAREST_SSO_AUTHENTIK_SECRET"
# groups_claim = "groups"
# group_prefix = "megarest:"

# Pending single-use friend invite links (/portal/invite/<secret>)
[[portal_invites]]
id = "inv-alice-01"
token_hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
username = "alice"
groups = ["friends-alice"]
expires_unix = 1796953200       # mandatory TTL (default 72h, max 30d)

[default]
backend = "local"               # or "s3"
pack_target_size = "1GiB"
replicate = true                # default true for backend = "local"; S3 never replicates
snapshot_schedule = "6h"        # optional managed bcachefs snapshot interval
snapshot_retention = "7d:28,30d:12"

[groups.friends-alice]
quota = "2TiB"                  # optional logical_bytes ceiling for this group
# Inherits replicate = true, snapshot_schedule, snapshot_retention from [default]

[[groups.friends-alice.tokens]]
id = "alice-laptop-append"
token_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
can_delete = false
can_delete_repo = false
# Optional restrictions:
# repos = ["laptop"]            # empty / omitted = all repos in group
# expires_unix = 1830297600

[groups.scratch]
replicate = false               # opt out of Home <-> Colo replication
snapshot_schedule = "off"       # opt out of bcachefs snapshots
quota = "250GiB"
```

Field resolution rules:
- `replicate`: `GroupConfig.replicate` -> `DefaultConfig.replicate` -> `true` (when effective backend is `Local`). Setting `replicate = true` on a `backend = "s3"` group is rejected at config validation time.
- `quota`: `Option<String>` parsed via `parse_bytes` into `Option<u64>` (`GroupConfig.quota` -> `DefaultConfig.quota` -> `None`). Enforced against the sum of `RepoStats.logical_bytes` across non-trash repos in `{group}`.
- `snapshot_schedule` & `snapshot_retention`: parsed durations / tiered keep specs (`GroupConfig` -> `DefaultConfig` -> `MEGAREST_BCACHEFS_*` env defaults).
- `[[portal_users]]`, `[[portal_providers]]`, and `[[portal_invites]]` isolation & validation:
  - Portal usernames are `LOWER(BTRIM(username))` normalized and globally unique; every entry in `groups` must reference a declared `[groups.<name>]`; `password_hash` (when present) must be valid bcrypt. Portal accounts are **never** accepted on `/backup/` or `/t/`, and machine backup credentials (`[[groups.<g>.users]]`, `[[groups.<g>.tokens]]`) are **never** accepted on `/portal/login`.
  - In each `[[portal_providers]]` block, `id` must match `^[a-z0-9][a-z0-9_-]{0,63}$` and be unique; `client_secret`, `client_secret_file`, and `client_secret_env` are mutually exclusive; `issuer` is required for `kind = "oidc"` (and disallowed on `google`/`github`); `groups_claim` and `group_prefix` are **rejected at validation time** on public `kind = "google"` and `kind = "github"` so public IdPs can never auto-grant group access.
  - `[[portal_users]].identities` / `pinned_identities` use normalized `<provider_id>:<value>` / `<provider_id>:{sub|id}:<immutable_id>` allowlist keys (`LOWER` normalized for email/handle values); on a user's first verified login matching `identities`, `megarest` atomically pins the immutable provider subject/numeric ID into `pinned_identities` via `ConfigStore` (preventing later GitHub username-rename hijacking).
  - Each `[[portal_invites]]` entry requires a unique SHA-256 `token_hash` (of a 192-bit random `mri1_<base64url>` secret), non-empty declared `groups`, and a non-zero `expires_unix` bounded by `30d`. Invites are strictly single-use and purged upon redemption or expiration.
- **S3 config-store credential inheritance:** When `MEGAREST_CONFIG_S3_BUCKET` is configured, `[default]` (and any group with `backend = "s3"`) inherits S3 endpoint, bucket, region, credentials, TLS CA, and path-style defaults from `MEGAREST_CONFIG_S3_*` unless explicitly overridden in TOML. Setting `s3_prefix` remains disallowed in `[default]` so groups stay isolated under `{group}/`.

### 5.3 Pluggable `ConfigStore` (`config.toml`, `ui-users.toml` & `ui-session.secret`)

Both `AuthStore` (`config.toml`) and `UiUsersStore` (`ui-users.toml`) read and persist through a unified `ConfigStore` trait with three deployment-driven backends:

1. **Local File (canonical single-node default):**
   - Reads and atomically writes `$MEGAREST_AUTH_CONFIG_FILE` and `$MEGAREST_UI_USERS_FILE` (`SIGHUP` / UI reload / `megarest config` / `megarest ui-user`).
2. **Local File + QUIC Replication (2-node Home ↔ Colo local cluster):**
   - Edits made via Admin UI, User Portal self-service (e.g. token minting/password changes), or `megarest config` / `megarest ui-user` increment `[meta].version` (`max(local, peer) + 1`), update `updated_unix` + `origin_node`, persist locally, and push `ConfigPush { target: "config" | "ui_users", ... }` over QUIC (works even while offline).
   - Receiver validates with `CompiledAuth::compile` / `UiUsersStore::parse` before touching disk, persists atomically, updates `.peer-state.redb`, and triggers `Reloader`.
   - **Partition concurrent-edit conflict detection:** If both nodes independently edited `config.toml` (or `ui-users.toml`) while partitioned (`prev_sha256` mismatch), the higher `(version, updated_unix, origin_node)` wins, the displaced file is saved as `*.conflict-{unix}`, and `config_conflict` / `ui_users_conflict` raises an Admin UI banner + Prometheus alert until cleared.
   - **Systemd writeability:** Add `ReadWritePaths=/etc/megarest` to [`systemd/megarest.service`](systemd/megarest.service) and package `/etc/megarest` (`0750 megarest:megarest`) and `/etc/megarest/{config,ui-users}.toml` (`0640 megarest:megarest`) in [`megarest.spec`](megarest.spec) so both the daemon and root-run CLI share write access safely.
   - **Failover portal sessions:** Setting the same `MEGAREST_PORTAL_SESSION_SECRET` on both nodes (or sharing via peer state) keeps friend browser sessions valid across Colo ↔ Home failover.
3. **S3-Backed `ConfigStore` (stateless multi-frontend S3 mode):**
   - Activated when `MEGAREST_CONFIG_S3_BUCKET` (and endpoint/creds) are set.
   - Stores `s3://{bucket}/{prefix}/config.toml` and `s3://{bucket}/{prefix}/ui-users.toml` (default prefix `_megarest`).
   - **Zero local disk required:** When `MEGAREST_CONFIG_S3_BUCKET` is set, `MEGAREST_PEER_ENABLED=false`, and all configured groups use `backend = "s3"`, `$MEGAREST_BASE_PATH` does not need to exist or be mounted; `/healthz` probes S3 config-store reachability instead of `statvfs($MEGAREST_BASE_PATH)`.
   - **Conditional CAS (`If-Match: <ETag>`):** UI, Portal, and CLI writes read the object + `ETag`, bump `[meta].version`, and write via `object_store` `PutMode::Update(UpdateVersion { e_tag, .. })`. Concurrent edits across frontends fail cleanly on `412 Precondition Failed` (auto-retrying safe non-conflicting changes or returning an explicit conflict error) instead of silently overwriting.
   - **Automatic ETag polling:** Every frontend performs a cheap `HEAD` every `MEGAREST_CONFIG_S3_POLL_INTERVAL` (`15s` default), downloading and hot-reloading `AuthStore` / `UiUsersStore` whenever `ETag` changes (retaining the last valid compiled state in RAM across transient S3 outages).
   - **Shared UI & Portal session secret:** When `MEGAREST_UI_SESSION_SECRET` / `_FILE` is unset in S3-config mode, frontends coordinate once to create `s3://{bucket}/{prefix}/ui-session.secret` via `PutMode::Create` (`If-None-Match: *`, falling back to `GET` on `AlreadyExists`), so load-balanced Admin UI cookies work across all frontends without extra config. When `MEGAREST_PORTAL_SESSION_SECRET` / `_FILE` is also unset in S3-config mode, the User Portal derives its signing key from that same shared secret using a distinct domain-separation prefix (`SHA256("megarest-portal-session-v1\0" || secret)`), so Admin and Portal cookies still cannot cross-authenticate while surviving load balancing seamlessly.

### 5.4 S3-Native Locks (Replacing `.s3-locks.redb`)

To make `backend = "s3"` 100% stateless across multiple `megarest` frontends and directly compatible with native `restic -r s3:...`:
- **Remove `$MEGAREST_BASE_PATH/.s3-locks.redb`** (`S3LocksStore` in [`src/storage/s3_repo.rs`](src/storage/s3_repo.rs)).
- Route `ObjectKind::Locks` on S3 groups directly to S3 object storage at:
  ```text
  s3://{bucket}/{prefix}/{repo}/locks/{64hex}
  ```
- Enforce `PutMode::Create` (`If-None-Match: *`) on lock `POST` (preserving `403` on collision), standard `store.list` / `store.get` / `store.delete` (`Error::NotFound` -> `404`), and **bypass `S3FifoCache`** for `ObjectKind::Locks` so lock visibility across frontends is always fresh.

### 5.5 Friend Quotas & Disk-Full Guard

- **Global free-space floor (`MEGAREST_MIN_FREE_BYTES`, default `10GiB`, `0` disables):**
  - On `bcachefs`, reads `free_now` from `BCH_IOCTL_QUERY_ACCOUNTING_v2` (capturing true allocator headroom across RAID/replica policies), falling back to `statvfs($MEGAREST_BASE_PATH)` on other local filesystems (cached ~`1s`, refreshed on writes). Ignored in zero-disk S3-only mode.
- **Per-group quota (`quota`):** Checked against the group's cached aggregate `logical_bytes` across non-trash repos.
  - *Multi-frontend S3 note:* On shared S3 buckets without local storage, each frontend's cached `RepoStats` refreshes every `MEGAREST_S3_STATS_REFRESH_INTERVAL` (`5m` default), making cross-frontend S3 quotas soft/approximate within that refresh window.
- **Degraded behavior (`507 Insufficient Storage`):**
  - When `group_logical_bytes + upload_len > group_quota` **or** `available_bytes.saturating_sub(upload_len) < min_free_bytes`:
    - Client `POST` of **`data`** blobs fails immediately with **`507 Insufficient Storage`**.
    - **`locks`**, **`DELETE`** (all kinds), **`GET` / `HEAD` / `LIST`**, and small **`config` / `keys` / `index` / `snapshots`** writes (`<= 64 MiB` total prune headroom while over quota, blocked only if local disk drops critically `< min_free_bytes / 4`) remain **allowed** so friends can run `restic forget --prune` to reclaim space back under quota.
  - Inbound peer replication (`PutReplicatedBlob`) ignores per-group `quota` and enforces only `MEGAREST_MIN_FREE_BYTES`, preventing split-brain replication stalls if a friend exceeded quota while partitioned.

---

## 6. Managed `bcachefs` Subvolume Snapshots via Direct Kernel IOCTLs

Even when a friend has `can_delete = true` (or their client machine is compromised by ransomware running `restic forget --prune`), `megarest` protects historical backups with **immutable read-only `bcachefs` snapshots stored outside the `/backup/` and `/t/` API namespaces** — managed directly via Linux kernel `ioctl` calls with zero external `bcachefs` CLI subprocesses.

### 6.1 Subvolume & Snapshot Layout

```text
$MEGAREST_BASE_PATH/                     # Mounted bcachefs filesystem
  .peer-state.redb                       # Only when MEGAREST_PEER_ENABLED=true
  .snapshots/                            # Unreachable via client HTTP API (leading '.')
    {group}/
      20261208T020000Z/                  # Read-only subvolume snapshot via BCH_IOCTL_SUBVOLUME_CREATE
        {repo}/
          packs/*.mrpk
          deletes.log
  {group}/                               # bcachefs subvolume
    {repo}/
      packs/*.mrpk
      deletes.log
      index.redb
    .trash-{repo}-{unixnano}/            # Intra-subvolume atomic rename works unchanged!
```

Why **per-group subvolumes**:
- **Zero disruption to existing repo lifecycle:** Soft-deleting a repo (`{group}/{repo}` -> `{group}/.trash-{repo}-{unixnano}`) remains an atomic intra-subvolume `rename` (`renameat2(RENAME_NOREPLACE)`) and trash purge calls normal `remove_dir_all`.
- **Per-group isolation & opt-out:** Scratch groups (`snapshot_schedule = "off"`) stay independent so their churn doesn't pin extents for other friends' groups.
- **Crash-consistent without stopping writers:** Because `.mrpk` appends and `deletes.log` tombstones are self-describing and checksummed, taking a read-only subvolume snapshot on `{group}/` is always point-in-time consistent under live `POST` traffic. The scheduler optionally flushes dirty `redb` transactions before snapshotting; even without flushing `index.redb`, any restored snapshot cleanly rebuilds `index.redb` on open.

### 6.2 Direct Kernel IOCTLs, Auto-Detection & Unprivileged Execution

Implemented in `src/storage/bcachefs.rs` using `libc::ioctl` (~150–200 lines matching the `bcachefs` kernel UAPI in `fs/bcachefs/bcachefs_ioctl.rs` and `fs/bcachefs/vfs/ioctl.rs`):

| Kernel IOCTL | Code | Purpose |
|---|---|---|
| `BCH_IOCTL_SUBVOLUME_CREATE` / `_v2` | `_IOW(0xbc, 16, IoctlSubvolume)` / `29` | Create per-group subvolume (`flags = 0`) and read-only snapshot (`flags = SNAPSHOT_CREATE \| SNAPSHOT_RO = 0x3`). |
| `BCH_IOCTL_SUBVOLUME_DESTROY` / `_v2` | `_IOW(0xbc, 17, IoctlSubvolume)` / `30` | Destroy expired/deleted read-only snapshots. |
| `BCH_IOCTL_SUBVOLUME_LIST` | `_IOWR(0xbc, 31, IoctlSubvolReaddir)` | Enumerate child subvolumes/snapshots directly from kernel B-tree. |
| `BCH_IOCTL_SUBVOLUME_TO_PATH` | `_IOWR(0xbc, 32, IoctlSubvolToPath)` | Resolve subvolume IDs back to paths relative to filesystem root. |
| `BCH_IOCTL_SNAPSHOT_TREE_v2` (fallback v1) | `_IOWR(0xbc, 35, IoctlSnapshotTreeQueryV2)` / `33` | Query exact per-snapshot `sectors * 512` exclusive & tree-cumulative CoW accounting. |
| `BCH_IOCTL_QUERY_ACCOUNTING_v2` | `_IOW(0xbc, 37, IoctlQueryAccountingV2)` | Optional per-replica `free_now` free-space check on multi-device pools. |

- **Zero `CAP_SYS_ADMIN` / root required:** Kernel `subvolume_create` checks only standard VFS `MAY_WRITE | MAY_EXEC` + `may_mkdir`, `subvolume_destroy` checks only `MAY_WRITE` on the victim inode, and listing/tree queries check only directory accessibility. `megarest.service` keeps `User=megarest` and `NoNewPrivileges=yes` cleanly.
- **Zero CLI / JSON fragility:** No shelling out to `bcachefs`, no `bcachefs-tools` runtime dependency, and no CLI text/JSON parsing.
- **Filesystem auto-detection & migration:** `statfs` checks `f_type == BCACHEFS_SUPER_MAGIC` (`0xca451a4e`). When `MEGAREST_BCACHEFS_SNAPSHOTS=auto` (default), snapshots enable automatically on `bcachefs` and disable cleanly on `ext4`/`xfs`/`tmpfs` (`error` only if explicitly set to `true` on non-`bcachefs`). Existing plain `{group}/` directories migrate via `megarest snapshot init-group <group>` (creates `{group}.subvol.tmp` via `BCH_IOCTL_SUBVOLUME_CREATE`, moves/reflinks contents while idle, and swaps atomically).

### 6.3 Scheduled Snapshots, Tiered Retention & Instant `FICLONE` Restore

- **Scheduler & cached accounting:** Background task under `MultiRepo`'s `CancellationToken` evaluates each local group's `snapshot_schedule`, skips unchanged groups when no repo's `last_modified_unix` advanced, invokes `BCH_IOCTL_SUBVOLUME_CREATE` (`SNAPSHOT_CREATE | SNAPSHOT_RO`) into `.snapshots/{group}/{YYYYMMDDTHHMMSSZ}`, and prunes expired snapshots via `BCH_IOCTL_SUBVOLUME_DESTROY` per `snapshot_retention` (e.g. `14d` or tiered `24h:7,7d:4,30d:6`). Snapshot tree accounting (`BCH_IOCTL_SNAPSHOT_TREE_v2`) refreshes on a `5m` background cadence + after create/delete (never during `/metrics` scrapes).
- **Instant reflink repository restore:** Restoring `{repo}` from `$BASE/.snapshots/{group}/{ts}/{repo}` to `{target_repo}` rejects with `409 Conflict` if target exists, creates `{group}/tmp/restore-<uuid>/packs/`, reflinks `packs/*.mrpk` and `deletes.log` via `libc::ioctl(dst_fd, FICLONE, src_fd)` (`O(pack_count)` syscalls, zero extra data blocks, falling back to `copy_file_range` on `EXDEV`/`EOPNOTSUPP`), omits `index.redb` so opening triggers automatic TOC-based `full_reindex`, atomically renames into `{group}/{target_repo}` (`rename_noreplace`), and replicates to peer when online.

---

## 7. User / Tenant Self-Service Portal (`/portal/`)

While the Admin Web UI stays isolated on private/operator listeners, `megarest` provides a dedicated, strictly tenant-scoped **User Portal** for friends so they can check quotas and backups, manage their own device tokens/passwords, restore from trash or read-only snapshots, and copy setup commands without administrator intervention.

### 7.1 Listener Policy & Strict Admin/Portal Isolation

Extend `ListenerPolicy` in [`src/http/telemetry.rs`](src/http/telemetry.rs) and [`src/server.rs`](src/server.rs) with `allow_portal: bool` and `portal_only: bool`:

- **Main storage listeners (`http`, `https`, `unix`):** When `MEGAREST_PORTAL_ENABLED=true`, mount `/portal/*` and `/static/*` directly on public storage listeners (and `GET /` redirects `303` to `<prefix>/portal/` whenever `allow_portal && !allow_ui`). All Admin UI routes (`/status`, `/groups`, `/trash`, `/requests`, `/tools`, `/peer`) continue returning **`404 Not Found`** unless `MEGAREST_UI_ON_MAIN=true`.
- **Optional dedicated `portal_only` listener:** Configured via `systemd/megarest-portal.socket` (`FileDescriptorName=portal`), `MEGAREST_LISTEN_PORTAL_HTTP`, or `MEGAREST_LISTEN_PORTAL_UNIX` so a reverse proxy can route a separate hostname (e.g. `portal.example.com`) cleanly. Any request to `/backup/*`, `/t/*`, or Admin UI routes on a `portal_only` listener is rejected with **`404 Not Found`** before authentication.
- **Dedicated `ui_only` listeners (`FileDescriptorName=ui` / `MEGAREST_LISTEN_UI_*`):** Reject `/portal/*`, `/backup/*`, and `/t/*` with **`404 Not Found`** before authentication.
- **Domain-separated session cookie:** Issues `megarest_portal_session` (`HttpOnly; SameSite=Lax; Path=<base_path>/portal`, `; Secure` when HTTPS) signed with `SHA256("megarest-portal-session-v1\0" || secret)`. Even when sharing a backend secret in S3 mode, `megarest_session` (Admin) and `megarest_portal_session` (Portal) are cryptographically non-interchangeable. Every request re-validates the account and group list against live `AuthStore`, so disabling a user or removing a group revokes active sessions immediately.
- **Operational note:** Reverse proxies exposing public storage or portal listeners should block external requests to `/metrics` so Prometheus labels never expose group or repository names.

### 7.2 Portal Authentication Modes (Built-In + Trusted Proxy + Multi-Provider OAuth2/OIDC + Invites)

1. **Built-in `[[portal_users]]` (`POST /portal/login`):**
   - Verifies bcrypt against `[[portal_users]]` inside `tokio::task::spawn_blocking` (running a precomputed dummy cost-12 hash on unknown usernames).
   - Protected by a dedicated `LoginLimiter` instance (15-minute sliding window: max `20` failures/IP and `10` failures/(username, IP) -> `429 Too Many Requests`) and `CrossOriginProtection` CSRF validation on all state-changing `POST` requests.
2. **Trusted forward-auth proxy (`MEGAREST_PORTAL_PROXY_AUTH_ENABLED=true`):**
   - Honors `MEGAREST_PORTAL_PROXY_USER_HEADER` (`Remote-User` default) and optional `MEGAREST_PORTAL_PROXY_GROUPS_HEADER` (`Remote-Groups` default, comma-separated) **strictly** when the peer is a Unix socket or inside `MEGAREST_UI_TRUSTED_PROXIES` (`ProxyMeta`). Headers from untrusted peers are ignored completely.
   - Resolves authorized groups from matching `[[portal_users]]` entries and/or declared `[groups.<name>]` matching the groups header (applying optional `MEGAREST_PORTAL_PROXY_GROUP_PREFIX`, e.g., `backup:` -> group `<name>`).
3. **Multi-Provider OAuth2 / OIDC (`[[portal_providers]]`):**
   - Multiple providers (e.g., Google and GitHub simultaneously, alongside optional private OIDC) are routed at `/portal/auth/{provider_id}/{start,callback}` using `reqwest` + `rustls` (`aws-lc-rs`) with PKCE (`S256`) and a short-lived signed `HttpOnly` state/nonce cookie:
     - **`kind = "oidc"` (private OIDC IdP):** Fetches `.well-known/openid-configuration` + JWKS, verifies ID-token signature, `iss`, `aud`, `exp`, and `nonce`, requires `email_verified == true` for email allowlist matches, and optionally maps `groups_claim` (with `group_prefix`) and/or `[[portal_users]]` allowlists.
     - **`kind = "google"` (Google OIDC preset):** Pinned to `https://accounts.google.com` (`scope = "openid email"`), verifies ID token + requires `email_verified == true`, strictly enforces default-deny matching against `[[portal_users]].pinned_identities` / `identities`, and atomically appends `google:sub:<sub_id>` to `pinned_identities` via `ConfigStore` on first match.
     - **`kind = "github"` (GitHub OAuth2 adapter):** Exchanges authorization code at `https://github.com/login/oauth/access_token` (`scope = "read:user user:email"`) and fetches `GET https://api.github.com/user` (immutable numeric `id` + `login`) and `GET https://api.github.com/user/emails` (`verified == true` emails only). Enforces default-deny matching against `[[portal_users]].pinned_identities` / `identities` and atomically appends `github:id:<numeric_id>` to `pinned_identities` via `ConfigStore` on first match so a later GitHub handle rename cannot hijack access.
   - **Default-deny policy:** Unrecognized identities from any public provider (`google`, `github`) never mint a session and display a clean unauthorized notice without revealing existing usernames or groups.
4. **One-Time Friend Invite Links (`/portal/invite/<secret>`):**
   - An administrator creates a single-use expiring invite (`[[portal_invites]]`, `mri1_<base64url>` 192-bit secret, default TTL `MEGAREST_PORTAL_INVITE_DEFAULT_TTL = 72h`).
   - Opening `GET /portal/invite/<secret>` performs a constant-time SHA-256 hash lookup against `[[portal_invites]]` and checks `now < expires_unix` (returning **`404 Not Found`** for unknown, expired, or already-redeemed tokens).
   - The invited friend chooses any configured SSO provider (Google/GitHub/OIDC — completing the OAuth2/OIDC handshake bound to a short-lived signed invite state) or sets a built-in portal password (`POST /portal/invite/<secret>`).
   - On completion, `megarest` atomically removes the consumed `[[portal_invites]]` entry and inserts/updates `[[portal_users]]` with the verified immutable `pinned_identities` (or bcrypt `password_hash`) in **one** `ConfigStore` write — so `If-Match` ETag CAS in S3 mode and QUIC `ConfigPush` serialization prevent concurrent double-redemption across frontends.
   - Invite paths MUST be scrubbed as `/portal/invite/[redacted]` across `HttpTelemetry`, logs, Prometheus labels, and Admin UI `/requests`.

### 7.3 Strict Tenant Scoping, Routes & Exclusions

Every `/portal/groups/{group}/...` handler checks `session.groups.contains(group)` first and returns **`404 Not Found`** for unauthorized or non-existent groups — eliminating cross-tenant discovery. The Portal never exposes global disk capacity, other groups/repos, internal peer IPs/ports/cert fingerprints, server telemetry/logs, or Admin UI controls.

| Method | Path | Behavior & Safety Guardrails |
|---|---|---|
| `GET/HEAD/POST` | `/portal/login` | Portal login page (shows password form and configured `[[portal_providers]]` buttons such as Google / GitHub / OIDC). |
| `GET` | `/portal/auth/{provider_id}/start`, `/portal/auth/{provider_id}/callback` | Multi-provider OAuth2 / OIDC PKCE initiation and callback verification (`404` for unknown `provider_id`). |
| `GET/HEAD/POST` | `/portal/invite/{token}` | One-time friend invite onboarding page (`404` if invalid/expired/consumed; binds SSO or password atomically; scrubbed as `/portal/invite/[redacted]`). |
| `POST` | `/portal/logout` | Clears `megarest_portal_session` and redirects `303` to `/portal/login`. |
| `GET/POST` | `/portal/account/password` | Built-in portal user password change (requires current password; disabled for SSO-only accounts). |
| `GET/HEAD` | `/portal/` | Redirects `303` to `/portal/groups/{only_group}` if user has 1 group, or renders a group selector if 2+. |
| `GET/HEAD` | `/portal/groups/{group}` (`?format=json`) | Group dashboard: quota bar (`logical_bytes / quota`), repo table (`logical_bytes`, `snapshot_count`, `last_modified`), simplified replication badge (`"Synced"` \| `"Syncing"` \| `"Single-copy (replica offline)"` \| `"Local only"`), and copy-paste `restic`/`rustic` snippets using `MEGAREST_PORTAL_PUBLIC_URL`. |
| `GET/HEAD` | `/portal/groups/{group}/events` | Live SSE stream scoped strictly to `{group}` repo/quota updates. |
| `GET/HEAD` | `/portal/groups/{group}/credentials` | Lists `{group}`'s capability tokens (`id`, `can_delete`, `can_delete_repo`, `repos`, `expires_unix`, masked hash) and `[groups.<group>].users`. |
| `POST` | `/portal/groups/{group}/tokens/create` | Mints new `/t/<token>/{repo}/` capability token (`mr1_...`), persists `token_hash` via `ConfigStore`, and displays the full `rest:` URL **once** in a flash banner. |
| `POST` | `/portal/groups/{group}/tokens/{id}/revoke` | Removes token from `[[groups.<group>.tokens]]` via `ConfigStore` (instant revocation). |
| `POST` | `/portal/groups/{group}/users/{create,passwd,update,delete}` | Self-service CRUD strictly for `[groups.<group>].users` Basic Auth credentials (cannot touch global `[[users]]` or other groups). |
| `GET/HEAD` | `/portal/groups/{group}/trash` | Lists soft-deleted `.trash-*` repos strictly inside `{group}` (`local` groups only). |
| `POST` | `/portal/groups/{group}/repos/{repo}/delete` | **Typed confirmation:** `{repo}`. Soft-deletes repo (`PeerSoftDeleteRepo` in 2-node mode: `503` if peer offline, `409` if busy, `400` on S3). **No permanent trash purge endpoint exists in the Portal.** |
| `POST` | `/portal/groups/{group}/trash/{trash_name}/restore` | Restores `{group}/.trash-*` back to optional `target_name` (`409` if target exists; enforces 2-node peer sync when online). |
| `GET/HEAD` | `/portal/groups/{group}/snapshots` | Lists `{group}`'s read-only `bcachefs` snapshot timestamps & contained repo names (omits global FS stats). |
| `POST` | `/portal/groups/{group}/snapshots/{snap}/restore` | Instant `FICLONE` reflink clone of `{repo}` -> `{target_repo}` (`409` if target exists; checks group quota headroom & 2-node peer sync). **No snapshot delete endpoint exists in the Portal**, preserving ransomware immutability even if a friend's portal account is compromised. |

**Explicitly excluded from the Portal:** on-demand SHA-256 `verify` (prevents user-triggered disk I/O DoS), pack compaction, global or per-group HTTP request logs, permanent trash purge, and `bcachefs` snapshot deletion.

**Frontend stack:** Reuses the binary-embedded Bootstrap 5 + HTMX + `app.css`/`app.js` static assets under `/static/<hashed>` with dedicated Askama templates (`portal_layout.html`, `portal_login.html`, `portal_group.html`, `portal_credentials.html`, `portal_trash.html`, `portal_snapshots.html`, `portal_account.html`) — zero external CDNs or Node/JS build steps.

---

## 8. Environment Variables, Systemd Units, CLI, UI & Metrics

### 8.1 New Environment Variables (`MEGAREST_*`)

| Variable | Default | Description |
|---|---|---|
| `MEGAREST_PEER_ENABLED` | `false` | Enable 2-node QUIC replication & `.peer-state.redb` disk guard. |
| `MEGAREST_LISTEN_PEER_QUIC` | *(empty)* | Optional non-systemd/dev UDP `ip:port` bind for incoming QUIC mTLS peer connections (prefer `systemd/megarest-peer@.socket`). |
| `MEGAREST_PEER_ENDPOINT` | *(empty)* | Peer UDP `host:port` target to dial proactively (supports NAT/dynamic Home dialing static Colo). |
| `MEGAREST_PEER_TLS_CERT_FILE` | *(unset)* | Local node ML-DSA-65/87 peer certificate PEM path. |
| `MEGAREST_PEER_TLS_KEY_FILE` | *(unset)* | Local node ML-DSA-65/87 peer private key PKCS#8 PEM path (`0600`). |
| `MEGAREST_PEER_CERT_SHA256` | *(unset)* | Expected 64-hex SHA-256 fingerprint of the peer's DER leaf certificate (enforced during mTLS). |
| `MEGAREST_PEER_CONCURRENCY` | `16` | Max concurrent blob fetch streams per repository during catch-up/bootstrap. |
| `MEGAREST_PEER_CONGESTION_CONTROL` | `bbr` | QUIC peer congestion controller (`bbr` delivery-rate `PeerBbr`, or `cubic`). |
| `MEGAREST_PEER_MAX_BANDWIDTH` | `0` *(unlimited)* | Optional WAN replication rate cap (e.g., `20MiB/s` or `20MiB`). |
| `MEGAREST_PEER_SYNC_TIMEOUT` | `5s` | Max wait for bidirectional catch-up on synchronous `DELETE` / `init` / `config` / repo delete before `503`. |
| `MEGAREST_PEER_RECONCILE_INTERVAL` | `24h` | Periodic full anti-entropy hash reconciliation interval (`0` disables periodic sweep). |
| `MEGAREST_CONFIG_S3_ENDPOINT` | *(unset)* | S3 endpoint for S3-backed `ConfigStore` (`config.toml`, `ui-users.toml`, `ui-session.secret`). |
| `MEGAREST_CONFIG_S3_BUCKET` | *(unset)* | S3 bucket enabling stateless S3 `ConfigStore` mode (also inherited by `[default]`/`[groups.*]` S3 groups). |
| `MEGAREST_CONFIG_S3_PREFIX` | `_megarest` | Key prefix for `ConfigStore` objects in `MEGAREST_CONFIG_S3_BUCKET`. |
| `MEGAREST_CONFIG_S3_ACCESS_KEY` | *(unset)* | S3 access key for `ConfigStore` (inherited by S3 groups if unset). |
| `MEGAREST_CONFIG_S3_SECRET_KEY` / `_FILE` | *(unset)* | S3 secret key or file path for `ConfigStore`. |
| `MEGAREST_CONFIG_S3_REGION` | `us-east-1` | S3 region for `ConfigStore`. |
| `MEGAREST_CONFIG_S3_USE_SSL` | *(inferred)* | TLS toggle for S3 `ConfigStore`. |
| `MEGAREST_CONFIG_S3_PATH_STYLE` | `true` | Path-style S3 addressing for `ConfigStore`. |
| `MEGAREST_CONFIG_S3_CA_FILE` | *(unset)* | Custom CA PEM path for S3 `ConfigStore`. |
| `MEGAREST_CONFIG_S3_POLL_INTERVAL` | `15s` | Background `HEAD` ETag refresh interval for S3 `ConfigStore` (`0` disables polling). |
| `MEGAREST_S3_STATS_REFRESH_INTERVAL` | `5m` | Background `RepoStats` refresh interval on shared S3 buckets. |
| `MEGAREST_MIN_FREE_BYTES` | `10GiB` | Local filesystem free-space floor (`statvfs` or `bcachefs` `free_now`) below which client `data` uploads (and inbound replication) reject with `507`. |
| `MEGAREST_BCACHEFS_SNAPSHOTS` | `auto` | Managed `bcachefs` subvolume snapshots via kernel ioctls: `auto`, `true`, or `false`. |
| `MEGAREST_BCACHEFS_DEFAULT_SCHEDULE` | `off` | Default snapshot interval when omitted from `config.toml` `[default]` (e.g. `6h`). |
| `MEGAREST_BCACHEFS_DEFAULT_RETENTION` | `7d:14,30d:6` | Default retention policy for managed read-only snapshots. |
| `MEGAREST_PORTAL_ENABLED` | `false` | Enable tenant User Portal (`/portal/`) on main storage listeners (auto-enabled on dedicated portal listeners unless explicitly `false`). |
| `MEGAREST_LISTEN_PORTAL_HTTP` | *(empty)* | Comma-separated cleartext portal-only TCP bind addresses. |
| `MEGAREST_LISTEN_PORTAL_UNIX` | *(empty)* | Comma-separated portal-only Unix domain socket paths. |
| `MEGAREST_PORTAL_SESSION_SECRET` / `_FILE` | *(ephemeral or shared S3)* | HMAC signing secret for `megarest_portal_session` cookies (uses domain-separated shared secret in S3-config mode if unset). |
| `MEGAREST_PORTAL_SESSION_TTL` | `24h` | User Portal session cookie lifetime (`> 0`). |
| `MEGAREST_PORTAL_PUBLIC_URL` | *(derived from `Host`)* | Canonical base URL rendered in User Portal copy-paste `restic`/`rustic` snippets, OAuth2/OIDC callbacks (`<public_url>/portal/auth/{provider_id}/callback`), and invite links (`<public_url>/portal/invite/mri1_...`). |
| `MEGAREST_PORTAL_INVITE_DEFAULT_TTL` | `72h` | Default expiration TTL for single-use `/portal/invite/<secret>` links (max `30d`). |
| `MEGAREST_PORTAL_PROXY_AUTH_ENABLED` | `false` | Trust forward-auth identity headers on portal requests from `MEGAREST_UI_TRUSTED_PROXIES` / Unix sockets. |
| `MEGAREST_PORTAL_PROXY_USER_HEADER` | `Remote-User` | Header carrying the authenticated portal username from a trusted auth proxy. |
| `MEGAREST_PORTAL_PROXY_GROUPS_HEADER` | `Remote-Groups` | Optional comma-separated header mapping proxy groups to declared `megarest` groups. |
| `MEGAREST_PORTAL_PROXY_GROUP_PREFIX` | *(empty)* | Optional required group prefix stripped before matching declared groups (e.g., `megarest:`). |

*(Multi-provider Google, GitHub, and private OIDC settings live under `[[portal_providers]]` in `config.toml` — optionally referencing `client_secret_env` / `client_secret_file` — so both QUIC-replicated and stateless S3 clusters share provider configuration seamlessly.)*

### 8.2 Systemd Packaging Updates

- **`systemd/megarest-peer@.socket`:** Packaged datagram socket template (`ListenDatagram=%I`, `Service=megarest.service`, `FileDescriptorName=peer-quic`) for peer QUIC traffic without exposing extra configuration in env files.
- **`systemd/megarest-portal.socket`:** Optional portal-only socket unit (`/run/megarest/portal.sock`, `Service=megarest.service`, `FileDescriptorName=portal`) when exposing the User Portal via a separate reverse-proxy virtual host.
- **`systemd/megarest.service` & `megarest.spec`:** Add `ReadWritePaths=/etc/megarest` under `ProtectSystem=strict` and set `/etc/megarest` (`0750 megarest:megarest`) + `/etc/megarest/{config,ui-users}.toml` (`0640 megarest:megarest`) so QUIC config replication, Admin UI edits, and User Portal self-service edits succeed without lowering sandbox hardening (`NoNewPrivileges=yes`, `User=megarest`).

### 8.3 CLI Subcommands

- **`megarest peer keygen --out-dir <dir> [--alg ml-dsa-65|ml-dsa-87]`** — Generates node ML-DSA cert/key PEMs and prints `MEGAREST_PEER_CERT_SHA256=<hex>`.
- **`megarest peer init`** — Initializes `$MEGAREST_BASE_PATH/.peer-state.redb` on a mounted `bcachefs` disk (`node_id`, device guard, `cluster_epoch = 1`).
- **`megarest peer status [--json]`** — Shows peer connection state, RTT, epoch, config/ui-users sync state, and per-repo lag.
- **`megarest peer resync [<group>/<repo>]`** — Triggers immediate full-set anti-entropy reconciliation.
- **`megarest peer break-glass --confirm "ENABLE STANDALONE MODE"`** — Increments `cluster_epoch` and enters standalone mode.
- **`megarest peer rebootstrap --confirm "REBOOTSTRAP FROM PEER"`** — Adopts higher-epoch peer's `cluster_epoch` and cleanly syncs from the peer.
- **`megarest snapshot {list, create, restore, delete, init-group}`** — Inspect RO snapshots (exclusive/cumulative CoW bytes via `BCH_IOCTL_SNAPSHOT_TREE_v2`), trigger snapshots, restore via `FICLONE` reflink (`--target`), destroy snapshots, or migrate a plain group dir into a `bcachefs` subvolume.
- **`megarest config ...` extensions:**
  - Works seamlessly across local file, QUIC-replicated, and S3-backed `ConfigStore` (`MEGAREST_CONFIG_S3_*`).
  - Extends `group` commands with `--replicate <bool>`, `--quota <bytes|none>`, `--snapshot-schedule <dur|off>`, `--snapshot-retention <spec>`.
  - Adds `megarest config group token --group=<g> {list, add, revoke}` (generating `mr1_<secret>` once on `add`, printing ready-to-paste `rest:https://.../t/mr1_.../` template, storing only SHA-256 `token_hash`).
  - Adds `megarest config portal-user {list, add, remove, passwd, set}` for managing human `[[portal_users]]` accounts, allowlisted `identities` / `pinned_identities`, and group memberships across local, QUIC, and S3 `ConfigStore`.
  - Adds `megarest config portal-provider {list, add, remove}` for managing `[[portal_providers]]` (`google`, `github`, `oidc`).
  - Adds `megarest config portal-invite {list, create, revoke}` (generating `mri1_<secret>` once on `create`, printing the full one-time `/portal/invite/mri1_...` link once, storing only SHA-256 `token_hash` and `expires_unix`).
- **`megarest ui-user {list, add, remove, passwd}`** — Full CRUD for `ui-users.toml` across local file, QUIC-replicated, and S3 `ConfigStore`.

### 8.4 Admin Web UI Extensions

All new Admin UI routes enforce existing `UiAuthManager` sessions, `CrossOriginProtection` CSRF checks, `?format=json`, `Notify`-coalesced SSE updates, and exact typed confirmations:

1. **Tab 6 — Peer (`/peer`, `/peer/events`):**
   - Connection badge (`Connected` / `Disconnected` / `NeedsRebootstrap` / `Standalone`), QUIC RTT, peer endpoint, local & peer ML-DSA certificate details (`sig_alg`, `sha256_fingerprint`, expiry), `node_id`, and `cluster_epoch`.
   - `ConfigStore` sync status (`config.toml` and `ui-users.toml` versions, origin, conflict warning banner with conflict diff clear action).
   - Per-repo replication lag table (`peer_pulled_seq`, `peer_acked_seq`, `sync_state`, pending bytes/objects, last sync timestamp) + **Resync Now** (`POST /peer/resync`).
   - **Typed-confirmation danger actions:** `POST /peer/break-glass` (`"ENABLE STANDALONE MODE"`) and `POST /peer/rebootstrap` (`"REBOOTSTRAP FROM PEER"`).
2. **In-UI Config, Capability Token, Portal Users & UI Operator Editors (in `/groups`, `/groups/{group}`, and `/tools`):**
   - Forms to add/edit/remove global `[[users]]`, `[groups.<name>].users`, and group settings (`replicate`, `quota`, `snapshot_schedule`, `snapshot_retention`).
   - **Capability Tokens panel per group:** Create/list/revoke `[[groups.<name>.tokens]]`, displaying the full `/t/<token>/{repo}/` URL **once** at creation time (never recoverable later since only `token_hash` is persisted).
   - **Portal Users, Invites & SSO Providers panel:** Add/edit/remove `[[portal_users]]` (including allowlisted `identities` and `pinned_identities`), generate/list/revoke one-time expiring **Invite Friend** links (`/portal/invite/<secret>`, printed once on creation), and view/manage `[[portal_providers]]` (`google`, `github`, `oidc`).
   - **UI Operators panel (`/tools/ui-users`):** Add/remove/change password for `ui-users.toml` accounts.
   - All edits save atomically through `ConfigStore` (writing local + pushing `ConfigPush` over QUIC in 2-node mode, or `If-Match` CAS put in S3 mode) and reload live immediately.
3. **Managed `bcachefs` Snapshots UI (`/groups/{group}` and `/groups/{group}/snapshots`):**
   - Group quota progress bar (`logical_bytes / quota`) and snapshot policy summary.
   - Table of RO snapshots showing timestamp, exclusive (`own`) CoW bytes, cumulative bytes, and repo list.
   - **Take Snapshot Now**, **Restore Repo** via `FICLONE` reflink, and **Delete Snapshot** (typed confirmation `{snap}`).
4. **Request Telemetry Redaction (`/requests`):**
   - Redacts `/t/<token>/...` paths to `/t/[redacted]/...` and `/portal/invite/<token>` paths to `/portal/invite/[redacted]` across in-flight gauges, recent/slow/error ring buffers, SSE streams, and logs.

### 8.5 Prometheus Metrics (`GET /metrics`)

All new metrics read strictly from atomic counters and cached snapshots in RAM (zero live QUIC round-trips, zero disk walks, and zero kernel snapshot queries during `/metrics` scrapes):

- `megarest_peer_connected` (`0|1`), `megarest_peer_rtt_seconds`, `megarest_peer_cluster_epoch`, `megarest_peer_standalone_mode` (`0|1`), `megarest_peer_needs_rebootstrap` (`0|1`), `megarest_peer_config_version`, `megarest_peer_config_conflict` (`0|1`)
- `megarest_peer_quic_rtt_seconds`, `megarest_peer_quic_min_rtt_seconds`, `megarest_peer_quic_cwnd_bytes`, `megarest_peer_quic_mtu_bytes`, `megarest_peer_quic_sent_packets`, `megarest_peer_quic_lost_packets`, `megarest_peer_quic_lost_bytes`, `megarest_peer_quic_congestion_events`, `megarest_peer_quic_black_holes_detected`, `megarest_peer_quic_udp_tx_datagrams`, `megarest_peer_quic_udp_tx_ios`, `megarest_peer_quic_udp_tx_bytes`, `megarest_peer_quic_udp_rx_datagrams`, `megarest_peer_quic_udp_rx_ios`, `megarest_peer_quic_udp_rx_bytes`, `megarest_peer_quic_frames{dir,frame}`, `megarest_peer_quic_tx_bytes_per_second`, `megarest_peer_quic_rx_bytes_per_second`, `megarest_peer_quic_loss_ratio`, `megarest_peer_quic_tx_dgrams_per_io`, `megarest_peer_quic_rx_dgrams_per_tx_ack`
- `megarest_peer_udp_socket_rcvbuf_bytes`, `megarest_peer_udp_socket_sndbuf_bytes`, `megarest_peer_udp_socket_rmem_alloc_bytes`, `megarest_peer_udp_socket_wmem_alloc_bytes`, `megarest_peer_udp_socket_drops`
- `megarest_peer_fetch_in_flight{dir="in|out"}`, `megarest_peer_fetch_chunks_total{dir="in|out"}`, `megarest_peer_fetch_stage_seconds{dir,stage}`
- `megarest_process_cpu_user_seconds`, `megarest_process_cpu_system_seconds`, `megarest_process_cpu_user_percent`, `megarest_process_cpu_system_percent`, `megarest_process_resident_memory_bytes`, `megarest_process_ctx_switches_total{kind="voluntary|involuntary"}`
- `megarest_peer_repo_lag_seqs{group,repo}`, `megarest_peer_repo_unsynced_bytes{group,repo}`
- `megarest_peer_replicated_blobs_total{dir="in|out"}`, `megarest_peer_replicated_bytes_total{dir="in|out"}`, `megarest_peer_healed_blobs_total`, `megarest_peer_sync_ops_total{op,result}`
- `megarest_config_store_sync_total{backend="local|quic|s3",result}`
- `megarest_auth_token_requests_total{result="ok|not_found|expired|scope_denied"}`
- `megarest_portal_logins_total{method="password|proxy|oidc|google|github",result}`
- `megarest_portal_invites_total{result="created|redeemed|expired|invalid|revoked"}`
- `megarest_portal_actions_total{action,result}`
- `megarest_group_quota_bytes{group}`, `megarest_group_logical_bytes{group}`, `megarest_fs_free_bytes`, `megarest_quota_rejections_total{reason="group_quota|min_free"}`
- `megarest_bcachefs_snapshots_count{group}`, `megarest_bcachefs_snapshot_exclusive_bytes{group}`, `megarest_bcachefs_snapshot_last_success_seconds{group}`

---

## 9. Phased Implementation & Fault-Injection Test Plan (Phases 7–13)

Continuing directly from the completed single-node Phases 1–6 in [`DESIGN.md`](DESIGN.md):

- **Phase 7 — Storage, S3-Native Locks, Multi-Tenant Auth & Quotas:**
  - Replace `.s3-locks.redb` in [`src/storage/s3_repo.rs`](src/storage/s3_repo.rs) with S3-native `{prefix}/{repo}/locks/{64hex}` (`PutMode::Create`, bypassing `S3FifoCache`).
  - Add capability URLs (`/t/<token>/{repo}/`, `[[groups.<name>.tokens]]`), `/t/[redacted]/` telemetry scrubbing, and `404` group-hiding + constant-time Basic Auth hardening in [`src/http/handlers.rs`](src/http/handlers.rs) and [`src/auth/mod.rs`](src/auth/mod.rs).
  - Add `seq_index` (`INDEX_SCHEMA_VERSION = 2`) to [`src/storage/redb_index.rs`](src/storage/redb_index.rs) with automatic v1->v2 TOC rebuild, `.peer-state.redb` + unmounted-disk guard (active only when `MEGAREST_PEER_ENABLED=true`), group `quota` / `replicate` / snapshot config fields, `MEGAREST_MIN_FREE_BYTES`, and `507 Insufficient Storage` with prune/lock headroom.
- **Phase 8 — `aws-lc-rs` Migration & PQC QUIC Peer Transport:**
  - Switch [`Cargo.toml`](Cargo.toml) TLS stack from `ring` to `aws-lc-rs`, upgrade `rustls >= 0.23.44`, add `quinn` (`rustls-aws-lc-rs`) and `rcgen`.
  - Update [`src/x509.rs`](src/x509.rs) with ML-DSA-44/65/87 and P-384 OID recognition.
  - Add `systemd/megarest-peer@.socket` (`FileDescriptorName=peer-quic`) + `SOCK_DGRAM` activation in [`src/server.rs`](src/server.rs).
  - Build `src/peer/` implementing `ALPN = megarest-peer-v1`, ML-DSA pinned-cert mTLS + ML-KEM key exchange, NAT-friendly symmetric multiplexing, dual-dial tie-breaking, and `megarest peer keygen` / `init`.
- **Phase 9 — Async Replication, Sync Coordination & Self-Healing:**
  - Implement per-repo cursor pullers with `SeqNotify`, concurrent `FetchBlob`, token-bucket bandwidth throttling, and consistent-prefix barriers.
  - Implement synchronous peer-first `PeerDelete` (`sync_delete_lock`), `PeerCreateRepo`, `PeerPutConfig`, `PeerSoftDeleteRepo`, and online `locks/*` visibility.
  - Implement empty-disk bootstrap, periodic anti-entropy reconciliation, `cluster_epoch` fencing (`break-glass` / `rebootstrap`), and transparent read/`verify` self-healing on `EIO` or SHA-256 mismatch.
- **Phase 10 — Pluggable `ConfigStore` (QUIC Replication + Stateless S3 Mode):**
  - Implement unified `ConfigStore` supporting local file, 2-node QUIC `ConfigPush` (`config.toml` + `ui-users.toml` with conflict detection), and S3-backed `ConfigStore` (`MEGAREST_CONFIG_S3_*`, `If-Match` CAS, ETag polling, atomic `ui-session.secret` bootstrap, zero-local-disk S3-only startup/`/healthz`).
  - Update [`systemd/megarest.service`](systemd/megarest.service) (`ReadWritePaths=/etc/megarest`) and [`megarest.spec`](megarest.spec).
- **Phase 11 — Direct-IOCTL `bcachefs` Subvolume Snapshots:**
  - Build `src/storage/bcachefs.rs` wrapping `BCH_IOCTL_SUBVOLUME_{CREATE,DESTROY,LIST,TO_PATH}`, `BCH_IOCTL_SNAPSHOT_TREE_v2`, and `BCH_IOCTL_QUERY_ACCOUNTING_v2` with unprivileged VFS checks (`NoNewPrivileges=yes`).
  - Implement `statfs` `BCACHEFS_SUPER_MAGIC` detection, per-group subvolume creation/migration, scheduled `--read-only` snapshots + tiered retention pruning, cached CoW tree accounting, and `FICLONE` instant reflink repo restores.
- **Phase 12 — Admin UI, CLI, Metrics & Replication Fault-Injection Suite:**
  - Implement Tab 6 (`/peer`), in-UI `config.toml` + capability token + portal-user + invite + provider + `ui-users.toml` editors, group Snapshots UI, CLI parity (`peer`, `snapshot`, `config group token`, `config portal-user`, `config portal-provider`, `config portal-invite`, `ui-user`), and Prometheus metrics.
  - Add automated integration & fault-injection tests covering:
    1. Canonical single-node mode (local + S3) with zero peer state and full backward compatibility.
    2. Multi-frontend stateless S3 mode (2 `megarest` servers sharing S3 locks, S3 `config.toml` CAS edits, S3 `ui-users.toml`, and `ui-session.secret`, zero local disk).
    3. Multi-tenant capability URL (`/t/<token>/{repo}/`) and Basic Auth cross-group `404` hiding + `/requests` redaction.
    4. Partition during bulk `POST`s on Home & Colo -> bidirectional resync + consistent-prefix mid-backup crash verification.
    5. Rejection (`503`) of non-lock `DELETE` / `?create=true` / `POST /config` / repo delete offline, plus `PeerDelete` `expected_peer_max_seq` race handling.
    6. Break-glass `cluster_epoch` bump + stale-node reconnect fencing (`NeedsRebootstrap`) + clean rebootstrap.
    7. Empty initialized disk auto-bootstrap vs. uninitialized mountpoint abort when `MEGAREST_PEER_ENABLED=true`.
    8. Induced `.mrpk` bit-rot / `EIO` -> transparent read-time self-heal from peer.
    9. Over-quota (`507`) blocking `data` while permitting `locks` + `forget --prune` + inbound replication.
    10. Concurrent `config.toml` / `ui-users.toml` conflict detection + convergence, and `FICLONE` snapshot restore + TOC reindex verification.
- **Phase 13 — User / Tenant Self-Service Portal (`/portal/`):**
  - Add `[[portal_users]]`, `[[portal_providers]]`, and `[[portal_invites]]` to [`src/auth/mod.rs`](src/auth/mod.rs), extend `ListenerPolicy` (`allow_portal`, `portal_only`, `FileDescriptorName=portal`, `systemd/megarest-portal.socket`), and wire domain-separated `megarest_portal_session` cookies.
  - Implement built-in bcrypt login + dedicated `LoginLimiter`, trusted-proxy forward-auth (`ProxyMeta`), multi-provider OAuth2/OIDC PKCE (`oidc` discovery + JWKS, `google` OIDC preset requiring `email_verified == true`, `github` OAuth2 `/user` + `/user/emails` adapter), default-deny allowlisting with first-login immutable ID pinning (`google:sub:*` / `github:id:*`), and single-use `/portal/invite/<secret>` onboarding via `ConfigStore` (`If-Match` CAS).
  - Build dedicated Askama templates and handlers for strictly tenant-scoped group dashboards, SSE live updates, `?format=json`, self-service capability token & group Basic Auth credential management, soft-delete/trash restore, and read-only `bcachefs` snapshot cloning (`FICLONE`).
  - Add security isolation tests verifying Admin vs. Portal cookie non-interchangeability, `404` on cross-group portal URLs, backup credentials rejected on `/portal/login`, portal users rejected on `/backup/` and `/t/`, untrusted forward-auth headers ignored, unverified/unlisted Google & GitHub logins rejected default-deny, GitHub numeric-ID pinning surviving handle renames, single-use `/portal/invite/<secret>` atomic CAS consumption (second attempt returns `404`), `/portal/invite/[redacted]` log/telemetry redaction, and no snapshot-delete or trash-purge endpoints exposed on `/portal/`.
