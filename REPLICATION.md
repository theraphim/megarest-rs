# `megarest` (Rust) — 2-Node Replication, PQC Peer Transport & Managed `bcachefs` Snapshots

This document specifies the 2-node active-backup replication, post-quantum QUIC peer transport, replicated configuration, per-group friend quotas, and managed `bcachefs` subvolume snapshot architecture extending the single-node `megarest-rs` engine defined in [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md).

> **Document Status:** Design specification (planned Phases 7–12 building on the completed single-node Phases 1–6 in [`DESIGN.md`](DESIGN.md)).

---

## 1. Overview, Topology & Client Failover

`megarest` supports a symmetric 2-node backup cluster (for example, a **Home** node and a **Colo** node), each backed by an independent local `bcachefs` storage pool. Both machines serve standard `restic` / `rustic` clients over HTTPS while replicating local groups asynchronously in the background and coordinating destructive/metadata state synchronously when online.

```mermaid
flowchart LR
    HomeClients["Home LAN Clients"] -->|"Split-horizon DNS -> Home (failover -> Colo)"| HomeHTTPS["Home: HTTPS /backup/{group}/{repo}/"]
    Friends["Friends / External Clients"] -->|"Health-checked DNS -> Colo (failover -> Home)"| ColoHTTPS["Colo: HTTPS /backup/{group}/{repo}/"]

    HomeHTTPS --> HomeEngine["Home LocalRepo Engine (.mrpk + index.redb on bcachefs)"]
    ColoHTTPS --> ColoEngine["Colo LocalRepo Engine (.mrpk + index.redb on bcachefs)"]

    HomeEngine <-->|"QUIC mTLS (megarest-peer-v1): ML-DSA-65/87 + ML-KEM-1024"| ColoEngine

    HomeEngine -.->|"RO snapshots"| HomeSnaps[".snapshots/{group}/{ts}/ (bcachefs)"]
    ColoEngine -.->|"RO snapshots"| ColoSnaps[".snapshots/{group}/{ts}/ (bcachefs)"]
```

### 1.1 Topology & Client Routing

- **Per-client / per-repo preferred node with failover:** Both Home and Colo are writable primary targets for their preferred clients (for example, Home LAN machines write to Home at LAN speed; friends write to Colo), and either side seamlessly accepts backups and restores when the peer is down.
- **Stock `restic` / `rustic` compatibility (single URL):** Both nodes expose the same `/backup/{group}/{repo}/` HTTPS endpoint for a shared hostname (such as `backup.example.com`) using valid certificates hot-reloaded via `DynamicCertResolver`.
  - Home LAN uses split-horizon DNS resolving the shared hostname to Home (falling back to Colo if Home is down).
  - External DNS uses health-checked DNS resolving to Colo, automatically flipping to Home on a Colo outage.
- **Independent storage pools:** Each node maintains its own `.mrpk` pack files, `deletes.log`, and disposable `index.redb` on its own `bcachefs` pool. Compaction (`compact`) and sparse hole-punching (`FALLOC_FL_PUNCH_HOLE`) run locally on each machine without transferring rewritten multi-GiB pack files over the WAN.

### 1.2 Core Guarantees

1. **Zero WAN latency on bulk `POST` uploads:** Client `POST` requests (`data`, `index`, `snapshots`, `keys`) commit locally via `writer_actor` group-commit `fdatasync` and immediately return `200 OK`. Replication runs asynchronously via per-repo `seq` cursors, tolerating a small steady-state loss window (typically seconds) while achieving local disk/LAN upload speeds.
2. **100% backup & restore availability during single-node outages:** Either surviving node serves `GET`, `HEAD`, `LIST`, `locks`, and immutable `POST` uploads when its peer is offline.
3. **Zero chunk-resurrection or split-brain corruption:** Non-lock `DELETE` (`forget` / `prune`), repository creation (`?create=true`), `config` singleton writes, and repository soft-deletes (`DELETE /{group}/{repo}/`) require synchronous peer coordination and reject with `503 Service Unavailable` when the peer is offline or lagging (overridable only via explicit break-glass standalone mode with `cluster_epoch` fencing).
4. **Zero changes to `.mrpk` or `deletes.log` binary formats:** All replication tracking lives in `index.redb` (`seq_index`) and `$MEGAREST_BASE_PATH/.peer-state.redb`. Existing `.mrpk` (`MRPK0001`/`MRND`/`MRTOC001`/`MRPKEND1`) and `deletes.log` (`MRDEL001`/`MRDL`) files remain 100% compatible.

---

## 2. Post-Quantum QUIC Peer Transport & Authentication (`ALPN = megarest-peer-v1`)

The two nodes communicate over a dedicated raw `quinn` QUIC listener and dialer (`ALPN = megarest-peer-v1`) directly across the public Internet (or VPN, if configured), completely isolated from the `/backup/` restic HTTP surface and Admin UI.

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

### 2.2 Bidirectional NAT-Friendly Connection Lifecycle

Because Home may sit behind residential NAT or a dynamic IP address while Colo has a static public IP:

1. **Flexible dial/listen roles:** Either node may configure `MEGAREST_LISTEN_PEER_QUIC` (UDP listen socket), `MEGAREST_PEER_ENDPOINT` (outbound UDP `host:port`), or both.
   - Typical setup: Colo sets `MEGAREST_LISTEN_PEER_QUIC="0.0.0.0:18443"` (and optionally `MEGAREST_PEER_ENDPOINT` if Home port-forwards); Home sets `MEGAREST_PEER_ENDPOINT="colo.example.com:18443"`.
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

- Large payloads (`FetchBlob`, `PeerPutConfig`, `PeerLockPut`) stream in **`256 KiB` chunks** directly from pack `pread_exact` / staging files without full-object RAM buffering and validate `Sha256` incrementally.
- `header_len` is bounded (e.g., `<= 16 MiB` for listing headers; bulk listings paginate via `limit` / `after_seq` / `after_key`).

| `op_tag` | Name | Initiator -> Responder | Payload / Response Behavior |
|---|---|---|---|
| `0x01` | `Hello` / `HelloAck` | Connection handshake | Exchanges `protocol_version`, `node_id`, `cluster_epoch`, `standalone_mode`, `config_version`, `config_updated_unix`, `config_origin_node`, `config_sha256`, and `replicated_groups`. Rejects peer on `cluster_epoch` mismatch (sets local/peer state to `NeedsRebootstrap`). |
| `0x02` | `Ping` | Health / RTT probe | Returns timestamp + remote disk `free_bytes` + active sync summary for UI/metrics. |
| `0x03` | `ListRepos` | Discovery / bootstrap | Lists all existing `{group}/{repo}` directories inside replicated local groups (excluding `.trash-*`). |
| `0x04` | `ListSeqSince` | Cursor puller | `{ group, repo, after_seq, limit }`. Returns `max_seq` and ordered `SeqEntry` records (`seq`, `kind`, `sha256`, `payload_len`) where `origin == Local`. |
| `0x05` | `ListKindHashes` | Full-set bootstrap / anti-entropy | `{ group, repo, kind, after_hex, limit }`. Paginated sorted list of `(sha256, payload_len)` (or config digest) for reconciling missing objects. |
| `0x06` | `FetchBlob` | Replication / self-heal | `{ group, repo, kind, sha256_hex }`. Streams `{ ok, payload_len, sha256_hex }` followed by raw blob bytes (`NotFound` mapped cleanly). |
| `0x07` | `SeqNotify` | Push wake-up hint | `{ group, repo, max_local_seq }`. Coalesced hint waking the peer's puller immediately instead of waiting for poll interval. |
| `0x10` | `PeerDelete` | Sync non-lock `DELETE` | `{ group, repo, kind, sha256_hex, expected_peer_max_seq }`. Verifies peer `max_local_seq <= expected_peer_max_seq` (no unseen concurrent local writes) and commits durable tombstone (`deletes.log` `fdatasync`). |
| `0x11` | `PeerCreateRepo` | Sync `POST ?create=true` | `{ group, repo }`. Creates `{group}/{repo}` on peer or succeeds idempotently if identical empty repo exists. |
| `0x12` | `PeerPutConfig` | Sync `POST /config` | `{ group, repo, expected_seq, payload_len, sha256_hex }` + raw `config` bytes. Ensures identical singleton `config` across both nodes. |
| `0x13` | `PeerSoftDeleteRepo` | Sync `DELETE /{group}/{repo}/` | `{ group, repo }`. Atomically renames peer `{group}/{repo}` -> `.trash-{repo}-{unixnano}`; returns `409` if peer repo has active refs/compaction. |
| `0x20` | `PeerLockPut` | Online lock mirror | `{ group, repo, sha256_hex, payload_len }` + lock bytes. |
| `0x21` | `PeerLockDelete` | Online lock mirror | `{ group, repo, sha256_hex }`. |
| `0x22` | `PeerLockList` | Online lock visibility | `{ group, repo }` -> list of peer lock `64hex` IDs. |
| `0x23` | `PeerLockGet` | Online lock fallback | `{ group, repo, sha256_hex }` -> raw lock bytes when lock resides only on peer. |
| `0x30` | `ConfigPush` | Replicated `config.toml` | `{ version, updated_unix, origin_node, prev_sha256, payload_len, sha256_hex }` + raw TOML bytes. |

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
- **Write atomicity:** `writer_actor` inserts `(seq -> entry)` in the same `redb` write transaction that updates `blobs`, `packs`, and `meta.watermark`. When `DeleteBlob` deletes a blob, its `seq_index` entry may be pruned (or skipped during `ListSeqSince` if absent from `blobs`).
- **Compaction neutrality:** `CompactSwap` preserves `loc.seq` on rewritten needles (already enforced in [`src/storage/local_repo.rs`](src/storage/local_repo.rs)) and never mutates `seq_index` or generates new `Local` sequence numbers, so local compaction never triggers WAN re-replication.
- **Disposable rebuild behavior:** On a full `index.redb` rebuild from `.mrpk` TOCs (`full_reindex`), `seq_index` is repopulated from surviving needles' `seq` values with `origin = Local`. Because `ListSeqSince` consumer pulls skip any `(kind, sha256)` already present on the peer, a post-reindex scan at worst performs fast metadata hash comparison rather than transferring payloads.

### 3.3 Cluster State Database (`$MEGAREST_BASE_PATH/.peer-state.redb`)

Stored inside `$MEGAREST_BASE_PATH` alongside `.s3-locks.redb`, `.peer-state.redb` persists cluster identity, fencing state, config replication metadata, and per-repo pull progress:

| Table | Key | Value | Purpose |
|---|---|---|---|
| `cluster_meta` | `&str` | Binary / JSON value | Stores `node_id: [u8; 16]`, `cluster_epoch: u64` (starts at `1`), `standalone_mode: bool`, `init_dev: u64` (device ID guard), `config_version: u64`, `config_updated_unix: u64`, `config_origin_node: [u8; 16]`, `config_sha256: [u8; 32]`, and `config_conflict: bool`. |
| `repo_cursors` | `[group]\0[repo]` | `PeerRepoCursor` | Tracks `peer_pulled_seq: u64` (highest remote `seq` applied locally), `peer_acked_seq: u64` (last `local_seq` confirmed pulled by peer), `last_full_reconcile_unix: u64`, `last_sync_unix: u64`, and `state` (`Synced` \| `CatchingUp` \| `Bootstrapping` \| `NeedsRebootstrap`). |

### 3.4 Unmounted-Disk Safety Guard

When `MEGAREST_PEER_ENABLED=true`, an operator must run `megarest peer init` once after mounting the `bcachefs` storage pool at `$MEGAREST_BASE_PATH`. This creates `.peer-state.redb` (generating `node_id` and recording `stat().st_dev` / `fs_uuid` metadata). On every `serve` startup with replication enabled:
- If `$MEGAREST_BASE_PATH/.peer-state.redb` is missing, `megarest` **fails startup immediately** with an actionable error instead of treating an empty mountpoint on `/` as a blank replica and pulling terabytes onto the root filesystem.
- An explicitly initialized empty disk *with* `.peer-state.redb` triggers automatic empty-disk bootstrap cleanly.

---

## 4. Replication Engine & Consistency Protocol

### 4.1 Consistency Truth Table

For replicated groups (`backend = "local"` and `replicate = true`):

| HTTP Operation | Peer Online & Repo Caught Up | Peer Offline or Repo Lagging | Break-Glass Standalone Mode |
|---|---|---|---|
| `GET` / `HEAD` / `LIST` (all non-lock kinds) | Local (`200` / `206` / `404`); auto-heals from peer on local `EIO` or SHA-256 mismatch | Local (`200` / `206` / `404`) | Local (`200` / `206` / `404`) |
| `POST` (`data`, `index`, `snapshots`, `keys`) | Local commit (`origin=Local`) -> `200 OK`; streamed async over QUIC | Local commit (`origin=Local`) -> `200 OK`; queued via `seq_index` | Local commit -> `200 OK` |
| `POST` / `DELETE` / `LIST` on `locks/*` | Best-effort mirror `POST`/`DELETE` (`2s` timeout); `LIST` unions local + peer; `GET` falls back to peer | Local-only `locks` (safe: non-lock `DELETE` is blocked) | Local-only `locks` |
| `DELETE` (`data`, `index`, `snapshots`, `keys`, `config`) | **Synchronous peer-first delete** (`PeerDelete` then local `DeleteBlob` -> `200 OK` / `404`) | **`503 Service Unavailable`** (`Retry-After: 30`) | Local delete -> `200 OK` (bumps `cluster_epoch` at activation) |
| `POST /{group}/{repo}/?create=true` | **Synchronous `PeerCreateRepo`** then local create -> `200 OK` | **`503 Service Unavailable`** | Local create -> `200 OK` |
| `POST /{group}/{repo}/config` | **Synchronous `PeerPutConfig`** then local write -> `200 OK` | **`503 Service Unavailable`** | Local write -> `200 OK` |
| `DELETE /{group}/{repo}/` (soft-delete) | **Synchronous `PeerSoftDeleteRepo`** then local `.trash-*` rename (`409` if busy on either) | **`503 Service Unavailable`** | Local `.trash-*` rename -> `200 OK` |

Non-replicated local groups (`replicate = false`) and S3-backed groups (`backend = "s3"`) never replicate or consult the peer and retain pure single-node behavior.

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
2. **Consistent-prefix ordering barrier:** Within a `ListSeqSince` batch, `Data` and `Keys` blobs transfer concurrently (up to `MEGAREST_PEER_CONCURRENCY`, default `4`) subject to the token-bucket rate limiter (`MEGAREST_PEER_MAX_BANDWIDTH`). `Index`, `Snapshots`, and `Config` entries wait behind a barrier until **every** lower-`seq` `Data` and `Keys` entry has committed locally. Thus, if Node A dies mid-backup, Node B always holds a consistent prefix (no `snapshot` or `index` pointing at missing `data` packs).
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

## 5. Replicated `config.toml`, Replication Opt-Out & Friend Quotas

### 5.1 Extended `config.toml` Schema (`#[serde(deny_unknown_fields)]`)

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

[default]
backend = "local"
pack_target_size = "1GiB"
replicate = true                # default true for backend = "local"; S3 never replicates
snapshot_schedule = "6h"        # optional managed bcachefs snapshot interval
snapshot_retention = "7d:28,30d:12" # optional retention policy

[groups.friends-alice]
quota = "2TiB"                  # optional logical_bytes ceiling for this group
# Inherits replicate = true, snapshot_schedule, snapshot_retention from [default]

[groups.scratch]
replicate = false               # opt out of Home <-> Colo replication
snapshot_schedule = "off"       # opt out of bcachefs snapshots
quota = "250GiB"
```

Field resolution rules:
- `replicate`: `GroupConfig.replicate` -> `DefaultConfig.replicate` -> `true` (when effective backend is `Local`). Setting `replicate = true` on a `backend = "s3"` group is rejected at config validation time.
- `quota`: `Option<String>` parsed via `parse_bytes` into `Option<u64>` (`GroupConfig.quota` -> `DefaultConfig.quota` -> `None`). Enforced against the sum of `RepoStats.logical_bytes` across non-trash repos in `{group}`.
- `snapshot_schedule` & `snapshot_retention`: parsed durations / tiered keep specs (`GroupConfig` -> `DefaultConfig` -> `MEGAREST_BCACHEFS_*` env defaults).

### 5.2 Versioned `config.toml` Replication Over QUIC

Because both nodes need identical user credentials, group declarations, and quotas:
1. **Local edits anywhere (even offline):** Edits performed via the Admin UI Config Editor or `megarest config` CLI atomically increment `[meta].version` (`max(local_version, peer_version) + 1`), set `updated_unix` and `origin_node`, persist `config.toml`, reload `AuthStore`, and—if the CLI did the edit—signal the running daemon (`SIGHUP` or control reload) to push `ConfigPush` over QUIC.
2. **Peer convergence (`ConfigPush` & `Hello`):**
   - If incoming `(version, updated_unix, origin_node)` strictly supersedes local metadata, the receiver validates the TOML cleanly (`CompiledAuth::compile` — rejecting corrupt configs without overwriting disk), writes `config.toml` atomically (preserving file mode/ownership), updates `.peer-state.redb`, and triggers `Reloader` so `AuthStore` updates live.
   - **Partition concurrent-edit conflict detection:** If a peer presents a different `config_sha256` whose `prev_sha256` does **not** match the receiver's ancestor (both nodes independently edited `config.toml` while disconnected), the higher `(version, updated_unix, origin_node)` still wins for continuity, the displaced file is saved as `config.toml.conflict-{unix}`, `config_conflict = true` is set in `.peer-state.redb`, and a warning banner + Prometheus alert gauge (`megarest_peer_config_conflict == 1`) remain active until acknowledged/cleared in the UI or CLI.
3. **Systemd writeability (`ProtectSystem=strict`):** Update [`systemd/megarest.service`](systemd/megarest.service) to include `ReadWritePaths=/etc/megarest` and update [`megarest.spec`](megarest.spec) so `/etc/megarest` (`0750 megarest:megarest`) and `/etc/megarest/config.toml` (`0640 megarest:megarest`) allow atomic temp-file + `rename` writes by both the `megarest` service user and root-invoked `megarest config` CLI (which already preserves mode/ownership via [`src/cli/cfgtool.rs`](src/cli/cfgtool.rs)).

### 5.3 Friend Quotas & Disk-Full Guard

- **Global free-space floor (`MEGAREST_MIN_FREE_BYTES`, default `10GiB`, `0` disables):** Checked via `statvfs($MEGAREST_BASE_PATH)` (cached briefly, e.g., `1s`, and refreshed on writes).
- **Per-group quota (`quota`):** Checked against the group's cached aggregate `logical_bytes` across `MultiRepo` (warmed on startup, updated atomically on `PutBlob` / `DeleteBlob` / `delete_repo`).
- **Degraded behavior (`507 Insufficient Storage`):**
  - When `group_logical_bytes + upload_len > group_quota` **or** `available_bytes.saturating_sub(upload_len) < min_free_bytes`:
    - Client `POST` of **`data`** blobs fails immediately with **`507 Insufficient Storage`**.
    - **`locks`**, **`DELETE`** (all kinds), **`GET` / `HEAD` / `LIST`**, and small **`config` / `keys` / `index` / `snapshots`** writes (`<= 64 MiB` total prune headroom while over quota, blocked only if disk is critically `< min_free_bytes / 4`) remain **allowed** so friends can run `restic forget --prune` to reclaim space back under quota!
  - Inbound peer replication (`PutReplicatedBlob`) ignores per-group `quota` and enforces only `MEGAREST_MIN_FREE_BYTES`, preventing split-brain replication stalls if a friend exceeded quota while partitioned.

---

## 6. Managed `bcachefs` Subvolume Snapshots (Ransomware Protection)

Even when a friend has `can_delete = true` (or their client machine is compromised by ransomware that runs `restic forget --prune`), `megarest` protects historical backups with **immutable read-only `bcachefs` snapshots stored outside the `/backup/` API namespace**.

### 6.1 Subvolume & Snapshot Layout

```text
$MEGAREST_BASE_PATH/                     # Mounted bcachefs filesystem
  .peer-state.redb
  .s3-locks.redb
  .snapshots/                            # Hidden from client /backup/ API (leading '.')
    {group}/
      20261208T020000Z/                  # `bcachefs subvolume snapshot --read-only`
        {repo}/
          packs/*.mrpk
          deletes.log
  {group}/                               # bcachefs subvolume (replaces plain mkdir)
    {repo}/
      packs/*.mrpk
      deletes.log
      index.redb
    .trash-{repo}-{unixnano}/            # Intra-subvolume atomic rename works unchanged!
```

Why **per-group subvolumes**:
- **Zero disruption to existing repo lifecycle:** Soft-deleting a repo (`{group}/{repo}` -> `{group}/.trash-{repo}-{unixnano}`) remains an atomic intra-subvolume `rename` (with `renameat2(RENAME_NOREPLACE)`) and trash purge calls normal `remove_dir_all` without needing privileged `bcachefs subvolume delete` during client/trash cleanup.
- **Per-group isolation & opt-out:** Scratch groups (`snapshot_schedule = "off"`) stay independent so their churn doesn't pin extents for other friends' groups.
- **Crash-consistent without stopping writers:** Because `.mrpk` appends and `deletes.log` tombstones are self-describing and checksummed, taking `bcachefs subvolume snapshot --read-only` on `{group}/` is always point-in-time consistent even under live `POST` traffic. Optionally, the scheduler flushes dirty `redb` transactions across open repos in `{group}` before snapshotting; even without flushing `index.redb`, any restored snapshot cleanly rebuilds `index.redb` on open.

### 6.2 Auto-Detection, Migration & Permissions

- **Filesystem detection (`statfs`):** On startup / group creation, check `f_type == BCACHEFS_SUPER_MAGIC` (`0xca451a4e`). If `MEGAREST_BCACHEFS_SNAPSHOTS` is `auto` (default), snapshots enable automatically when `$MEGAREST_BASE_PATH` is on `bcachefs` and disable gracefully on ext4/xfs/tmpfs (`error` only if explicitly set to `true` on non-`bcachefs`).
- **Auto-creation & existing-dir migration:** New local groups created when `bcachefs` snapshots are active are created via `bcachefs subvolume create $MEGAREST_BASE_PATH/{group}`. If an existing plain directory `{group}/` is found (upgrading from a non-subvolume layout), `megarest` logs a clear warning and provides `megarest snapshot init-group <group>` (creates `{group}.subvol.tmp`, clones/reflinks contents or moves repos cleanly while idle, and atomically swaps into place).
- **Unprivileged operation (`User=megarest`):** Creating and deleting `bcachefs` subvolumes/snapshots uses `bcachefs` kernel ioctls (`bcachefs subvolume snapshot --read-only` / `bcachefs subvolume delete`). Under `systemd`, `megarest.service` documents granting only the minimal required capability (or configuring `CAP_SYS_ADMIN` / `user_subvol_rm`-equivalent kernel mount permissions when supported by the host kernel) alongside `ReadWritePaths=$MEGAREST_BASE_PATH` so the daemon manages snapshots cleanly without running as root.

### 6.3 Scheduled Snapshots, Retention & CoW Space Accounting

- **Scheduler:** Background task under `MultiRepo`'s `CancellationToken` evaluates each local group's `snapshot_schedule` (e.g., `6h`, `24h`, `off`), skips unchanged groups when no repo's `last_modified_unix` advanced since the previous snapshot, runs `bcachefs subvolume snapshot --read-only $BASE/{group} $BASE/.snapshots/{group}/{UTC_TS}`, and prunes expired snapshots via `bcachefs subvolume delete` according to `snapshot_retention` (supporting simple count/age e.g. `14d` or tiered specs e.g. `24h:7,7d:4,30d:6`).
- **Space attribution (`list-snapshots --json`):** A periodic background task (every `5m` + after create/delete, never during `/metrics` HTTP scrapes) runs `bcachefs subvolume list-snapshots --json --flat --readonly $BASE/{group}` to cache **own (exclusive) bytes** and **cumulative bytes** per snapshot in memory for the Admin UI and Prometheus gauges.

### 6.4 Instant Reflink Repository Restore

Restoring a repository `{repo}` from snapshot `$BASE/.snapshots/{group}/{ts}/{repo}` (to either original `{repo}` if deleted, or a new clone name such as `{repo}-recovered`):
1. Rejects with `409 Conflict` if target `{group}/{target_repo}` already exists (or if soft-delete isn't cleared first).
2. Creates `{group}/tmp/restore-<uuid>/packs/` and reflinks (`libc::ioctl(dst_fd, FICLONE, src_fd)`, falling back to `copy_file_range` only if `EXDEV`/`EOPNOTSUPP`) every `packs/*.mrpk` file and `deletes.log`.
   - **Time & space cost:** `O(pack_count)` syscalls (`< 10 ms` even for a 6.4 TiB repository) and **zero extra physical data blocks** until future compactions diverge.
   - `index.redb` is intentionally **not** copied from the snapshot; opening the restored repository automatically runs fast TOC-based `full_reindex` (`< 2s`) to produce a clean, verified `index.redb`.
3. Atomically renames `tmp/restore-<uuid>` into `{group}/{target_repo}` via `rename_noreplace` and, when online with a peer, propagates the restored repository normally (`PeerCreateRepo` + `seq_index` pull).

---

## 7. Environment Variables, CLI, Admin UI & Prometheus Metrics

### 7.1 New Environment Variables (`MEGAREST_*`)

| Variable | Default | Description |
|---|---|---|
| `MEGAREST_PEER_ENABLED` | `false` | Enable 2-node QUIC replication & cluster state guard (requires `.peer-state.redb`). |
| `MEGAREST_LISTEN_PEER_QUIC` | *(empty)* | UDP `ip:port` bind for incoming QUIC mTLS peer connections (`ALPN = megarest-peer-v1`). |
| `MEGAREST_PEER_ENDPOINT` | *(empty)* | Peer UDP `host:port` target to dial proactively (supports NAT/dynamic Home client dialing static Colo). |
| `MEGAREST_PEER_TLS_CERT_FILE` | *(unset)* | Local node ML-DSA-65/87 peer certificate PEM path. |
| `MEGAREST_PEER_TLS_KEY_FILE` | *(unset)* | Local node ML-DSA-65/87 peer private key PKCS#8 PEM path (`0600`). |
| `MEGAREST_PEER_CERT_SHA256` | *(unset)* | Expected 64-hex SHA-256 fingerprint of the peer's DER leaf certificate (enforced during mTLS). |
| `MEGAREST_PEER_CONCURRENCY` | `4` | Max concurrent blob fetch streams per repository during catch-up/bootstrap. |
| `MEGAREST_PEER_MAX_BANDWIDTH` | `0` *(unlimited)* | Optional WAN replication rate cap (e.g., `20MiB/s` or `20MiB`). |
| `MEGAREST_PEER_SYNC_TIMEOUT` | `5s` | Max wait for bidirectional catch-up on synchronous `DELETE` / `init` / `config` / repo delete before `503`. |
| `MEGAREST_PEER_RECONCILE_INTERVAL` | `24h` | Periodic full anti-entropy hash reconciliation interval (`0` disables periodic sweep). |
| `MEGAREST_MIN_FREE_BYTES` | `10GiB` | Global `statvfs` free-space floor below which client `data` uploads (and inbound replication) reject with `507`. |
| `MEGAREST_BCACHEFS_SNAPSHOTS` | `auto` | Managed `bcachefs` subvolume snapshots: `auto` (enable on `bcachefs`), `true` (require), or `false`. |
| `MEGAREST_BCACHEFS_BIN` | `bcachefs` | Path/binary name for `bcachefs` subvolume management CLI. |
| `MEGAREST_BCACHEFS_DEFAULT_SCHEDULE` | `off` | Default snapshot interval when omitted from `config.toml` `[default]` (e.g. `6h`). |
| `MEGAREST_BCACHEFS_DEFAULT_RETENTION` | `7d:14,30d:6` | Default retention policy for managed read-only snapshots. |

### 7.2 CLI Subcommands

- **`megarest peer keygen --out-dir <dir> [--alg ml-dsa-65|ml-dsa-87]`** — Generates node ML-DSA cert/key PEMs and prints `MEGAREST_PEER_CERT_SHA256=<hex>`.
- **`megarest peer init`** — Initializes `$MEGAREST_BASE_PATH/.peer-state.redb` (generating `node_id`, recording filesystem mount guard, `cluster_epoch = 1`) on a freshly mounted `bcachefs` disk.
- **`megarest peer status [--json]`** — Queries local Admin UI/status socket or `.peer-state.redb` for peer connection state, RTT, epoch, config version/conflict state, and per-repo replication lag.
- **`megarest peer resync [<group>/<repo>]`** — Triggers immediate full-set anti-entropy reconciliation across all replicated repos (or one repo).
- **`megarest peer break-glass --confirm "ENABLE STANDALONE MODE"`** — Increments `cluster_epoch` and enters standalone mode so `DELETE`/`init`/`config` resume after permanent peer death.
- **`megarest peer rebootstrap --confirm "REBOOTSTRAP FROM PEER"`** — Adopts the higher-epoch peer's `cluster_epoch`, purges conflicting local divergence (or moves to `.trash-*`), and pulls clean state from the peer.
- **`megarest snapshot {list, create, restore, delete, init-group}`** — Inspect RO snapshots (including exclusive/cumulative CoW sizes), trigger immediate snapshots, restore a repo via `FICLONE` reflink (`--target`), delete snapshots, or migrate a pre-existing plain group directory into a `bcachefs` subvolume.
- **`megarest config ...` extensions:** Adds `--replicate <bool>`, `--quota <bytes|none>`, `--snapshot-schedule <dur|off>`, `--snapshot-retention <spec>` to `group` subcommands, bumps `[meta]` version/timestamp, and optionally signals the running daemon to reload and `ConfigPush` immediately.

### 7.3 Admin Web UI Extensions

All new UI routes enforce existing `UiAuthManager` sessions, `CrossOriginProtection` CSRF checks, `?format=json`, `Notify`-coalesced SSE updates, and exact typed confirmations:

1. **Tab 6 — Peer (`/peer`, `/peer/events`):**
   - Connection badge (`Connected` / `Disconnected` / `NeedsRebootstrap` / `Standalone`), QUIC RTT, peer endpoint, local & peer ML-DSA certificate details (`sig_alg`, `sha256_fingerprint`, expiry), `node_id`, and `cluster_epoch`.
   - Config replication status (`version`, `updated_unix`, `origin_node`) + prominent conflict alert banner if `config_conflict == true` with conflict diff summary and clear action.
   - Per-repo replication lag table (`peer_pulled_seq`, `peer_acked_seq`, `sync_state`, bytes/objects pending, last synced timestamp) + **Resync Now** trigger (`POST /peer/resync`).
   - **Typed-confirmation danger actions:**
     - `POST /peer/break-glass` (typed confirmation: `"ENABLE STANDALONE MODE"`)
     - `POST /peer/rebootstrap` (typed confirmation: `"REBOOTSTRAP FROM PEER"`)
2. **In-UI Config Editor (inside `/groups` and `/groups/{group}`):**
   - Forms to add/edit/remove global `[[users]]` and `[groups.<name>].users` (bcrypt-hashed server-side via `spawn_blocking`), set `can_delete` / `can_delete_repo`, create/edit groups (`replicate`, `quota`, `snapshot_schedule`, `snapshot_retention`).
   - Saves atomically with bumped `[meta]` version, reloads `AuthStore` immediately, and pushes `ConfigPush` over QUIC when peer is online.
3. **Managed `bcachefs` Snapshots UI (on `/groups/{group}` and `/groups/{group}/snapshots`):**
   - Group quota progress bar (`logical_bytes / quota`) and snapshot policy summary.
   - Table of RO snapshots showing timestamp, exclusive (`own`) CoW bytes, cumulative bytes, and repo list.
   - **Take Snapshot Now** (`POST /groups/{group}/snapshots/create`), **Restore Repo** via `FICLONE` reflink (`POST /groups/{group}/snapshots/{snap}/restore` with `source_repo` and `target_repo`), and **Delete Snapshot** (`POST /groups/{group}/snapshots/{snap}/delete` with typed confirmation `{snap}`).

### 7.4 Prometheus Metrics (`GET /metrics`)

All new metrics read strictly from atomic counters and cached snapshots in RAM (zero live QUIC round-trips, zero disk walks, and zero `bcachefs` subprocess calls during `/metrics` scrapes):

- `megarest_peer_connected` (`0|1`), `megarest_peer_rtt_seconds`, `megarest_peer_cluster_epoch`, `megarest_peer_standalone_mode` (`0|1`), `megarest_peer_needs_rebootstrap` (`0|1`), `megarest_peer_config_version`, `megarest_peer_config_conflict` (`0|1`)
- `megarest_peer_repo_lag_seqs{group,repo}`, `megarest_peer_repo_unsynced_bytes{group,repo}`
- `megarest_peer_replicated_blobs_total{dir="in|out"}`, `megarest_peer_replicated_bytes_total{dir="in|out"}`, `megarest_peer_healed_blobs_total`, `megarest_peer_sync_ops_total{op,result}`
- `megarest_group_quota_bytes{group}`, `megarest_group_logical_bytes{group}`, `megarest_fs_free_bytes`, `megarest_quota_rejections_total{reason="group_quota|min_free"}`
- `megarest_bcachefs_snapshots_count{group}`, `megarest_bcachefs_snapshot_exclusive_bytes{group}`, `megarest_bcachefs_snapshot_last_success_seconds{group}`

---

## 8. Phased Implementation & Fault-Injection Test Plan (Phases 7–12)

Continuing directly from the completed single-node Phases 1–6 in [`DESIGN.md`](DESIGN.md):

- **Phase 7 — Storage & Quota Foundation:**
  - Add `seq_index` (`INDEX_SCHEMA_VERSION = 2`) to [`src/storage/redb_index.rs`](src/storage/redb_index.rs) with `Local` vs `Replicated` origin tracking and automatic v1->v2 TOC rebuild on open.
  - Create `$MEGAREST_BASE_PATH/.peer-state.redb` store + unmounted-disk guard.
  - Extend `AuthConfigFile`, `DefaultConfig`, and `GroupConfig` (`[meta]`, `replicate`, `quota`, `snapshot_schedule`, `snapshot_retention`), add `MEGAREST_MIN_FREE_BYTES`, and implement `507 Insufficient Storage` enforcement with prune/lock headroom.
- **Phase 8 — `aws-lc-rs` Migration & PQC QUIC Peer Transport:**
  - Switch [`Cargo.toml`](Cargo.toml) TLS stack from `ring` to `aws-lc-rs`, upgrade `rustls >= 0.23.44`, add `quinn` (`rustls-aws-lc-rs`) and `rcgen`.
  - Update [`src/x509.rs`](src/x509.rs) with ML-DSA-44/65/87 and P-384 OID recognition.
  - Build `src/peer/` (`transport.rs`, `certs.rs`, `protocol.rs`) implementing `ALPN = megarest-peer-v1`, ML-DSA pinned-cert mTLS + ML-KEM key exchange, NAT-friendly symmetric multiplexing, dual-dial tie-breaking, and `megarest peer keygen` / `init`.
- **Phase 9 — Async Replication, Sync Coordination & Self-Healing:**
  - Implement per-repo cursor pullers with `SeqNotify`, concurrent `FetchBlob`, token-bucket bandwidth throttling, and consistent-prefix barriers.
  - Implement synchronous peer-first `PeerDelete` (`sync_delete_lock`), `PeerCreateRepo`, `PeerPutConfig`, `PeerSoftDeleteRepo`, and online `locks/*` visibility.
  - Implement empty-disk bootstrap, periodic anti-entropy reconciliation, `cluster_epoch` fencing (`break-glass` / `rebootstrap`), and transparent read/`verify` self-healing on `EIO` or SHA-256 mismatch.
- **Phase 10 — Versioned `config.toml` Replication:**
  - Implement `ConfigPush` + `Hello` config convergence, conflict backup (`config.toml.conflict-*`), and `systemd/megarest.service` + `megarest.spec` writeability updates for `/etc/megarest`.
- **Phase 11 — Managed `bcachefs` Subvolume Snapshots:**
  - Implement `statfs` `BCACHEFS_SUPER_MAGIC` detection, per-group subvolume creation/migration, scheduled `--read-only` snapshots + tiered retention pruning, cached `list-snapshots --json` usage accounting, and `FICLONE` instant reflink repo restores.
- **Phase 12 — Admin UI, CLI, Metrics & Fault-Injection Suite:**
  - Implement Tab 6 (`/peer`), in-UI `config.toml` editor, group Snapshots UI, CLI parity (`peer`, `snapshot`, extended `config`), and Prometheus metrics.
  - Add automated 2-node fault-injection integration tests (loopback QUIC):
    1. Partition during bulk `POST`s on both Home & Colo followed by bidirectional resync and consistent-prefix crash simulation mid-backup.
    2. Rejection (`503`) of non-lock `DELETE` / `?create=true` / `POST /config` / repo delete while peer is offline, and restoration of `locks` + `POST` + `GET` availability.
    3. Concurrent `PeerDelete` race against unseen peer writes (`expected_peer_max_seq` mismatch -> safe retry/abort).
    4. Break-glass `cluster_epoch` bump + stale-node reconnect fencing (`NeedsRebootstrap`) + clean rebootstrap.
    5. Empty initialized disk auto-bootstrap vs. uninitialized mountpoint safety abort.
    6. Induced local `.mrpk` bit-rot / `EIO` -> transparent read-time self-heal from peer.
    7. Over-quota (`507`) blocking new `data` while permitting `locks` + `forget --prune` + inbound replication.
    8. Concurrent `config.toml` partition edit conflict detection + convergence.
    9. `FICLONE` reflink snapshot restore + automatic `index.redb` TOC rebuild verification.
