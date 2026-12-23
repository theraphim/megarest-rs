# `megarest` (Rust) — Multi-Peer & Tiered Per-Group Replication (`megarest-peer-v2`)

This document specifies the multi-peer, tiered per-group active/passive/archive replication, relay-capable blob forwarding, N-active 2-phase commit (2PC), async durable tombstones, per-group epoch fencing, multi-peer `ConfigStore` gossip, and federated friend-peering architecture extending [`SPEC.md`](SPEC.md), [`DESIGN.md`](DESIGN.md), and [`REPLICATION.md`](REPLICATION.md).

> **Document Status:** Design specification (planned Phases 14–19, building on the implemented single-node Phases 1–6 in [`DESIGN.md`](DESIGN.md) and 2-node `megarest-peer-v1` replication + `bcachefs` snapshots + User Portal Phases 7–13 in [`REPLICATION.md`](REPLICATION.md)).

---

## 1. Goals, Topologies & Core Guarantees

`megarest-peer-v1` assumes exactly two symmetric peers, one cluster-wide `cluster_epoch`, one `config_synced_sha256` baseline, binary `WriteOrigin::{Local, Replicated}`, and a boolean `replicate` flag per group. `megarest-peer-v2` removes those single-peer couplings to cleanly support two real-world scenarios in the same binary:

1. **Own fleet with tiered redundancy (now):** Multiple operator-owned nodes (for example `home`, `colo`, `office`, and an offsite `nas`), where each group picks its own placement and role tier — some groups active-active across 2–3 nodes, some mirrored to a passive/archive offsite box, and single-node groups hosted on only one machine.
2. **Mutual/federated backup with friends' `megarest` instances (future):** Independent administrators peering over ML-DSA pinned mTLS with **zero shared `config.toml` / `ui-users.toml`**, explicit per-peer group allowlists, and optional local ↔ remote group-name remapping (for example, your `photos` group backed up passively to a friend's `from-paul-photos`, and their `family` group stored passively in your `friend-bob-family`).

```mermaid
flowchart LR
    Home["home (fleet active)"] <-->|"QUIC v2 mTLS: sync_config=bidirectional"| Colo["colo (fleet hub / active)"]
    Colo -->|"QUIC v2 mTLS: colo=push / nas=pull (relay from home)"| Nas["nas (passive / archive replica)"]
    Colo <-->|"QUIC v2 mTLS: sync_config=none (remapped groups)"| Bob["friend-bob (external megarest)"]
```

### 1.1 Per-Group Role & Operation Truth Table

For each group declared in `config.toml` (or mapped via `peers.toml`), every node resolves a single local hosting state (`Active`, `Passive`, `Archive`, or `Not hosted`).

| Operation | Active (local role) | Passive (local role) | Archive (`ignore_deletes = true`) | Not hosted |
|---|---|---|---|---|
| `GET` / `HEAD` / `LIST` (non-lock) | Local (`200` / `206` / `404`); auto-heals from connected peers (active first) | Local (`200` / `206` / `404`); auto-heals from connected peers | Local (`200` / `206` / `404`); auto-heals from connected peers | `404 Not Found` |
| `POST` (`data`, `index`, `snapshots`, `keys`) | Local commit (`source_slot = 0`) → `200 OK`; streamed async via `SeqNotify` | `403 Forbidden` | `403 Forbidden` | `404 Not Found` |
| `locks/*` (`POST` / `DELETE` / `LIST` / `GET`) | Local commit + best-effort mirror/union/fallback across **online active peers** of the group | **Local-only ephemeral locks** (allows stock `restic restore` / `check` without `--no-lock`; never mirrored) | **Local-only ephemeral locks** (allows stock `restic restore` / `check` without `--no-lock`; never mirrored) | `404 Not Found` |
| `DELETE` (non-lock), `POST ?create=true`, `POST /config`, `DELETE /{repo}/` | Synchronous **2PC** (`PrepareMutation` → `CommitMutation`) across all non-fenced active peers of the group (`503` if any is offline/lagging unless fenced via break-glass) | `403 Forbidden` | `403 Forbidden` | `404 Not Found` |
| Inbound blob replication (`ListSeqSince` / `FetchBlob`) | Pulls from active peers of the group (bypasses quota; enforces `MEGAREST_MIN_FREE_BYTES`) | Pulls from any connected upstream active or passive peer (relay-capable) | Pulls from any connected upstream active or passive peer (relay-capable) | Ignored |
| Inbound delete / soft-delete propagation | Synchronous 2PC participant; `CommitActor` writes `MRDEL002` + `SeqEntry::Delete` atomically (and `soft_deleted_repos` for repo soft-deletes) | Applies `SeqEntry::Delete` in exact causal `seq` order from `ListSeqSince` (and `soft_deleted_repos` from `ListRepos`); runs one-time destructive `ListKindHashes` reconcile on `tombstones_truncated` | **Ignores** `SeqEntry::Delete`, `soft_deleted_repos`, and `tombstones_truncated` (strictly additive) | Ignored |
| Read-time / `verify` self-healing | Active peers first, then passive/archive peers (SHA-256 verified) | Active peers first, then other passive/archive peers (SHA-256 verified) | Active peers first, then other passive/archive peers (SHA-256 verified) | — |

### 1.2 Core Connectivity & Consistency Invariants

1. **Direct mesh required only among active peers of the same group:** All non-fenced **active** peers hosting a given group must have direct authenticated QUIC links to one another (public IPs, NAT-to-public dialing, or WireGuard) so synchronous 2PC and online lock visibility never depend on an intermediary hop.
2. **Passive and archive replicas may hang off any single connected peer:** Unified source-tracked puts and deletes in `index.redb::seq_index` (plus `soft_deleted_repos` in `.peer-state.redb`) let a NAT-bound `nas` or external friend connect only to `colo` and still receive backups and deletions originated on `home`.
3. **Strict local hosting:** A node never creates directories, `bcachefs` subvolumes, or snapshots for groups it does not host, returns `404 Not Found` on `/backup/{group}/...` and `/t/<token>/...` for non-hosted groups, and skips eager local secret-file validation for non-hosted groups.
4. **Backward-compatible `.mrpk` v2 (`MRPK0002`) and `deletes.log` v2 (`MRDEL002`):** Newly written and compacted pack segments upgrade to `MRPK0002` (80-byte `NeedleHeader` and `TocEntry` adding `source_node_id: [u8; 16]`), and `deletes.log` upgrades to `MRDEL002` / `MRD2` (24-byte header with `min_retained_delete_seq` + 100-byte records carrying `delete_seq`, `kind`, `sha256`, `source_node_id`, and `created_unix`). Readers remain 100% compatible with existing `MRPK0001` and `MRDEL001` files forever. This keeps `index.redb` genuinely 100% disposable and unifies puts + blob deletes into a single causally ordered `seq_index` / `ListSeqSince` stream.

---

## 2. Configuration Split: Node-Local `peers.toml` & Replicated `config.toml`

> [!IMPORTANT]
> **Security Boundary:** Transport endpoints, ML-DSA certificate pins, `sync_config` trust levels, and external peer group allowlists/name mappings are **strictly node-local policy** in `peers.toml`. A compromised or untrusted peer can never push a `config.toml` update that modifies TLS pins, promotes itself to `bidirectional` config sync, or grants itself access to additional local groups.

### 2.1 Node-Local `peers.toml` (`MEGAREST_PEERS_FILE`)

Loaded with `#[serde(deny_unknown_fields)]` from `MEGAREST_PEERS_FILE` (default unset; packaged sample `/etc/megarest/peers.toml`):

- `node_name: String` — canonical human-readable node name (`^[a-z0-9][a-z0-9._-]{0,63}$`) referenced by `config.toml` placement lists, Prometheus labels, and the Admin UI. Paired with the immutable random `node_id: [u8; 16]` persisted in `.peer-state.redb`.
- `[[peers]]` entries:
  - `name: String` — unique peer identifier (`^[a-z0-9][a-z0-9._-]{0,63}$`, must not equal `node_name`).
  - `cert_sha256: String` — unique 64-hex SHA-256 digest of the peer's ML-DSA leaf DER certificate.
  - `endpoint: Option<String>` — optional UDP `host:port` to dial proactively (omitted for inbound-only NAT peers).
  - `sync_config: "none" | "pull" | "push" | "bidirectional"` — directional from the local node's perspective; defaults to `"none"` (fail-closed for external/friend peers):
    - `"bidirectional"`: trusted fleet peer; exchanges and gossips `config.toml` and `ui-users.toml` pushes in both directions.
    - `"push"`: sends outbound `ConfigPush` updates to this peer and rejects inbound `ConfigPush` from it (used on `colo` for follower `nas`).
    - `"pull"`: accepts inbound `ConfigPush` updates from this peer and never pushes back; when a node has `>= 1` `"pull"` peer and no `"bidirectional"` / `"push"` peers, local Admin UI / User Portal config mutations are treated as read-only (used on `nas` for `colo`).
    - `"none"`: untrusted/external peer; rejects `ConfigPush` completely and never participates in fleet config gossip.
  - Optional per-peer transport overrides: `max_bandwidth` (e.g., `"20MiB/s"`), `concurrency` (default inherits `MEGAREST_PEER_CONCURRENCY`), `congestion_control` (`"bbr"` | `"cubic"`, default inherits `MEGAREST_PEER_CONGESTION_CONTROL`).
  - Optional `allowed_groups: Option<Vec<String>>` — restricts a trusted peer to a subset of fleet groups (omitted = all shared fleet groups placed on both nodes in `config.toml`).
  - Optional `[[peers.groups]]` — explicit per-group authorization, role override, and federated name mapping:
    - `local: String` — group name on **this** node.
    - `remote: Option<String>` — group name on the **remote** peer (defaults to `local`).
    - `role: "active" | "passive_target" | "passive_source"`:
      - `"active"`: peer is an active read/write co-owner of `local` (2PC participant + lock mirror + blob/tombstone sync).
      - `"passive_target"`: peer pulls **from** us (we serve read/pull/tombstone RPCs; peer is strictly forbidden from sending 2PC, lock, or push RPCs).
      - `"passive_source"`: we pull **from** peer (our local group is `Passive` or `Archive` pulling blobs and optionally tombstones from `remote` on the peer).
    - `ignore_deletes: bool` — default `false`. When `true` on a `"passive_source"` mapping, this node treats `local` as an **Archive** replica (ignores blob tombstones and repo soft-deletes, never runs destructive reconcile).

```toml
# /etc/megarest/peers.toml (example on node "colo")
node_name = "colo"

# 1. Trusted fleet active peer (bidirectional config gossip, placement from config.toml)
[[peers]]
name = "home"
cert_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
# endpoint omitted: home is behind residential NAT and dials colo proactively
sync_config = "bidirectional"
max_bandwidth = "40MiB/s"
concurrency = 16

# 2. Fleet passive/archive NAS (colo pushes config to nas; nas sets sync_config = "pull" for colo)
[[peers]]
name = "nas"
cert_sha256 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
endpoint = "nas.internal:18443"
sync_config = "push"
max_bandwidth = "25MiB/s"

# 3. External federated friend (separate admin, zero config sync, remapped mutual backups)
[[peers]]
name = "friend-bob"
cert_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
endpoint = "backup.bob.example:18443"
sync_config = "none"
max_bandwidth = "10MiB/s"

# We push our "photos" group passively to Bob's "from-paul-photos"
[[peers.groups]]
local = "photos"
remote = "from-paul-photos"
role = "passive_target"

# We pull Bob's "family" group passively into our append-only archive "friend-bob-family"
[[peers.groups]]
local = "friend-bob-family"
remote = "family"
role = "passive_source"
ignore_deletes = true
```

### 2.2 Shared `config.toml` Extensions ([`src/auth/mod.rs`](src/auth/mod.rs))

`AuthConfigFile` adds optional `[replication_profiles.<name>]` presets and inline placement fields on `[default]` and `[groups.<name>]` while keeping strict `#[serde(deny_unknown_fields)]`:

```toml
[replication_profiles.critical]
active = ["home", "colo", "office"]
passive = ["nas"]

[replication_profiles.standard]
active = ["home", "colo"]
archive = ["nas"]

[default]
backend = "local"
pack_target_size = "1GiB"
replication_profile = "standard"

[groups.photos]
replication_profile = "critical"
quota = "4TiB"

[groups.work]
# Inline override of [default] placement
active = ["home", "colo"]
passive = ["office"]

[groups.local-scratch]
# Single-node group: unambiguously local-only on "home"
active = ["home"]

[groups.offsite-s3]
backend = "s3"
s3_bucket = "restic-offsite"
s3_secret_key_file = "/etc/megarest/offsite-s3.secret"
# Placement fields are rejected on backend = "s3"
```

Resolution and validation rules:
1. **Precedence (peer mode, `MEGAREST_PEER_ENABLED=true`):** For each local group, resolve placement from: explicit inline `active` / `passive` / `archive` on `[groups.<name>]` → `[groups.<name>].replication_profile` → `[default]` inline fields → `[default].replication_profile`. Setting both `replication_profile` and inline `active` / `passive` / `archive` on the same table is rejected as ambiguous. When `MEGAREST_PEER_ENABLED=false` (single-node mode), placement fields are omitted and all local groups are hosted locally.
2. **Legacy `replicate` flag removed:** Boolean `[default].replicate` and `[groups.<name>].replicate` are removed from the runtime schema. If `replicate` is encountered in `config.toml` while `MEGAREST_PEER_ENABLED=true`, validation fails with an explicit error pointing to `megarest peer migrate` (Section 8).
3. **Disjointness & backend checks:** Node names must be unique and disjoint across `active`, `passive`, and `archive` within a group. Referenced `replication_profile` names must exist. Setting `active` (with >1 node), `passive`, or `archive` on a `backend = "s3"` group is a validation error.
4. **Single-node placement:** A group with `active = ["home"]` and empty `passive` / `archive` is local-only on `home` (`404` on all other nodes) with zero replication overhead.
5. **Strict local hosting & heterogeneous fleet validation:** Replace `CompiledAuth::from_file_doc_with_defaults` entrypoints with `CompiledAuth::from_file_doc_with_local_node(..., local_node_name: Option<&str>, peers_cfg: Option<&PeersConfig>)` (passing `None` in single-node mode preserves existing behavior). For every group, compilation records `local_role: GroupLocalRole` (`Active | Passive | Archive | NotHosted`) and `peer_assignments`:
   - For **`NotHosted`** groups:
     - `/backup/{group}/...`, `/t/<token>/...`, and `/portal/groups/{group}/...` return `404 Not Found`.
     - [`StorageManager`](src/storage/multi_repo.rs) and the `bcachefs` snapshot scheduler never create directories, subvolumes, or snapshots for them.
     - **Skip eager local secret-file reads** (such as `s3_secret_key_file` and `s3_ca_file`) so `ConfigPush` validation succeeds on fleet nodes that do not host that S3 group or possess its secret file.
   - Groups declared via `[[peers.groups]]` with `role = "passive_source"` on an external peer (`sync_config = "none"`) must still exist locally under `[groups.<local>]` (defining local `quota`, `pack_target_size`, and `snapshot_*` policy) and resolve to `Passive` or `Archive` according to `ignore_deletes`.

### 2.3 Clean Break from Legacy Single-Peer Env Vars

Whenever `MEGAREST_PEER_ENABLED=true`, `MEGAREST_PEERS_FILE` (`peers.toml`) is **mandatory** — there is no runtime fallback or synthetic `"local"` / `"peer"` identity. Runtime `PeerConfig` drops `MEGAREST_PEER_ENDPOINT` and `MEGAREST_PEER_CERT_SHA256`:
- If `MEGAREST_PEERS_FILE` is unset when `MEGAREST_PEER_ENABLED=true`, startup fails immediately with an actionable error.
- If either legacy `MEGAREST_PEER_ENDPOINT` or `MEGAREST_PEER_CERT_SHA256` is present without `MEGAREST_PEERS_FILE`, the startup error explicitly instructs the operator to run `megarest peer migrate` (Section 8) to generate `peers.toml`, rewrite `config.toml`, update sysconfig, and migrate `.peer-state.redb`.

### 2.4 Hot-Reloading `peers.toml` ([`src/reload.rs`](src/reload.rs))

`Reloader::reload` adds `peers.toml` alongside `config.toml`, `ui-users.toml`, and HTTP TLS certs:
- Triggered on `SIGHUP` and `POST /tools/reload`. `peers.toml` is **read-only in the Admin UI** (edited on disk or via CLI tools for security).
- Validation happens completely before mutation: an invalid `peers.toml` logs an error, increments reload failure metrics, and **preserves the previous valid peer table and live connections**.
- On valid reload:
  1. Atomically swaps the inbound TLS pin map (`ArcSwap<HashMap<[u8; 32], String>>`) in `DynamicPeerCertVerifier`.
  2. Computes the diff against active `PeerSlot`s:
     - **Removed peer or changed `cert_sha256`:** closes the active connection cleanly, cancels its dial/ping tasks, and removes its pin.
     - **Added peer or changed `endpoint`:** creates a new `PeerSlot` and starts/restarts its dial loop (without disturbing unrelated connections or HTTP listeners).
     - **Changed `sync_config`, `max_bandwidth`, `concurrency`, `congestion_control`, `allowed_groups`, or `[[peers.groups]]`:** swaps slot policy atomically, updates token-bucket limiters, triggers `reconcile_configs_if_needed`, and runs `discover_and_schedule_all` for affected groups.

---

## 3. Multi-Peer PQC QUIC Transport & Wire Protocol (`ALPN = megarest-peer-v2`)

`megarest-peer-v2` is a clean protocol version bump (`PEER_ALPN = b"megarest-peer-v2"`, `PROTOCOL_VERSION = 2`) with no dual v1/v2 wire negotiation; fleet nodes upgrade together while `.peer-state.redb` auto-migrates on startup.

Stream framing remains identical to [`src/peer/wire.rs`](src/peer/wire.rs):

```text
+---------------+-------------+-------------------+------------------------------+
| version: u8=2 | op_tag: u8  | header_len: u32le | header_json (UTF-8 JSON)     |
+---------------+-------------+-------------------+------------------------------+
| optional payload bytes (exact length declared in header_json.payload_len)     |
+--------------------------------------------------------------------------------+
```

Payloads stream in `256 KiB` chunks (`STREAM_CHUNK_BYTES`) with incremental SHA-256 verification; `header_len` is capped at `16 MiB` (`MAX_HEADER_BYTES`). Control/metadata/lock/2PC/ping streams use `PEER_STREAM_PRIORITY_CONTROL = 10`, and bulk `FetchBlob` responses use `PEER_STREAM_PRIORITY_BULK = 0`.

### 3.1 Multi-Pin `DynamicPeerCertVerifier` ([`src/peer/tls.rs`](src/peer/tls.rs))

- Retains the pure post-quantum TLS 1.3 suite (`aws-lc-rs`, `MLKEM1024` / `MLKEM768` only, ML-DSA leaf certificates, no classical ECC fallback).
- **Inbound (`ClientCertVerifier`):** Parses the leaf cert, enforces `ML-DSA-*` and validity window, computes `pin = Sha256(leaf_cert_der)`, and looks up `pin` in the hot-reloaded `ArcSwap<HashMap<[u8; 32], String>>` using constant-time digest comparison across configured pins. Rejects unknown pins during the TLS handshake before allocating any RPC state.
- **Outbound (`ServerCertVerifier`):** Each dialer pins strictly to the single target peer's `cert_sha256`.
- **Cryptographic identity binding:** On both inbound and outbound connections, `PeerTransport` extracts the verified leaf certificate from `conn.peer_identity()`, recomputes `Sha256(leaf_der)`, and binds the connection directly to the matching `peer_name` from `peers.toml`. `Hello` / `HelloAck` cannot spoof another peer's name or pin; any mismatch closes the connection immediately.

### 3.2 Multi-Peer `PeerTransport` ([`src/peer/transport.rs`](src/peer/transport.rs))

- Replaces the single `active_conn` / `status` fields with `slots: RwLock<HashMap<String, Arc<PeerSlot>>>`.
- Each `PeerSlot` owns:
  - `active_conn: Mutex<Option<ActiveConn>>` (`id`, `conn`, `dir`, `peer_node_id: [u8; 16]`, `accept_task`).
  - `status: RwLock<PeerLinkStatus>` (`configured_endpoint`, `remote_addr`, `peer_node_name`, `peer_node_id_hex`, `peer_cert`, `peer_group_hellos`, `peer_config_meta`, `peer_ui_users_meta`, `rtt_ms`, `remote_free_bytes`, `quic_stats`, `quic_rates`, `state`).
  - Per-peer `dial_task` (if `endpoint` is set), `ping_task` (`5s` interval), `quic_rate_tracker`, and per-peer `conn_events_tx: watch::Sender<(u64, PeerConnectionState)>` (plus a broadcast/mpsc notification waking `PeerReplicationEngine`).
  - **Per-peer-pair dual-dial tie-breaking:** If both `A` and `B` dial simultaneously, the peer with the lexicographically higher `node_id` keeps its outbound connection; the duplicate connection closes cleanly with code `1`.
- Updates `PeerRpcHandler`:
  ```rust
  fn handle_stream<'a>(
      &'a self,
      peer_name: &'a str,
      peer_node_id: [u8; 16],
      op: PeerOp,
      header_json: Vec<u8>,
      send: quinn::SendStream,
      recv: quinn::RecvStream,
  ) -> RpcBoxFuture<'a>;
  ```

### 3.3 RPC-Level Role & Group-Mapping Authorization Matrix

Every inbound RPC (except `Hello` and `Ping`) performs two mandatory checks before touching storage or `ConfigStore`:
1. **Group name translation:** Translate the wire `remote_group` name into `local_group` via the authenticated `peer_name`'s `[[peers.groups]]` mapping (or identity mapping when allowed for a fleet peer). Reject unknown or disallowed groups with `code = "forbidden_group"`.
2. **Role enforcement:** Verify `(peer_name, local_group)` role permits the requested `PeerOp`:

| `PeerOp` Category | `active` peer | `passive_target` peer (pulls from us) | `passive_source` peer (we pull from it) | `sync_config` Requirement |
|---|---|---|---|---|
| `Hello`, `Ping` | Allowed | Allowed | Allowed | Any |
| `ListRepos`, `ListSeqSince`, `ListKindHashes`, `FetchBlob` | Allowed | Allowed | Rejected (`forbidden_role`) | Any |
| `SeqNotify` | Allowed | Allowed (ack-only; ignored as upstream pull hint) | Allowed (wakes our puller) | Any |
| `PrepareMutation`, `CommitMutation`, `AbortMutation`, `QueryTx` | Allowed (only when our local role is `Active`) | Rejected (`forbidden_role`) | Rejected (`forbidden_role`) | Any |
| `PeerLockPut`, `PeerLockDelete`, `PeerLockList`, `PeerLockGet` | Allowed (only when our local role is `Active`) | Rejected (`forbidden_role`) | Rejected (`forbidden_role`) | Any |
| `ConfigPush` | Allowed only if `sync_config` is `"bidirectional"` or `"pull"` | Allowed only if `sync_config` is `"bidirectional"` or `"pull"` | Allowed only if `sync_config` is `"bidirectional"` or `"pull"` | **`bidirectional` or `pull`** |

### 3.4 `PeerOp` v2 Opcode Table

| `op_tag` | Name | Key Request Fields / Payload | Behavior & Response |
|---|---|---|---|
| `0x01` | `Hello` / `HelloAck` | `protocol_version=2`, `node_id`, `node_name`, `config_*`, `ui_users_*`, `groups: Vec<WireGroupHello>` (`group`, `role`, `group_epoch`, `fenced`) | Exchanges identity, config version metadata, and **per-group** epoch/role state. Never drops the entire connection on a single group's epoch mismatch; marks `NeedsRebootstrap` only for the mismatched group(s). |
| `0x02` | `Ping` | `sent_unix_ms`, `nonce` | Returns `server_unix_ms`, `free_bytes`, `active_sync_repos`, per-peer RTT/QUIC stats. |
| `0x03` | `ListRepos` | `groups: Vec<String>` (remote names) | Lists existing non-trash repos inside the authorized shared groups (`repos: Vec<RepoHeadInfo>`), plus `soft_deleted_repos: Vec<WireSoftDeletedRepo>` and `soft_deletes_truncated: bool`. |
| `0x04` | `ListSeqSince` | `group`, `repo`, `after_seq`, `limit` | Unified causally ordered delta stream returning live `Put` and retained `Delete` entries (`seq`, `op: Put \| Delete`, `kind`, `sha256_hex`, `payload_len`) with `seq > after_seq` whose `source_peer_node_id != requester_node_id`. Sets `tombstones_truncated = true` when `after_seq > 0 && after_seq < min_retained_delete_seq`. Also updates `peer_acked_seq`. |
| `0x05` | `ListKindHashes` | `group`, `repo`, `kind`, `after_hex`, `limit` | Paginated sorted `(sha256, payload_len)` listing for bootstrap, anti-entropy, and `tombstones_truncated` destructive reconcile. |
| `0x06` | `FetchBlob` | `group`, `repo`, `kind`, `sha256_hex` | Streams uncached blob bytes (`256 KiB` chunks) with incremental SHA-256 and per-peer token-bucket throttling. |
| `0x07` | `SeqNotify` | `group`, `repo`, `max_local_seq`, `ack_peer_pulled_seq`, `soft_deleted: Option<bool>` | Coalesced (`15 ms`) push hint waking downstream pullers for new puts/deletes (and repo-list checks when `soft_deleted == Some(true)`). |
| `0x10` | `PrepareMutation` | `tx_id`, `group`, `repo`, `group_epoch`, `expected_peer_max_seq`, `lease_ms`, `mutation: DeleteBlob \| CreateRepo \| PutConfig \| SoftDeleteRepo` (+ optional streamed payload for `PutConfig`) | Validates `group_epoch`, checks `max_local_seq <= expected_peer_max_seq`, acquires leased `sync_delete_lock`, validates mutation preconditions (e.g., repo empty / not compacting), stages `PutConfig` bytes, and persists `Prepared` in `tx_journal` without mutating storage. Returns `Prepared \| Busy { holder_node_id } \| SeqAdvanced { max_seq } \| EpochMismatch { epoch } \| Conflict \| Error`. |
| `0x11` | `CommitMutation` | `tx_id`, `group`, `repo`, `commit_unix` | Idempotently commits the prepared mutation: `CommitActor` commits `DeleteBlob` directly to `MRDEL002` + `index.redb::seq_index` atomically (`CreateRepo` / `PutConfig` commit via storage), and `SoftDeleteRepo` renames to `.trash-*` and writes `soft_deleted_repos` in `.peer-state.redb`; marks `Committed` in `tx_journal` and releases the leased `sync_delete_lock`. |
| `0x12` | `AbortMutation` | `tx_id`, `group`, `repo` | Idempotently discards staged bytes, marks `Aborted` in `tx_journal` (retaining brief record to answer delayed `QueryTx`), and releases the leased `sync_delete_lock`. |
| `0x13` | `QueryTx` | `tx_id` | Returns coordinator's durable decision (`Committed \| Aborted \| Unknown`) so a participant crashing after `PrepareMutation` resolves cleanly on reconnect. |
| `0x20` | `PeerLockPut` | `group`, `repo`, `sha256_hex`, `payload_len` + lock bytes | Online lock mirror across active peers (`2s` timeout). |
| `0x21` | `PeerLockDelete` | `group`, `repo`, `sha256_hex` | Online lock delete mirror across active peers. |
| `0x22` | `PeerLockList` | `group`, `repo` | Lists active peer lock `64hex` IDs for unioning. |
| `0x23` | `PeerLockGet` | `group`, `repo`, `sha256_hex` | Fallback read when lock exists on an active peer. |
| `0x30` | `ConfigPush` | `target`, `version`, `updated_unix`, `origin_node`, `prev_sha256`, `base_sha256`, `recent_sha256s: Vec<[u8; 32]>`, `payload_len`, `sha256_hex` + TOML bytes | Multi-peer gossip push accepted only from `sync_config = "bidirectional"` or `"pull"` peers (sent only to `"bidirectional"` or `"push"` peers); includes rolling ancestor SHAs to eliminate false conflicts across 3+ hops. |

---

## 4. Storage & Persistent State Schemas

### 4.1 `.mrpk` v2 (`MRPK0002` / `MRTOC002`) & `deletes.log` v2 (`MRDEL002` / `MRD2`) ([`src/storage/pack_format.rs`](src/storage/pack_format.rs))

Because `index.redb` is designed to be 100% disposable, persisting both replication origin (`source_node_id`) in `.mrpk` v2 and logical blob deletes (`delete_seq`, `kind`, `sha256`, `source_node_id`) in `deletes.log` v2 eliminates cross-stream ordering barriers, removes the dual-DB crash window between `deletes.log` and `.peer-state.redb`, and ensures full TOC rebuilds preserve exact `max_local_seq` and delete history. Readers remain 100% compatible with existing `MRPK0001` and `MRDEL001` files.

#### `.mrpk` v2 (`MRPK0002` / `MRTOC002`)

| Structure | Size | Layout (little-endian) | Notes |
|---|---|---|---|
| `PackFileHeader` v2 | `16` bytes *(unchanged)* | `magic ("MRPK0002", 8B) \| vol_id (u64, 8B)` | Readers auto-detect `"MRPK0001"` vs `"MRPK0002"` from bytes `0..8`. Existing `MRPK0001` packs require zero rewrite and decode with `source_node_id = [0u8; 16]` (`Local`). |
| `NeedleHeader` v2 | `80` bytes *(+16 B vs v1)* | `magic ("MRND", 4B) \| kind (1B) \| id_len (1B) \| flags (2B) \| seq (8B) \| payload_len (8B) \| sha256 (32B) \| source_node_id (16B) \| reserved (4B = 0) \| crc32 (4B over 0..76)` | `source_node_id` is `[0u8; 16]` for locally written blobs or the upstream peer's persistent `node_id` for pulled blobs. |
| `TocEntry` v2 | `80` bytes *(+16 B vs v1)* | Identical 64-byte v1 prefix + `source_node_id (16B)` at bytes `64..80` | Preceded by `"MRTOC002"` (vs `"MRTOC001"` for v1) and followed by the unchanged 32-byte `"MRPKEND1"` footer (`toc_crc32` covers the marker and all 80-byte entries). |

#### `deletes.log` v2 (`MRDEL002` / `MRD2`)

| Structure | Size | Layout (little-endian) | Notes |
|---|---|---|---|
| `DeletesLogHeader` v2 | `24` bytes *(+8 B vs v1)* | `magic ("MRDEL002", 8B) \| log_gen (u64, 8B) \| min_retained_delete_seq (u64, 8B)` | Readers auto-detect `"MRDEL001"` (`16` B, `min_retained_delete_seq = 0`) vs `"MRDEL002"` (`24` B). |
| `DeleteRecord` v2 | `100` bytes *(+68 B vs v1)* | `magic ("MRD2", 4B, 0x4D52_4432) \| vol_id (u64, 8B) \| needle_offset (u64, 8B) \| target_seq (u64, 8B) \| delete_seq (u64, 8B) \| kind (u8, 1B) \| id_len (u8, 1B) \| flags (u16, 2B = 0) \| created_unix (u64, 8B) \| sha256 ([u8; 32], 32B) \| source_node_id ([u8; 16], 16B) \| crc32 (u32, 4B over 0..96)` | `vol_id = 0, needle_offset = 0, target_seq = 0` marks a logical-only tombstone retained after compaction reclaimed its physical pack. |

Key properties:
- **Zero-downtime read compatibility:** Readers handle mixed `MRPK0001`/`MRPK0002` segments and either `MRDEL001` or `MRDEL002` transparently. All newly created and compacted packs write `MRPK0002`; new/compacted delete logs write `MRDEL002`.
- **Compaction preserves origin & logical tombstones:** `LocalRepo::compact` copies both `loc.seq` and `source_node_id` into rewritten `MRPK0002` packs. For `MRDEL002` records targeting reclaimed packs, compaction clears `vol_id = 0`, `needle_offset = 0`, and `target_seq = 0` and retains the record as a logical tombstone until exceeding `MEGAREST_PEER_TOMBSTONE_MAX_AGE` (default `30d`) or `MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES` (default `250_000` per repo). Dropped records advance `min_retained_delete_seq = max(old_min, highest_dropped_delete_seq)` in the new `DeletesLogHeader` v2.
- **Exact crash recovery & disposable index:** Unsealed pack scans (`scan_pack_needles`), `deletes.log` v2 scans, and sealed TOC rebuilds (`stream_sealed_pack_toc`) recover exact `source_node_id`, `max_local_seq`, and retained `Delete` entries in monotonic `seq` order, avoiding false `SeqAdvanced` retries in `PrepareMutation` after a crash and eliminating post-reindex `ListSeqSince` metadata storms.
- **Repo-level soft-deletes:** Because `SoftDeleteRepo` moves `{group}/{repo}` into `.trash-*`, repo-level soft-deletes cannot live inside the trashed repo's `deletes.log`; `.peer-state.redb` keeps a tiny `soft_deleted_repos` table strictly for repo-level soft-deletes (Section 4.3).

### 4.2 `index.redb` Schema v3 ([`src/storage/redb_index.rs`](src/storage/redb_index.rs))

Bump `INDEX_SCHEMA_VERSION` from `2` to `3` and replace binary `WriteOrigin::{Local, Replicated}` everywhere with `WriteSource::{Local, Peer([u8; 16])}` (no compatibility shims):

| Table / Meta Key | Key | Value | Purpose |
|---|---|---|---|
| `seq_origins` *(new)* | `u16` (`source_slot`) | `[u8; 16]` (`node_id`) | Intern table mapping `source_slot` to persistent origin `node_id`. Slot `0` is reserved for `Local` (`[0u8; 16]`); slots `1..=65535` identify remote peer `node_id`s. |
| `seq_index` *(updated)* | `u64` (`seq`) | `[entry_op: u8][source_slot: u16le][kind: u8][id_len: u8][sha256: 0\|32B]` (`5` bytes for `Config`, `37` bytes otherwise) | Unified causally ordered delta feed (`entry_op = 0` for `Put`, `1` for `Delete`) for `ListSeqSince`. Entries are returned whenever `source_slot_node_id != requester_node_id` (slot `0` always matches all requesters). |
| `meta.min_retained_delete_seq` *(new)* | `"min_retained_delete_seq"` | `u64` (LE) | Loaded from `DeletesLogHeader` v2 on open, compaction, and rebuild; drives `tombstones_truncated` in `ListSeqSince`. |

Key properties:
- **Atomic single-stream writes:** `CommitActor` allocates a normal monotonic repo `seq` (`delete_seq`) for every non-lock `DeleteBlob`, writes `MRDEL002` + `fdatasync`, and inserts `SeqEntry::Delete { source_slot, kind, sha256 }` into `seq_index` in the **same `redb` write transaction** that removes the entry from `blobs`.
- **Automatic v2 → v3 rebuild:** Existing disposable v2 `index.redb` files trigger a fast TOC-only `full_reindex` on first open. `full_reindex` reconstructs both `Put` entries (from `MRPK0002` `source_node_id`; legacy `MRPK0001` defaults to slot `0` / `Local`) and retained `Delete` entries (from `MRDEL002` `delete_seq` + `source_node_id`) in exact `seq` order, plus `meta.min_retained_delete_seq`.
- **Compaction neutrality:** `CompactSwap` preserves both `loc.seq` and `source_node_id`, never modifies `Put` entries in `seq_index`, and updates only `meta.min_retained_delete_seq` (and prunes dropped `Delete` entries from `seq_index`).
- **No echo amplification:** Skipping an already-present `Put` (via `head_blob`) or an already-absent `Delete` allocates **no** new `seq` and never overwrites `source_slot`.
- **Slot overflow guard:** If `seq_origins` ever approached `u16::MAX`, slot allocation reclaims slots no longer referenced by live `seq_index` entries before failing cleanly.

### 4.3 `.peer-state.redb` Schema v2 ([`src/storage/peer_state.rs`](src/storage/peer_state.rs))

Retains the **unmounted-disk startup guard**: when `MEGAREST_PEER_ENABLED=true`, startup fails fast if `$MEGAREST_BASE_PATH/.peer-state.redb` is missing (`megarest peer init` must be run once on the mounted pool). Single-node mode (`MEGAREST_PEER_ENABLED=false`) never creates or opens this file.

Durable peer-scoped tables are keyed by **immutable `peer_node_id: [u8; 16]`** (never mutable `peer_name`), so renaming a peer in `peers.toml` or rotating its ML-DSA certificate never orphans cursors or config baselines.

| Table | Key | Value | Purpose |
|---|---|---|---|
| `node_meta` | `"node"` | JSON `NodeMeta { schema_version: 2, node_id: [u8; 16], init_dev: u64, config_{version, updated_unix, origin_node, sha256, conflict}, recent_config_sha256s: Vec<[u8; 32]>, ui_users_{...}, recent_ui_users_sha256s: Vec<[u8; 32]> }` | Persistent local node identity, device guard, current config/ui-users metadata, conflict flags, and rolling 32-entry ancestor SHA history for multi-hop gossip. |
| `peer_identities` *(new)* | `peer_name` (`&str`) | `[u8; 16]` (`peer_node_id`) | Lightweight lookup cache updated on every `Hello` so CLI/UI can display offline cursor lag for configured peer names while keeping `peer_node_id` as the durable key. |
| `peer_config_sync` | `peer_node_id` (`[u8; 16]`) | JSON `PeerConfigSync { config_synced_sha256: [u8; 32], ui_users_synced_sha256: [u8; 32], last_push_unix: u64 }` | Per-peer last-known synced config baseline keyed by immutable `peer_node_id`. |
| `group_epochs` | `group` (`&str`) | JSON `GroupEpochState { group_epoch: u64, standalone_mode: bool, fenced_peers: BTreeSet<String>, needs_rebootstrap: bool, oldest_retained_soft_delete_unix: u64 }` | Independent per-group fencing epoch, partially evicted peers, rebootstrap flag, and soft-delete retention floor. |
| `repo_cursors` | `[peer_node_id: 16B][group]\0[repo]` | JSON `PeerRepoCursor { peer_pulled_seq: u64, peer_acked_seq: u64, last_full_reconcile_unix: u64, last_sync_unix: u64, state: RepoSyncState }` | Per-`(peer_node_id, group, repo)` pull/ack progress and sync state (`Synced \| CatchingUp \| Bootstrapping \| NeedsRebootstrap`). |
| `soft_deleted_repos` *(new)* | `[group]\0[repo]` | JSON `SoftDeletedRepo { group, repo, deleted_unix, group_epoch, origin_node, source_node_id }` | Tiny table propagating repo-level `SoftDeleteRepo` (via `ListRepos`) to passive replicas since soft-deleted repos move to `.trash-*`. |
| `tx_journal` | `tx_id: [u8; 16]` | JSON `TxJournalEntry { tx_id, role: Coordinator \| Participant, coordinator_node_id, group, repo, group_epoch, mutation, state: Prepared \| Committed \| Aborted, lease_expires_unix_ms, staged_path: Option<String>, updated_unix }` | Durable 2PC journal enabling clean crash recovery via `QueryTx` and garbage collection of expired/resolved entries. |

**Simplified v1 → v2 migration on startup (no fragile peer-name guessing):** When `PeerStateStore::open_existing` detects the legacy `cluster_meta` table (schema v1), it executes an atomic single-transaction migration inside `.peer-state.redb`:
- Preserves `node_id`, `init_dev`, `config_*`, and `ui_users_*` in `node_meta` (seeding `recent_*_sha256s` with the current SHA-256).
- Seeds `group_epochs` for every currently hosted replicated local group using the old `cluster_epoch` and `standalone_mode`.
- **Discards** legacy unnamed `repo_cursors` (`[group]\0[repo]`) rather than guessing which peer name or `peer_node_id` they belonged to; on the first v2 connection, a fast zero-payload `ListKindHashes` pass populates fresh `(peer_node_id, group, repo)` cursors cleanly without re-transferring existing blobs.
- Records `schema_version = 2` so subsequent startups skip migration.

---

## 5. Replication, N-Active 2PC, Async Tombstones, Fencing & Self-Healing

### 5.1 Relay-Capable Async Pull & Consistent-Prefix Ordering

```mermaid
sequenceDiagram
    participant C as Restic Client
    participant H as home (active)
    participant Co as colo (active, hub)
    participant N as nas (passive / archive)

    C->>H: POST data/abc...
    H->>H: Commit locally (seq=101, source_slot=0 [Local])
    H-->>C: 200 OK
    H-)Co: SeqNotify(group, repo, max_local_seq=101)
    Co->>H: ListSeqSince(after_seq=100)
    H-->>Co: [{seq:101, data/abc}]
    Co->>H: FetchBlob(data/abc)
    Co->>Co: Commit (seq=204, source_slot=1 [home])
    Co-)N: SeqNotify(group, repo, max_local_seq=204)
    N->>Co: ListSeqSince(after_seq=203)
    Note over Co: source_slot=1 (home) != requester (nas) -> INCLUDED!
    Co-->>N: [{seq:204, data/abc}]
    N->>Co: FetchBlob(data/abc)
    N->>N: Commit (seq=55, source_slot=1 [colo])
    Note over H,Co: If home asks colo ListSeqSince: source_slot=1 (home) == requester (home) -> SKIPPED!
```

Key mechanics:
1. **Loop prevention:** Filtering `source_peer != requester` stops immediate bounce-back on links, while `head_blob` deduplication on every receiver guarantees termination without allocating new `seq` entries even in arbitrary meshes (`A -> B -> C -> A`).
2. **Upstream selection:** When multiple upstream peers are connected for a group, pullers prefer **active** peers first (lowest RTT / least lag) and may fall back to any connected upstream passive peer.
3. **Consistent-prefix ordering & unified deletes:** `ListSeqSince` interleaves `Put` and `Delete` entries in monotonic `seq` order. Pullers treat each `Delete` entry as a causal barrier boundary: all lower-`seq` `Put`s (including `Data`/`Keys` before `Index`/`Snapshots`/`Config`) commit locally before applying the `Delete`, advancing `peer_pulled_seq` only through the highest contiguous satisfied barrier. `Archive` peers skip `Delete` entries; already-absent blobs on active peers are idempotent no-ops that allocate no new `seq`.
4. **Downstream relay notification:** Once a node commits one or more new `Put` or `Delete` entries pulled from peer `X`, it queues a coalesced `SeqNotify` for all **other** connected peers hosting that group (`Y != X`) so relays propagate in milliseconds instead of waiting for the `30s` fallback sweep.
5. **Quota exemption:** Inbound replication bypasses per-group `quota` checks and enforces only `MEGAREST_MIN_FREE_BYTES`.

### 5.2 N-Active 2-Phase Prepare/Commit (2PC)

Applies to all destructive and lifecycle mutations on an **Active** group with `K >= 2` non-fenced active peers: non-lock `DELETE`, `POST ?create=true`, `POST /config`, and `DELETE /{repo}/` (soft-delete). *(When `K == 1`, mutations commit locally — writing `MRDEL002` + `SeqEntry::Delete` or `soft_deleted_repos` for any passive replicas — without network RPCs.)*

```mermaid
sequenceDiagram
    participant C as Restic Client
    participant H as home (coordinator)
    participant Co as colo (active)
    participant O as office (active)

    C->>H: DELETE data/abc...
    H->>H: Acquire local sync_delete_lock; generate tx_id
    par Bidirectional Catch-Up
        H->>Co: pull_repo_delta + wait peer_acked_seq
        H->>O: pull_repo_delta + wait peer_acked_seq
    end
    par Phase 1: PrepareMutation (no storage mutation yet)
        H->>Co: PrepareMutation(tx_id, epoch, expected_seq, lease)
        H->>O: PrepareMutation(tx_id, epoch, expected_seq, lease)
    end
    Co-->>H: Prepared
    O-->>H: Prepared
    H->>H: Persist TxJournal(Committed) + CommitActor(MRDEL002 + seq_index Delete)
    par Phase 2: CommitMutation
        H->>Co: CommitMutation(tx_id)
        H->>O: CommitMutation(tx_id)
    end
    Co-->>H: Ok
    O-->>H: Ok
    H-->>C: 200 OK
    Note over H,O: Downstream passive/archive peers pull SeqEntry::Delete via ListSeqSince
```

Protocol rules:
1. **Strict lock hierarchy (zero deadlocks, zero storage locks across awaits):**
   ```text
   sync_delete_lock (async, leased) -> compact_lock -> LaneScheduler / CommitActor -> io_lock.read() / io_lock.write()
   ```
   No `LaneDriverCtx` / `CommitActorState` / `io_lock` guard is ever held across a QUIC RPC or `.await` point.
2. **Phase 0 — Bidirectional catch-up:** Coordinator acquires local `sync_delete_lock`, confirms **every** non-fenced active peer in the group is connected with matching `group_epoch`, pulls pending deltas from each, and waits (bounded by `MEGAREST_PEER_SYNC_TIMEOUT`, default `5s`) until each peer's `peer_acked_seq >= local_max_seq`. If any non-fenced active peer is offline, lagging, or epoch-mismatched, return **`503 Service Unavailable`** (`Retry-After: 30`) immediately without modifying any node.
3. **Phase 1 — Parallel `PrepareMutation`:** Each participant verifies `group_epoch`, checks `max_local_seq <= expected_peer_max_seq`, attempts to acquire its local `sync_delete_lock` with a bounded lease (`MEGAREST_PEER_2PC_LEASE`, default `10s`), stages any `PutConfig` bytes, writes `TxJournalEntry { state: Prepared, lease_expires_unix_ms }` durably to `.peer-state.redb`, and replies `Prepared`.
   - **Contention / deadlock avoidance:** If a participant returns `Busy { holder_node_id }`, the coordinator sends `AbortMutation` to any peers that already prepared, releases its local `sync_delete_lock`, backs off asymmetrically based on `node_id` ordering (higher `node_id` waits shorter, lower waits longer), and retries within `MEGAREST_PEER_SYNC_TIMEOUT`.
   - **Clean abort on partial failure:** If **any** participant fails, times out, reports `SeqAdvanced`, `EpochMismatch`, or `Conflict`, the coordinator sends `AbortMutation` (best-effort; lease expiry cleans up unreachable participants) and returns `503` (or `409` on genuine repo conflict like active compaction during soft-delete) with **zero partial divergence**.
4. **Phase 2 — Durable decision & `CommitMutation`:**
   - Once all `K - 1` active peers reply `Prepared`, the coordinator durably writes `state: Committed` in `tx_journal`, executes the local mutation (`CommitActor` commits `DeleteBlob` directly to `MRDEL002` + `index.redb::seq_index` atomically with zero dual-DB crash window; `SoftDeleteRepo` renames to `.trash-*` and writes a `soft_deleted_repos` entry in `.peer-state.redb`), and sends `CommitMutation` to all `K - 1` participants in parallel (participants commit identically with coordinator's `source_node_id` so downstream relays stay deduplicated).
   - **Crash recovery (`QueryTx`):** If a participant restarts or loses connectivity while holding a `Prepared` journal entry, it retains its `Prepared` lock until either `CommitMutation`/`AbortMutation` arrives or it queries the coordinator via `QueryTx(tx_id)` upon reconnect. A `Prepared` entry whose lease expires must still resolve via `QueryTx` once the coordinator is reachable — preventing divergence if the coordinator crashed after durably recording `Committed`. While unresolved, conflicting mutations on that repo wait or return `503` (overridable via per-group break-glass if the coordinator is permanently lost); once `QueryTx` returns `Committed`, the participant completes commit idempotently, and if `Aborted` or `Unknown` (coordinator crashed before deciding), it rolls back and clears the entry.
5. **Trash restore & snapshot restore coordination:** Admin UI, Portal, and CLI repo soft-deletes all invoke 2PC `SoftDeleteRepo`. Restores from `.trash-*` or `FICLONE` `bcachefs` snapshots call `notify_local_write`, and peers without a cursor for the restored repo pull all objects via `bootstrap_repo` (`ListKindHashes`, which scans live `blobs` directly regardless of preserved `MRPK0002` `source_node_id`).

### 5.3 Unified Async Deletes & `ignore_deletes` Archive Mode

Passive replicas never block active prunes and never require direct connectivity to the active node that originated a delete:

1. **Single-stream causal blob deletes (`MRDEL002` → `seq_index` → `ListSeqSince`):**
   - Every committed non-lock `DeleteBlob` writes an `MRDEL002` record (`delete_seq`, `kind`, `sha256`, `source_node_id`) and inserts `SeqEntry::Delete` into `index.redb::seq_index` atomically inside `CommitActor`.
   - Because puts and deletes share one monotonic `seq` stream per repo, causal ordering (`seq=500 Put index` → `seq=501 Put snapshot` → `seq=502 Delete old data`) is automatic with zero cross-stream `min_repo_seq` gate and zero dual-DB crash window.
   - Deletes relay transitively through the exact same `source_node_id != requester` filter as puts; active peers that already committed the delete via 2PC treat any replayed `Delete` for an absent blob as an idempotent no-op without allocating a new `seq`.
2. **Per-repo tombstone retention & `tombstones_truncated` fallback:**
   - During compaction, `MRDEL002` records for reclaimed physical packs clear `vol_id = 0, needle_offset = 0, target_seq = 0` and remain as logical tombstones until exceeding `MEGAREST_PEER_TOMBSTONE_MAX_AGE` (default `30d`) or `MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES` (default `250_000` per repo). Dropped records advance `min_retained_delete_seq` in `DeletesLogHeader` v2 and `index.redb::meta`.
   - If a non-archive passive peer calls `ListSeqSince` with `after_seq > 0 && after_seq < min_retained_delete_seq`, the response sets `tombstones_truncated = true`. The passive peer runs a one-time full-set **destructive** `ListKindHashes` reconcile (`delete_extras = true`) against an active peer and advances its cursor to the reconciled baseline.
3. **Repo-level soft-delete propagation (`soft_deleted_repos`):**
   - `SoftDeleteRepo` writes a `SoftDeletedRepo` row in `.peer-state.redb` and sends `SeqNotify { soft_deleted: Some(true) }`. Passive replicas observe `soft_deleted_repos` during `ListRepos` (moving matching local `{group}/{repo}` to `{group}/.trash-{repo}-{unixnano}`, skipping harmlessly if absent) and honor `soft_deletes_truncated = true` (after `oldest_retained_soft_delete_unix` expires) by soft-deleting extra local repos absent from an active peer.
4. **Archive mode (`ignore_deletes = true`):**
   - For offsite/friend nodes lacking `bcachefs` RO snapshots, setting `archive = ["nas"]` in `config.toml` or `ignore_deletes = true` in `peers.toml` strictly enforces **append-only** storage:
     - Skips `SeqEntry::Delete` entries (still advancing `peer_pulled_seq`).
     - Skips `soft_deleted_repos` and ignores both `tombstones_truncated` and `soft_deletes_truncated` (never runs destructive reconcile).
     - Still pulls newly created/restored repos and immutable blobs continuously.

### 5.4 Per-Group Epoch Fencing, Break-Glass & Rebootstrap

- Each replicated group tracks its own `group_epoch`, `standalone_mode`, `fenced_peers`, and `needs_rebootstrap` in `group_epochs`.
- **`Hello` mismatch isolation:** If peer `B` presents a different `group_epoch` for group `photos` than `A`, **only** `photos` enters `NeedsRebootstrap` between `A` and `B` (blocking replication, 2PC, and lock sync for `photos` on the lower-epoch side). All other groups shared with `B`, and all other peers, continue unaffected.
- **Two break-glass modes (`megarest peer break-glass --group <g> ...`):**
  - **Partial peer eviction (`--group <g> --fence-peer <p>`):** Bumps `group_epoch` for `<g>`, adds `<p>` to `fenced_peers`, and keeps `<g>` active and replicating across the remaining live active peers (e.g., evicting 1 dead node from a 3-active group while the surviving 2 continue full synchronous 2PC!).
  - **Full standalone (`--group <g> --all`):** Bumps `group_epoch` for `<g>` and sets `standalone_mode = true` for `<g>` only, re-enabling local writes/deletes when no other active peers survive.
- **Targeted rebootstrap (`megarest peer rebootstrap --group <g> --from <p>`):** Adopts peer `<p>`'s higher `group_epoch` for `<g>`, clears `needs_rebootstrap` / `fenced_peers`, performs destructive full-set `ListKindHashes` sync of `<g>` from `<p>`, resets `repo_cursors` for `<g>`, and leaves all other groups untouched.

### 5.5 Online Lock Visibility & Read-Time Self-Healing

- **Locks (`locks/*`):**
  - On **Active** groups, `POST` / `DELETE` mirror best-effort (`2s` timeout) to all online non-fenced active peers of the group; `GET /locks/` unions local + online active peers; `GET /HEAD /locks/{id}` falls back across online active peers.
  - On **Passive** and **Archive** groups, locks are strictly local-only ephemeral entries in `index.redb` (never mirrored over QUIC).
- **Self-healing:** On local `Io` / `Corrupt` / `Format` error during non-lock `GET` / `Range` reads or `verify_and_heal_repo`, iterate connected peers hosting the group (**active peers first**, then passive/archive peers), stream `FetchBlob`, verify `Sha256`, commit with `replace_corrupt = true` (appending a clean needle and tombstoning the corrupt offset in `deletes.log`), evict `FdCache` / `S3FifoCache`, and serve the request transparently.

---

## 6. Multi-Peer `ConfigStore` Gossip (`config.toml` & `ui-users.toml`)

Fleet configuration replication generalizes [`src/config_store.rs`](src/config_store.rs) from 2-node push to multi-hop gossip across peers configured in `peers.toml`:

1. **Trust roles (`peers.toml`, directional from local node's perspective):**
   - `sync_config = "bidirectional"`: accepts inbound pushes, initiates local pushes, and forwards newly accepted pushes to other `"bidirectional"` and `"push"` peers.
   - `sync_config = "push"`: sends local and forwarded pushes downstream to this peer (e.g., `colo` → `nas`) and rejects inbound `ConfigPush` from it.
   - `sync_config = "pull"`: accepts inbound pushes from this peer and forwards them to any configured `"push"` / `"bidirectional"` peers, never pushing back to the `"pull"` peer. When a node has `>= 1` `"pull"` peer and zero `"bidirectional"` / `"push"` peers, it **blocks local Admin UI / User Portal edits** to `config.toml` / `ui-users.toml` with a clear read-only error (`403`) so follower nodes cannot diverge.
   - `sync_config = "none"`: completely excluded from config gossip (rejects inbound `ConfigPush` and never receives outbound `ConfigPush`).
2. **Gossip fan-out & forwarding:**
   - Local edit via Admin UI / Portal / `SIGHUP` reload increments `[meta].version` (`max(local, max_connected_peer_versions) + 1`), updates `updated_unix` + `origin_node`, persists locally, appends the new SHA-256 to `recent_*_sha256s` (bounded FIFO of 32 entries), and fans out `ConfigPush` in parallel to all connected `"bidirectional"` and `"push"` peers whose `peer_config_sync.*_synced_sha256 != new_sha256`.
   - When a node cleanly accepts an inbound `ConfigPush` (and reloads via `Reloader::reload(ReloadTrigger::Peer)`), it immediately forwards the same push to every **other** connected `"bidirectional"` or `"push"` peer whose last-known SHA differs (excluding the sender).
3. **Eliminating false multi-hop conflicts:**
   - Each `ConfigPush` carries `prev_sha256`, `base_sha256`, and `recent_sha256s` (up to 32 ancestor SHAs).
   - Receiver accepts a push as a **clean fast-forward** if its `local_sha` matches `prev_sha256`, `base_sha256`, the sender's recorded `peer_config_sync.*_synced_sha256`, **or** appears inside the push's `recent_sha256s` ancestor list. Thus, receiving `v3` via `A -> B -> C` before a delayed `A -> C` delivery recognizes `v3` as already newer (or `v2` as an ancestor of `v3`) with zero false conflict banners.
   - Genuine concurrent edits (neither SHA is an ancestor of the other) resolve deterministically by LWW on `(version, updated_unix, origin_node)` then `sender_node_id > local_node_id`, archive the displaced file as `*.conflict-{unix}[-N]`, set `config_conflict` / `ui_users_conflict = true`, and propagate the winning version to all trusted peers.
4. **Heterogeneous validation:** Because `CompiledAuth` skips local secret-file checks for `NotHosted` groups (Section 2.2), a node without S3 credentials or unhosted group secret files still validates and forwards fleet `config.toml` updates cleanly.

---

## 7. Environment Variables, CLI, Admin UI, User Portal & Prometheus Metrics

### 7.1 Environment Variables (`MEGAREST_*`)

| Variable | Default | Description |
|---|---|---|
| `MEGAREST_PEERS_FILE` | *(unset)* | Path to node-local `peers.toml` (mandatory when `MEGAREST_PEER_ENABLED=true`; hot-reloaded on `SIGHUP` and `POST /tools/reload`). |
| `MEGAREST_PEER_TOMBSTONE_MAX_AGE` | `30d` | Max age to retain logical `MRDEL002` tombstones in `deletes.log` (and `soft_deleted_repos` rows in `.peer-state.redb`) before pruning (triggers `tombstones_truncated` / `soft_deletes_truncated` reconcile for stale non-archive passive peers). |
| `MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES` | `250000` | Max retained `MRDEL002` logical tombstone entries **per repo** before pruning oldest entries and advancing `min_retained_delete_seq`. |
| `MEGAREST_PEER_2PC_LEASE` | `10s` | Lease TTL for `PrepareMutation` locks in `tx_journal` before recovery checks. |
| `MEGAREST_PEER_ENDPOINT` / `MEGAREST_PEER_CERT_SHA256` | *(removed)* | **Removed from runtime `PeerConfig`.** Read only by `megarest peer migrate` (Section 8); presence without `MEGAREST_PEERS_FILE` fails startup with a migration error. |

Existing peer variables (`MEGAREST_PEER_ENABLED`, `MEGAREST_LISTEN_PEER_QUIC`, `MEGAREST_PEER_TLS_CERT_FILE`, `MEGAREST_PEER_TLS_KEY_FILE`, `MEGAREST_PEER_CONCURRENCY`, `MEGAREST_PEER_MAX_BANDWIDTH`, `MEGAREST_PEER_SYNC_TIMEOUT`, `MEGAREST_PEER_RECONCILE_INTERVAL`, `MEGAREST_PEER_CONGESTION_CONTROL`) remain unchanged and act as defaults when omitted from `[[peers]]` entries.

### 7.2 CLI Extensions ([`src/cli/peer.rs`](src/cli/peer.rs), [`src/cli/cfgtool.rs`](src/cli/cfgtool.rs))

- `megarest peer migrate ...` — One-time offline migration tool converting an existing 2-node `megarest-peer-v1` setup to `megarest-peer-v2` (see Section 8).
- `megarest peer validate [--peers-file <path>] [--config-file <path>]` — Validates `peers.toml` syntax, pin uniqueness, role mappings, and cross-checks against `config.toml` placement.
- `megarest peer status [--peer <name>] [--admin-url <url> | --base-path <path>] [--json]` — Lists all configured peers (connection, role mappings, RTT, cert expiry, config sync state, QUIC rates) plus per-`(group, peer)` lag and epoch.
- `megarest peer resync [--peer <name>] [--group <g> | <group>/<repo>] --admin-url <url> [--json]` — Triggers targeted or full anti-entropy reconciliation (never destructive for `ignore_deletes` archives).
- `megarest peer break-glass --group <g> (--fence-peer <p> | --all) --confirm "ENABLE STANDALONE MODE" [--admin-url <url> | --base-path <path>] [--json]` — Per-group partial peer eviction or full standalone fencing.
- `megarest peer rebootstrap --group <g> --from <p> --confirm "REBOOTSTRAP FROM PEER" [--epoch N] [--offline | --admin-url <url>] [--json]` — Targeted single-group recovery from peer `<p>`.
- `megarest config profile {list, add, set, remove}` — CRUD for `[replication_profiles.<name>]`.
- `megarest config group {create, set}` — Adds `--profile <name>`, `--active <csv>`, `--passive <csv>`, `--archive <csv>` (mutually exclusive with `--profile` on the same group). Legacy `--replicate` is removed.

### 7.3 Admin Web UI ([`src/ui/peer.rs`](src/ui/peer.rs), [`src/ui/manage.rs`](src/ui/manage.rs), [`src/ui/handlers.rs`](src/ui/handlers.rs))

- **Tab 6 (`/peer`, `/peer/events` SSE):**
  - Renders a multi-peer summary table (`name`, `node_id`, `endpoint`, `state`, `sync_config`, `rtt_ms`, `quic_rates`, `cert_expiry`, config/ui-users sync status, last-push time) plus expandable per-peer QUIC/UDP telemetry and a **read-only `peers.toml` view** (no browser editing of pins or trust roles).
  - Renders a **Group × Peer Matrix** showing each hosted group's local role (`Active` / `Passive` / `Archive`), `group_epoch`, `fenced_peers`, `needs_rebootstrap`, and per-`(peer, group, repo)` pull/ack lag rows.
  - Updates controls (`POST /peer/resync`, `POST /peer/break-glass`, `POST /peer/rebootstrap`, `POST /peer/conflicts/clear`) to accept `peer` and `group` selectors with exact typed confirmations.
  - `/peer?format=json` moves directly to the structured multi-peer schema (`{ node_name, node_id, peers, groups }`) with no v1 flat JSON shim.
- **Groups UI (`/groups`, `/groups/{group}`):**
  - Shows local hosting role badge (`Active` / `Passive` / `Archive` / `Not hosted`), replication profile selector, and inline `active` / `passive` / `archive` placement fields (disabled read-only on config-follower nodes with only `sync_config = "pull"` peers).
- **Bugfix in [`src/ui/handlers.rs`](src/ui/handlers.rs):**
  - `handle_repo_delete` (currently calling `state.storage.local().delete_repo(&rk)` directly) MUST route through `PeerReplicationEngine::sync_soft_delete_repo` (returning `503` if an active peer is offline, and `403` on passive/archive groups).
  - `dispatch_trash("restore")` (currently calling `restore_trash` without notifying replication) MUST call `repl.notify_local_write` after restoring a repo on an active group (and reject restore on passive/archive groups unless promoted).

### 7.4 User Portal ([`src/portal/handlers.rs`](src/portal/handlers.rs))

- Keeps peer names, IPs, endpoints, cert fingerprints, and epochs completely hidden from tenants.
- Replaces the binary `simplified_replication_badge` with aggregate health badges computed over hosted group replicas (excluding fenced peers):
  - `"S3"` (S3 backend)
  - `"Local only"` (single active node, no passive/archive replicas)
  - `"Synced (2/2)"` (all configured replicas online and caught up)
  - `"Syncing (1/2)"` (all configured replicas online, catch-up in progress)
  - `"Degraded (2/3)"` (some replicas offline/lagging, ≥2 copies present)
  - `"Single-copy (1/2)"` (only local node online)
  - `"Read-only replica"` (when the tenant hits a `Passive` or `Archive` node)
- Cleanly disables mutating actions in the Portal UI and rejects `POST` mutations with `403` when a group is `Passive`/`Archive` (repo soft-delete, trash restore, snapshot restore) or on config-follower nodes with only `sync_config = "pull"` peers (token/user/password edits).

### 7.5 Prometheus Metrics ([`src/telemetry.rs`](src/telemetry.rs))

All existing `megarest_peer_*` link, QUIC, UDP socket, pipeline, transfer, and repo-lag metrics gain a `peer="<peer_name>"` label (note: `megarest_peer_cluster_epoch` is replaced by `megarest_group_epoch{group}`):

- **Labeled by `peer`:**
  - `megarest_peer_connected{peer}` (`0|1`), `megarest_peer_rtt_seconds{peer}`, `megarest_peer_config_version{peer}`, `megarest_peer_config_conflict{peer}`
  - `megarest_peer_quic_*{peer}` (plus `megarest_peer_quic_frames{peer,dir,frame}`)
  - `megarest_peer_udp_socket_*{peer}` (socket metrics per endpoint/peer view where available)
  - `megarest_peer_fetch_in_flight{peer,dir}`, `megarest_peer_fetch_chunks_total{peer,dir}`, `megarest_peer_fetch_stage_seconds{peer,dir,stage}`
  - `megarest_peer_replicated_blobs_total{peer,dir}`, `megarest_peer_replicated_bytes_total{peer,dir}`
  - `megarest_peer_repo_lag_seqs{peer,group,repo}`, `megarest_peer_repo_unsynced_bytes{peer,group,repo}` *(covers both puts and deletes in the unified `seq` stream)*
- **New per-group & 2PC metrics:**
  - `megarest_group_epoch{group}`
  - `megarest_group_needs_rebootstrap{group}` (`0|1`)
  - `megarest_group_replicas_total{group,role}` (`role="active|passive|archive"`)
  - `megarest_group_replicas_healthy{group,role}`
  - `megarest_peer_2pc_ops_total{op,result}` (`op="delete|create_repo|put_config|soft_delete_repo"`, `result="committed|aborted|timeout|conflict|epoch_mismatch"`)
  - `megarest_peer_healed_blobs_total{peer}`

---

## 8. Upgrading Existing 2-Node Setups (`megarest peer migrate`)

Because `megarest-peer-v2` drops legacy single-peer env synthesis, boolean `replicate`, and v1 unnamed `repo_cursors`, `megarest` provides a deterministic offline migration command to upgrade an existing 2-node `megarest-peer-v1` deployment cleanly without triggering a `config.toml` conflict or re-transferring blobs.

### 8.1 Command Signature & Safety Defaults

```bash
megarest peer migrate \
  --node-name <self> \
  --peer-name <remote> \
  [--sysconfig /etc/sysconfig/megarest] \
  [--config-file /etc/megarest/config.toml] \
  [--peers-out /etc/megarest/peers.toml] \
  [--base-path /var/lib/megarest] \
  [--peer-cert-sha256 <hex>] \
  [--peer-endpoint <host:port>] \
  [--profile-name pair] \
  [--local-group-owner <group>=<node>]... \
  [--force] \
  [--dry-run | --apply]
```

- **Default `--dry-run`:** Prints the exact generated `peers.toml`, unified `config.toml` diff, sysconfig diff, and `.peer-state.redb` v1 → v2 migration summary without modifying any file on disk. Changes are written only when `--apply` is explicitly passed.
- **Offline guard:** Verifies `.peer-state.redb` is not held open by a live `megarest` process (daemon must be stopped) and refuses to overwrite an existing `--peers-out` file unless `--force` is passed.
- **Timestamped backups:** Before applying any change, writes `*.v1-backup-<unix>` copies of `config.toml`, sysconfig, and `.peer-state.redb` alongside the originals (preserving permissions).

### 8.2 Step-by-Step Transformations

1. **Generate `peers.toml` (`0640`):**
   - Reads legacy `MEGAREST_PEER_CERT_SHA256` and optional `MEGAREST_PEER_ENDPOINT` (plus `MEGAREST_AUTH_CONFIG_FILE` and `MEGAREST_BASE_PATH` defaults) from `--sysconfig`, environment variables, or explicit CLI flags.
   - Writes `node_name = "<self>"` and a single `[[peers]]` entry with `name = "<remote>"`, `cert_sha256`, optional `endpoint`, and `sync_config = "bidirectional"`.
2. **Rewrite `config.toml` deterministically (byte-identical across both nodes):**
   - Sorts `[node_name, peer_name]` lexicographically into `[replication_profiles.<profile-name>]` (for example `active = ["colo", "home"]`) so both nodes produce identical TOML regardless of which is `<self>`.
   - Converts `[default].replicate` (`true` or omitted → `replication_profile = "<profile-name>"`; `false` → no default profile) and removes `replicate` from `[default]` and every `[groups.<g>]`.
   - Leaves `backend = "s3"` groups without placement fields.
   - For any local group whose effective v1 setting was `replicate = false`: requires an explicit `--local-group-owner <group>=<node>` flag (clearly listing any missing groups during `--dry-run` and exiting non-zero) so both nodes agree on `active = ["<owner>"]` rather than generating conflicting local-only configs.
   - Sets deterministic `[meta]` (`version = old_version + 1`, `origin_node = "00000000000000000000000000000000"`, `updated_unix = old_updated_unix` — or `0` if unversioned) so both nodes hash to the **exact same `config_sha256`**.
   - Validates the resulting `config.toml` using `CompiledAuth::from_file_doc_with_local_node` against the newly generated `peers.toml` before replacing `config.toml` atomically.
3. **Update `/etc/sysconfig/megarest`:**
   - Adds `MEGAREST_PEERS_FILE="<peers-out>"`.
   - Comments out deprecated `MEGAREST_PEER_ENDPOINT` and `MEGAREST_PEER_CERT_SHA256` lines with `# migrated to <peers-out>`.
4. **Migrate `$MEGAREST_BASE_PATH/.peer-state.redb` (v1 → v2):**
   - Executes the atomic schema v2 migration (Section 4.3): preserves `node_id` and `init_dev`, seeds `group_epochs` from legacy `cluster_epoch` + `standalone_mode`, updates `node_meta`'s `config_version` / `config_sha256` to match the rewritten `config.toml`, and drops legacy unnamed `repo_cursors`.

### 8.3 2-Node Upgrade Runbook & Rollback

1. **Confirm clean sync:** On both nodes, run `megarest peer status` and wait until lag is `0` and no config conflicts are flagged.
2. **Stop both daemons:** `systemctl stop megarest.service` on both `home` and `colo`.
3. **Upgrade binaries / RPM:** Install the `megarest-peer-v2` release on both nodes.
4. **Preview and apply migration:** Run `megarest peer migrate` in default `--dry-run` mode on both nodes using identical `--profile-name` and `--local-group-owner` flags (swapping `--node-name` and `--peer-name`), inspect the diffs, then re-run with `--apply` on both nodes.
5. **Cross-check config:** Run `megarest peer validate` on both nodes to verify `peers.toml`, ML-DSA pin format, and `config.toml` placement.
6. **Start both daemons & verify:** `systemctl start megarest.service` on both nodes. Confirm `megarest peer status` reports `Connected`, zero config conflicts (`config_sha256` matches), automatic `index.redb` v2 → v3 rebuild completes, and the initial zero-payload `ListKindHashes` pass populates fresh `(peer_node_id, group, repo)` cursors.

**Rollback:** If you need to revert to `megarest-peer-v1` *before* new `MRPK0002` / `MRDEL002` segments are written, stop both daemons, restore the `*.v1-backup-<unix>` copies of `config.toml`, `/etc/sysconfig/megarest`, and `.peer-state.redb`, remove `peers.toml`, reinstall the v1 binary, and start `megarest.service` (v1 rebuilds `index.redb` from `MRPK0001` / `MRDEL001` automatically).

---

## 9. Phased Implementation & Fault-Injection Test Plan (Phases 14–19)

Continuing directly from Phases 7–13 in [`REPLICATION.md`](REPLICATION.md):

- **Phase 14 — Config Split, Clean Break & Heterogeneous Validation:**
  - Add `PeersConfig` parser, validator, and mandatory `MEGAREST_PEERS_FILE` handling in [`src/config.rs`](src/config.rs) and `src/peer/config.rs` (new); remove `MEGAREST_PEER_ENDPOINT` and `MEGAREST_PEER_CERT_SHA256` from runtime `PeerConfig` with explicit startup errors pointing to `megarest peer migrate`.
  - Extend [`src/auth/mod.rs`](src/auth/mod.rs) with `[replication_profiles.*]`, inline `active` / `passive` / `archive` placement, `GroupLocalRole`, and `CompiledAuth::from_file_doc_with_local_node` (dropping boolean `replicate` with a migration error in peer mode and skipping eager local secret-file reads for `NotHosted` groups).
  - Enforce `NotHosted` → `404` and `Passive`/`Archive` read-only + local-only `locks/*` in [`src/http/handlers.rs`](src/http/handlers.rs) and skip unhosted groups in [`src/storage/multi_repo.rs`](src/storage/multi_repo.rs) and [`src/storage/bcachefs.rs`](src/storage/bcachefs.rs).
- **Phase 15 — Persistent Schemas (`.mrpk` v2, `deletes.log` v2, `index.redb` v3 & `.peer-state.redb` v2):**
  - Extend [`src/storage/pack_format.rs`](src/storage/pack_format.rs) and [`src/storage/local_repo.rs`](src/storage/local_repo.rs) with backward-compatible `MRPK0002` / `MRTOC002` (80-byte `NeedleHeader` and `TocEntry` carrying `source_node_id: [u8; 16]`) and `MRDEL002` / `MRD2` (24-byte header with `min_retained_delete_seq` + 100-byte records with `delete_seq`, `kind`, `sha256`, `source_node_id`, `created_unix`). Keep full read support for `MRPK0001` and `MRDEL001` while writing/compacting v2 and retaining logical tombstones until age/count caps advance `min_retained_delete_seq`.
  - Bump [`src/storage/redb_index.rs`](src/storage/redb_index.rs) to `INDEX_SCHEMA_VERSION = 3`, replace `WriteOrigin` everywhere with `WriteSource::{Local, Peer([u8; 16])}`, store unified `Put | Delete` entries in `seq_index` + `seq_origins` + `meta.min_retained_delete_seq`, and rebuild from `MRPK0002` + `MRDEL002` on `full_reindex`.
  - Upgrade [`src/storage/peer_state.rs`](src/storage/peer_state.rs) to schema v2 (`node_meta`, `peer_identities`, `peer_config_sync` keyed by `peer_node_id`, `group_epochs`, `repo_cursors` keyed by `(peer_node_id, group, repo)`, `soft_deleted_repos`, `tx_journal`) with v1 → v2 migration preserving identity/epochs and dropping legacy unnamed `repo_cursors`.
- **Phase 16 — Multi-Peer `megarest-peer-v2` Transport & Live `peers.toml` Reload:**
  - Update [`src/peer/tls.rs`](src/peer/tls.rs) to `ALPN = megarest-peer-v2` with `ArcSwap`-backed multi-pin `DynamicPeerCertVerifier` and `conn.peer_identity()` binding.
  - Update [`src/peer/wire.rs`](src/peer/wire.rs) to `PROTOCOL_VERSION = 2` opcodes (`0x01..=0x07`, `0x10..=0x13`, `0x20..=0x23`, `0x30`).
  - Refactor [`src/peer/transport.rs`](src/peer/transport.rs) to multi-slot `PeerSlot` management, per-pair tie-breaking, per-peer `Ping`/QUIC stats, and hot-reload diffing wired into [`src/reload.rs`](src/reload.rs).
- **Phase 17 — Relay Pull, N-Active 2PC, Unified Async Deletes & Per-Group Fencing:**
  - Refactor [`src/peer/replicator.rs`](src/peer/replicator.rs) to multi-peer scheduling, RPC-level role & group-name remapping authorization, relay-capable `source_peer != requester` forwarding with downstream `SeqNotify`, and active-first multi-upstream self-healing.
  - Implement 2PC (`PrepareMutation` / `CommitMutation` / `AbortMutation` / `QueryTx`) with leased `sync_delete_lock`, deterministic `node_id` backoff, and `tx_journal` crash recovery.
  - Implement unified single-stream `ListSeqSince` `Put | Delete` application, `min_retained_delete_seq` → `tombstones_truncated` destructive `ListKindHashes` reconcile, `soft_deleted_repos` propagation in `ListRepos`, `ignore_deletes` archive enforcement, and per-group `break-glass` (`--fence-peer` / `--all`) + `rebootstrap`.
- **Phase 18 — Multi-Peer `ConfigStore` Gossip:**
  - Extend [`src/config_store.rs`](src/config_store.rs) with directional `bidirectional` / `push` / `pull` / `none` gating, multi-peer fan-out & push forwarding, `peer_node_id`-keyed `peer_config_sync` baselines, and 32-entry rolling `recent_*_sha256s` ancestor matching.
- **Phase 19 — CLI (`megarest peer migrate`), Prometheus Metrics, Admin UI, Portal & Fault-Injection Suite:**
  - Update [`src/cli/peer.rs`](src/cli/peer.rs) (including `megarest peer migrate`), [`src/cli/cfgtool.rs`](src/cli/cfgtool.rs), [`src/telemetry.rs`](src/telemetry.rs), [`src/ui/peer.rs`](src/ui/peer.rs), [`src/ui/manage.rs`](src/ui/manage.rs), [`src/ui/handlers.rs`](src/ui/handlers.rs) (fixing `handle_repo_delete` and `dispatch_trash("restore")`), [`src/portal/handlers.rs`](src/portal/handlers.rs), and templates.
  - Build automated multi-node integration & fault-injection tests covering the matrix below:

| # | Test Scenario | Key Assertions |
|---|---|---|
| 1 | **3-node tiered fleet (`home`, `colo`, `nas`)** | Group `A` active on `home`+`colo` + passive on `nas`; group `B` local-only on `home` (`404` on `colo`/`nas`); S3 group `C` hosted only on `colo` validates cleanly on `home`/`nas` without `s3_secret_key_file`. |
| 2 | **Relay forwarding (`home -> colo -> nas`, no direct `home-nas` link)** | Uploads on `home` arrive at `nas` via `colo` using `seq_origins`; `home` never re-pulls its own blobs; consistent-prefix barrier holds under mid-backup interrupt. |
| 3 | **Federated friend peering (`sync_config = "none"` + group remapping)** | `photos` on `colo` replicates to `from-paul-photos` on `bob`; `bob`'s `ConfigPush`, `PrepareMutation`, and `PeerLockPut` are rejected (`forbidden_role`) on remapped passive groups; unmapped groups return `forbidden_group`. |
| 4 | **Passive replica HTTP & lock semantics** | `GET`/`HEAD`/`LIST` and local `POST`/`DELETE` on `locks/*` succeed (stock `restic check` works without `--no-lock`); non-lock `POST`/`DELETE` return `403`; locks are never mirrored to active peers. |
| 5 | **3-active 2PC commit, partial abort & contention** | `DELETE` commits across all 3 active peers; killing 1 peer mid-prepare triggers `AbortMutation` + `503` with zero partial deletes; concurrent deletes from 2 coordinators resolve via `node_id` backoff without deadlock. |
| 6 | **2PC participant crash recovery (`QueryTx`)** | Participant killed after `Prepared` persists lock across restart, resolves `Committed` or `Aborted` cleanly via `QueryTx` upon reconnect, with zero divergence. |
| 7 | **Per-group break-glass partial eviction** | `break-glass --group critical --fence-peer office` bumps only `critical`'s epoch; `home` ↔ `colo` continue 2PC on `critical`; all groups unaffected on `office` keep syncing; reconnecting `office` marks only `critical` as `NeedsRebootstrap` until `rebootstrap --group critical --from colo`. |
| 8 | **Unified `MRDEL002` causal delete ordering & `tombstones_truncated` reconcile** | `Put` + `Delete` entries arrive in exact `seq` order on passive peers (no broken snapshots mid-prune, deletes relay through `colo -> nas`); advancing `min_retained_delete_seq` behind a stale passive cursor sets `tombstones_truncated = true` → automatic destructive `ListKindHashes` reconcile. |
| 9 | **Archive mode (`ignore_deletes = true`)** | Active `DeleteBlob` and `SoftDeleteRepo` leave blobs and repos intact on the archive peer; `tombstones_truncated` / `soft_deletes_truncated` never trigger destructive reconcile; newly uploaded blobs still replicate. |
| 10 | **3-node config gossip without false conflicts** | `A -> B -> C` + delayed `A -> C` fast-forwards via `recent_*_sha256s` with zero conflict banners; `sync_config = "pull"` node rejects local Admin UI/Portal config edits; genuine partition edits trigger LWW + `.conflict-*` archival. |
| 11 | **Live `peers.toml` hot-reload** | Rotating a peer's `cert_sha256` or removing a peer on `SIGHUP` disconnects only that peer while other peer links and HTTP listeners stay uninterrupted; invalid `peers.toml` preserves previous state. |
| 12 | **Admin UI soft-delete & trash-restore coordination** | Soft-delete in `/groups` runs 2PC (fails `503` offline, deletes on active peers online); trash restore calls `notify_local_write` and re-replicates; both reject cleanly on passive/archive groups. |
| 13 | **`megarest peer migrate` 2-node upgrade** | Running `--dry-run` then `--apply` on two simulated v1 nodes (with `--local-group-owner`) creates `peers.toml`, produces byte-identical `config.toml` (matching `config_sha256`, zero conflict on reconnect), updates sysconfig, creates `*.v1-backup-*`, migrates `.peer-state.redb` v1 → v2 dropping unnamed cursors, and performs a zero-payload `ListKindHashes` pass to populate fresh cursors. |
| 14 | **Mixed `MRPK0001`/`MRPK0002` + `MRDEL001`/`MRDEL002` rebuild & compaction** | Repo with legacy `MRPK0001` / `MRDEL001` plus new `MRPK0002` / `MRDEL002` reads cleanly; compaction preserves `seq` + `source_node_id` and retains logical `vol_id = 0` tombstones until cap; `full_reindex` reconstructs both `Put` and `Delete` entries with exact `max_local_seq` and `min_retained_delete_seq`. |
| 15 | **`peer_node_id`-keyed state across rename & cert rotation** | Renaming a peer in `peers.toml` and rotating its ML-DSA `cert_sha256` preserves `repo_cursors` and `peer_config_sync` seamlessly with zero cursor loss or redundant re-bootstrap. |
