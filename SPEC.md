# `megarest` (Rust) — External Specification

`megarest` is a pure-Rust multi-group [restic REST backend](https://restic.readthedocs.io/en/latest/REST_backend.html) server (`restic` and `rustic` compatible) with zero C/C++ build dependencies. It organizes repositories under a mandatory `{group}/{repo}` hierarchy, stores local blobs in self-describing append-only `.mrpk` pack segments backed by a **100% disposable** per-repo `redb` index, supports per-group S3-compatible storage, provides soft-delete trash with automatic retention purge, and embeds a hardened 5-tab Troubleshooting & Admin Web UI.

For internal storage formats, recovery invariants, lock ordering, concurrency, and implementation phases, see [`DESIGN.md`](DESIGN.md). For the planned Phases 7–13 architecture — 2-node post-quantum QUIC replication, stateless multi-frontend S3 mode (S3-native locks and S3 `ConfigStore`), capability URLs + `404` group-hidden Basic Auth, self-service User Portal (`/portal/`), quotas, and direct-ioctl `bcachefs` subvolume snapshots — see [`REPLICATION.md`](REPLICATION.md).

---

## 1. Key Deltas from Legacy Go `megarest`

1. **Pure restic wire boundary on main API:** Only `/backup/{group}/{repo}/{path...}` and shared unauthenticated probes (`/healthz`, `/metrics`) are served on storage listeners. Legacy Go management HTTP routes (`/api/*`, `/compact/`, `/verify/`) are dropped and replaced by the authenticated 5-tab Admin Web UI (with `?format=json` support) and offline CLI commands.
2. **Clean `snake_case` bcrypt-only config:** `config.toml` uses `snake_case` with `#[serde(deny_unknown_fields)]` and accepts bcrypt hashes only (SHA-1 passwords are removed). A one-shot `megarest migrate-config` command converts legacy PascalCase Go configs and flags any SHA-1 users requiring password resets.
3. **Isolated human Admin UI auth:** Operator UI login uses a dedicated `ui-users.toml` store, HMAC-SHA256 session cookies, sliding-window login rate limiting, `CrossOriginProtection`, and optional dedicated cleartext UI listeners (`FileDescriptorName=ui` systemd socket or `MEGAREST_LISTEN_UI_*`).
4. **Configurable multi-GiB local pack segments & disposable index:** Local repositories pack all blobs uniformly into raw uncompressed `.mrpk` segments up to `pack_target_size` (default `1GiB`, supporting `16GiB` and beyond via `u64` offsets/lengths), tracked by a disposable `redb` index that automatically catches up or rebuilds from sealed pack EOF tables of contents after crashes.
5. **Hardened protocol correctness:** Missing locks and missing S3 objects always return `404 Not Found` (never `500`), empty blob listings always marshal as `[]` (never `null`), `GET` downloads always set `Content-Type: application/octet-stream` and support HTTP `Range` (including suffix `bytes=-N`), and S3 list errors always fail closed rather than returning truncated `200 OK` listings.

---

## 2. HTTP Listeners & API Boundary

### 2.1 Listener Classification & UI Exposure

Accepted sockets are classified into `main_storage` (`http`, `https`, `unix`) or `ui_only` (`ui_http`, `ui_unix`) listeners using the same `ListenerPolicy` and `compute_main_ui_policy` model proven in `crabfiler` (HTTP/3 QUIC is omitted since restic/rustic clients use HTTP/1.1 or HTTP/2):

- **Dedicated UI listeners:** Configured via systemd socket activation with `FileDescriptorName=ui`, `MEGAREST_LISTEN_UI_HTTP`, or `MEGAREST_LISTEN_UI_UNIX`.
  - In systemd activation discovery, `FileDescriptorName=ui` is matched **before** `MEGAREST_SYSTEMD_TLS`, so dedicated UI sockets always serve cleartext HTTP/1.1 + `h2c` even when main storage sockets use TLS.
  - On `ui_only` listeners, any request to `/backup` or `/backup/*` is rejected immediately with **`404 Not Found`** before authentication.
  - If `MEGAREST_UI_ENABLED=false` is explicitly set while dedicated UI listeners exist, startup fails immediately.
- **Default storage fallback:** When no storage listeners (`MEGAREST_LISTEN_HTTP`, `MEGAREST_LISTEN_HTTPS`, `MEGAREST_LISTEN_UNIX`, or non-`ui` systemd activation sockets) are configured, `megarest serve` binds `127.0.0.1:18183` cleartext HTTP/1.1 + `h2c`.
- **`compute_main_ui_policy` truth table:**

| `has_dedicated_ui` | `MEGAREST_UI_ENABLED` | `MEGAREST_UI_ON_MAIN` | `http` & `unix` main (`allow_ui_plain`) | `https` main (`allow_ui_tls`) | Dedicated `ui_http` / `ui_unix` |
|---|---|---|---|---|---|
| `false` | unset / `false` | `false` or `true` | `false` | `false` | *(none)* |
| `false` | `true` | `false` | **`true`** | `false` | *(none)* |
| `false` | `true` | `true` | **`true`** | **`true`** | *(none)* |
| `true` | unset | `false` or `true` | `false` | `false` | **`true`** (`ui_only: true`) |
| `true` | `false` (explicit) | `false` or `true` | *(startup error)* | *(startup error)* | *(startup error)* |
| `true` | `true` | `false` | `false` | `false` | **`true`** (`ui_only: true`) |
| `true` | `true` | `true` | **`true`** | **`true`** | **`true`** (`ui_only: true`) |

### 2.2 Shared Unauthenticated Probe Endpoints (All Listeners)

Checked before `ui_only` and `allow_ui` gating on every listener:

| Method | Path | Behavior |
|---|---|---|
| `GET`, `HEAD` | `/healthz` | Checks daemon not shutting down, storage base directory reachability (`statvfs`), and internal manager responsiveness within a 2s budget. Returns `200 OK` (`Cache-Control: no-store`) or `503 Service Unavailable`. |
| `GET`, `HEAD` | `/metrics` | Renders Prometheus text exposition strictly from atomic counters, histograms, and cached in-memory `RepoStats` snapshots. **Never performs live S3 network listings or disk walks during a scrape.** |

### 2.3 Restic Repository Endpoints (`main_storage` Listeners Only)

Base path: `/backup/{group}/{repo}/{path...}`. All requests require HTTP Basic Auth (`Authorization: Basic ...`). Routing inspects raw `req.uri().path()` without path normalization.

| Method | Path | Auth / Permission | Behavior |
|---|---|---|---|
| `POST` | `/backup/{group}/{repo}/` | Valid group/global user | Create repository. Requires `?create=true` query parameter (`400` otherwise). |
| `DELETE` | `/backup/{group}/{repo}/` | `can_delete_repo = true` | Soft-delete local repository to `.trash-{repo}-{unixnano}` (`409` if in use, `404` if missing, `501` on S3 groups). |
| `GET` | `/backup/{group}/{repo}/{kind}/` | Valid group/global user | List blobs of `{kind}`. Empty results ALWAYS return `[]`. |
| `GET` | `/backup/{group}/{repo}/{kind}/{id}` | Valid group/global user | Download blob. Sets `Content-Type: application/octet-stream`, `Accept-Ranges: bytes`, supports single HTTP `Range` (`bytes=start-end`, `bytes=start-`, `bytes=-N`) with `206 Partial Content` / `416`. |
| `HEAD` | `/backup/{group}/{repo}/{kind}/{id}` | Valid group/global user | Return `200 OK` with `Content-Length: <bytes>` and `Content-Type: application/octet-stream` (`404` if missing). |
| `POST` | `/backup/{group}/{repo}/{kind}/{id}` | Valid group/global user | Upload blob. Computes SHA-256 while staging and rejects mismatch with `400`. Durable before `200 OK`. |
| `DELETE` | `/backup/{group}/{repo}/{kind}/{id}` | `can_delete = true` (exempt for `locks`) | Delete blob (`404 Not Found` if missing, including missing `locks` and missing S3 objects). |

#### Path & Object Rules

- **Group & repo names:** Both `{group}` and `{repo}` are mandatory and validated against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` (also rejecting `"."` and `".."`). Because leading `.` is disallowed, repository names can never collide with internal `.trash-*`, `.purging-*`, or `.peer-state.redb` entries.
- **Valid object kinds (`{kind}`):** `config`, `keys`, `locks`, `snapshots`, `index`, `data`.
- **`config` singleton:** `{kind} == "config"` MUST NOT have a trailing object ID (`/backup/{group}/{repo}/config` only; trailing non-empty segments return `400`). Both `GET` and `HEAD` are supported on `/config`. Uploading `config` overwrites the existing singleton.
- **Content-addressed objects (`keys`, `locks`, `snapshots`, `index`, `data`):**
  - On `GET` list: MUST have trailing slash (`/backup/{group}/{repo}/{kind}/`) with empty ID. Requesting `/backup/{group}/{repo}/{kind}` without trailing slash returns `400 Bad Request` (never panics).
  - On `GET`/`HEAD`/`POST`/`DELETE` of an object: `{id}` MUST be an exact **64-character lowercase hex** SHA-256 digest (`^[0-9a-f]{64}$`), returning `400 Bad Request` otherwise. Uploading to any non-`config` kind without an ID returns `400 Bad Request`.
  - All five non-`config` kinds are **immutable**: uploading an ID that already exists returns **`403 Forbidden`** (including `locks`).
- **List API v1/v2 negotiation (`Accept` header):**
  - `Accept: application/vnd.x.restic.rest.v2` → `Content-Type: application/vnd.x.restic.rest.v2`, JSON array `[{"name":"<64hex>","size":<u64>}, ...]` (`[]` if empty).
  - Any other `Accept` value (including `v1`) → `Content-Type: application/vnd.x.restic.rest.v1`, JSON array `["<64hex>", ...]` (`[]` if empty).

#### HTTP Error Mapping

| Condition | HTTP Status |
|---|---|
| Missing `Authorization: Basic` header | `401 Unauthorized` (+ `WWW-Authenticate: Basic realm="megarest"`) |
| Group not declared in `config.toml` (when credentials supplied) | `404 Not Found` |
| Invalid credentials or missing `can_delete` / `can_delete_repo` | `403 Forbidden` |
| Overwrite of immutable object (`keys`, `locks`, `snapshots`, `index`, `data`) | `403 Forbidden` |
| Malformed group/repo name, unknown kind, missing/invalid 64-hex ID, missing `?create=true` | `400 Bad Request` |
| Upload SHA-256 mismatch vs. `{id}` | `400 Bad Request` |
| Unsatisfiable HTTP `Range` | `416 Range Not Satisfiable` (+ `Content-Range: bytes */<len>`) |
| Repository or object does not exist (including missing `locks` and missing S3 objects) | `404 Not Found` |
| `DELETE` repo has active in-flight requests / compaction, or target already exists on create/restore | `409 Conflict` |
| Repo soft-delete or compaction requested on S3-backed group | `501 Not Implemented` (`400` on compaction request) |
| Internal / backend I/O error | `500 Internal Server Error` |

*(Evaluation order: validate path syntax first (`400`), require `Authorization: Basic` (`401`), authenticate against `config.toml` (`404` if `{group}` is not declared, `403` if credentials are invalid or lack required permission). `megarest_http_request_duration_seconds` records non-empty `group`/`repo` labels **only after authentication succeeds**, collapsing pre-auth and unknown-group rejections under `group="", repo=""` to prevent Prometheus metric cardinality attacks.)*

---

## 3. Authentication & `config.toml` Schema

### 3.1 File Format (`snake_case`, Bcrypt-Only)

Default location: `/etc/megarest/config.toml` (or `$CONFIGURATION_DIRECTORY/config.toml` when running under systemd; overridden by `MEGAREST_AUTH_CONFIG_FILE`). Parsed with `#[serde(deny_unknown_fields)]` so typos fail fast rather than silently falling back.

```toml
# Global users — authorized for any declared group
[[users]]
name = "backup-admin"
password_hash = "$2b$12$..."   # bcrypt ($2a$, $2b$, $2y$) only
can_delete = true
can_delete_repo = true

[[users]]
name = "backup-reader"
password_hash = "$2b$12$..."
can_delete = false             # default: false
can_delete_repo = false        # default: false

# Optional instance-wide defaults inherited by declared groups
[default]
backend = "local"              # "local" (default) | "s3"
pack_target_size = "16GiB"     # optional override of MEGAREST_PACK_TARGET_SIZE
# s3_endpoint = "https://ceph.example.org:7480"
# s3_bucket = "backups"
# s3_access_key = "AKID..."
# s3_secret_key = "secret..."  # or s3_secret_key_file = "/etc/megarest/s3.key"
# s3_region = "us-east-1"
# s3_use_ssl = true
# s3_path_style = true
# s3_ca_file = "/etc/pki/ca.pem"

# Declared groups
[groups.hosts]
# Inherits [default] backend and pack_target_size

[[groups.hosts.users]]
name = "host-client"
password_hash = "$2b$12$..."
can_delete = false

[groups.legacy]
backend = "local"              # explicit opt-out from [default].backend = "s3"
pack_target_size = "1GiB"

[groups.offsite]
backend = "s3"
s3_endpoint = "https://s3.internal:9000"
s3_bucket = "offsite-restic"
s3_prefix = "custom/offsite"   # optional; never inherited, defaults to "{group}"
s3_access_key = "..."
s3_secret_key_file = "/etc/megarest/offsite-s3.secret"
s3_region = "us-east-1"
s3_use_ssl = true              # tri-state Option<bool>: explicit false overrides [default]
s3_path_style = true
```

### 3.2 Validation, Inheritance & Hot-Reload Rules

1. **Bcrypt-only:** Every `password_hash` must start with `$2a$`, `$2b$`, or `$2y$`, parse cleanly with cost `4..=31`, and match canonical bcrypt formatting. Legacy SHA-1 hashes are rejected at parse/reload time.
2. **Duplicate usernames:** Duplicate user names within global `[[users]]` or within the same `[groups.<name>].users` reject the config file.
3. **`[default]` inheritance:**
   - `backend`: group's explicit `backend` wins; if omitted/`None`, inherits `[default].backend` (else `"local"`).
   - `pack_target_size`: group's explicit setting wins; if omitted, inherits `[default].pack_target_size`, else `MEGAREST_PACK_TARGET_SIZE`.
   - `s3_endpoint`, `s3_bucket`, `s3_access_key`, `s3_secret_key` / `s3_secret_key_file`, `s3_region`, `s3_ca_file`: inherited when omitted on the group. `s3_secret_key` and `s3_secret_key_file` are mutually exclusive within a single block; group-level explicit key/file overrides `[default]`.
   - `s3_use_ssl` (`Option<bool>`): inherited when omitted on the group (default `false` if neither sets it, or inferred `true`/`false` from `https://`/`http://` scheme if `s3_endpoint` carries a URL scheme); explicit `false` on a group overrides `true` in `[default]`.
   - `s3_path_style` (`Option<bool>`): inherited when omitted (default `true` for Ceph RGW/MinIO/Garage compatibility).
   - `s3_prefix`: **never inherited**; always defaults to the group name so distinct groups cannot collide in a shared bucket.
4. **`has_local_repos` safety guard:** If a declared group omits `backend`, would inherit `backend = "s3"` from `[default]`, and `$MEGAREST_BASE_PATH/{group}/` already contains any subdirectory with `packs/` (or legacy Go `volumes/`), `megarest` keeps that group on `"local"` and logs an `ERROR` advising the operator to set `backend = "local"` explicitly.
5. **Misconfigured S3 group fail-closed:** If an S3 group is missing required `s3_endpoint`, `s3_bucket`, or credentials, config validation rejects the bad config (on startup: fail startup; on `SIGHUP` / UI reload: keep the previous valid config intact and record the error in `ReloadState` — never silently fall back to local disk).
6. **Atomic swap (`ArcSwap`) & reload:** Loaded via the unified `Reloader` on startup, `SIGHUP`, and `POST /tools/reload`. Each valid load increments `auth_gen: u64`.

### 3.3 Authorization & Verified Credential Cache

- **Access check:** Group must exist in `config.toml`; credentials must match either global `[[users]]` or `[groups.<group>].users`.
- **Permission flags:**
  - `DELETE` on `config`, `keys`, `snapshots`, `index`, `data` requires `can_delete = true`.
  - `DELETE` on `locks` is allowed for any authenticated user on the group (so restic/rustic unlock works without granting prune permission).
  - `DELETE /backup/{group}/{repo}/` requires `can_delete_repo = true`.
- **Timing & CPU mitigation (Verified Credential Cache):**
  - Synchronous bcrypt on every restic HTTP request limits throughput to ~10–15 req/s/core. On a cache miss, `megarest` verifies bcrypt inside `tokio::task::spawn_blocking` (running a precomputed dummy cost-12 hash check when the username does not exist so valid vs. nonexistent usernames take equal time).
  - Successful verifications are cached in a bounded in-memory LRU/S3-FIFO map keyed by `(auth_gen, group, username, hmac_sha256(process_ephemeral_key, password))` with TTL `MEGAREST_AUTH_CACHE_TTL` (default `60s`, `0` disables caching).
  - Any `config.toml` reload increments `auth_gen`, instantly invalidating all cached entries (including permission flag changes or user removals). Failed passwords are never cached.

---

## 4. S3 Backend Contract

Groups configured with `backend = "s3"` route repository operations to S3-compatible object storage using Apache Arrow's `object_store` (`aws` feature):

- **Native restic S3 layout:**
  - Config singleton: `s3://{bucket}/{prefix}/{repo}/config`
  - All other objects (including locks): `s3://{bucket}/{prefix}/{repo}/{kind}/{64hex}`
- **Lock storage:** S3 repository locks are stored natively in S3 at `s3://{bucket}/{prefix}/{repo}/locks/{64hex}` using `PutMode::Create` (`If-None-Match: *`) and always bypass `S3FifoCache`, enabling stateless multi-frontend S3 deployments with zero local disk state. *(Replaced the Phase 3 `.s3-locks.redb` store in Phase 7; see [`REPLICATION.md`](REPLICATION.md).)*
- **Behavioral rules:**
  - `POST /backup/{group}/{repo}/?create=true` → `200 OK` no-op (prefix emerges on first upload; S3 stats record marks repo initialized if queried).
  - `DELETE /backup/{group}/{repo}/` → `501 Not Implemented`.
  - Compaction in Admin UI → disabled / returns `400 Bad Request` (`N/A` for S3).
  - `POST` upload buffers or streams via multipart upload while computing `Sha256`: if checksum != `{id}`, multipart upload is aborted (or never uploaded) and `400 Bad Request` is returned. Non-overwrite check uses `PutMode::Create` (`If-None-Match: *`) where supported by the S3 endpoint so immutable object races return `403 Forbidden` atomically.
  - `LIST` errors from S3 **must** propagate and fail the HTTP response (`500` / `502`) rather than returning truncated `200 OK` JSON.
  - Repo stats (`logical_bytes`, `snapshot_count`, etc.) are populated on open / background warming (with bounded concurrency) and updated incrementally on writes/deletes (`disk_bytes == logical_bytes`, `garbage_bytes == 0`), rescanned when stale (`> 1h`). `/metrics` reads only cached snapshots.

---

## 5. Soft-Delete Trash & Auto-Purge

Local repositories support non-destructive soft-deletion and recovery:

- **Soft-delete (`DELETE /backup/{group}/{repo}/` or Admin UI):**
  1. Acquires the repository manager delete control lock; if any HTTP request, compaction, verify, or reindex currently holds a reference to `{group}/{repo}`, rejects with **`409 Conflict`**.
  2. Evicts `{group}/{repo}` from the open repository cache, closes `index.redb` and open pack descriptors cleanly.
  3. Atomically renames `$MEGAREST_BASE_PATH/{group}/{repo}` → `$MEGAREST_BASE_PATH/{group}/.trash-{repo}-{unixnano}` within the same parent directory (safe across per-group mountpoints/symlinks).
- **Restore (Admin UI `/trash/{group}/{trash_name}/restore`):**
  - Validates `{trash_name}` starts with `.trash-` and extracts `{repo}` and `{unixnano}` from the right (`rsplit_once('-')`).
  - Optional `target_name` form field (defaults to original `{repo}`). Returns **`409 Conflict`** if `{group}/{target_name}` already exists on disk.
  - Atomically renames `.trash-*` back to `{group}/{target_name}` (using `renameat2(RENAME_NOREPLACE)` where available on Linux to eliminate `stat`-then-`rename` TOCTOU races).
- **Background Auto-Purge (`MEGAREST_TRASH_RETENTION`, default `720h` / 30 days; `0` disables):**
  - Runs 10s after startup, then hourly.
  - **Orphaned `.purging-*` recovery:** Also cleans up any leftover `.purging-*` directories from a crash during a prior `remove_dir_all`.
  - For each expired `.trash-{repo}-{unixnano}` entry, atomically renames it to `.purging-{repo}-{unixnano}` first (so a concurrent UI restore wins safely and purge skips it if `rename` returns `ENOENT`), then calls `remove_dir_all`.

---

## 6. Embedded 5-Tab Admin Web UI & `ui-users.toml`

The embedded Admin UI reuses `crabfiler`'s security and transport stack (`src/ui/`: `UiUsersStore`, `UiAuthManager`, `LoginLimiter`, `CrossOriginProtection`, `ProxyMeta`, `FlashStore`, `include_bytes!` digested static assets, and `Notify`-coalesced SSE + `askama` templates with vendored Bootstrap 5 and HTMX).

### 6.1 UI Authentication, Reverse Proxy & Security Controls

- **Operator credential file (`MEGAREST_UI_USERS_FILE`, default `/etc/megarest/ui-users.toml`):**
  ```toml
  [[users]]
  username = "alice"
  password_hash = "$2b$12$..."
  ```
  Parsed with `#[serde(deny_unknown_fields)]`, `LOWER(BTRIM(username))` normalization, duplicate rejection, and bcrypt-only verification via `spawn_blocking` (including dummy cost-12 hashing on unknown users). Live-reloaded via `Reloader` (`SIGHUP` and `POST /tools/reload`). Missing `ui-users.toml` fails closed (logins rejected `401` with setup instructions).
- **Sessions & CSRF:** HMAC-SHA256 stateless cookie (`megarest_session`, `HttpOnly; SameSite=Lax; Path=<base_path or "/">`, `; Secure` when HTTPS) signed with `SHA256("megarest-ui-session-v1\0" || MEGAREST_UI_SESSION_SECRET)`. Re-checks `UiUsersStore` on every request so removing a user and reloading immediately revokes active sessions. `CrossOriginProtection` checks `Sec-Fetch-Site` (`same-origin` | `none`) and `Origin` vs `Host` on all state-changing UI requests.
- **Rate limiting (`LoginLimiter`):** 15-minute sliding window enforcing max `20` failures per client IP and `10` failures per `(username, client_ip)` (`429 Too Many Requests` before bcrypt).
- **Reverse-proxy headers (`ProxyMeta`):** Honors `X-Forwarded-Prefix`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-For` (right-to-left scan), and `X-Real-IP` **only** when the peer is a Unix socket or inside `MEGAREST_UI_TRUSTED_PROXIES` (default `127.0.0.0/8,::1/128`).
- **Client-aware unauthorized handling & `?format=json`:** `GET`/`HEAD` requests with `?format=json` return `401` JSON `{"error":"authentication required"}` when unauthenticated (requires an active `megarest_session` cookie). Non-boosted HTMX receives `HX-Redirect`; SSE probes receive `401` + `X-Megarest-Auth: required`; browsers redirect `303` to `<prefix>/login?next=...`.
- **Static assets:** All CSS/JS/vendor assets compiled into the binary and served unauthenticated under `/static/<name>.<12hex>.<ext>` with `Cache-Control: public, max-age=31536000, immutable`. No external CDNs.

### 6.2 UI Routes, 5 Tabs & Typed Confirmations

Every destructive UI action requires a form `confirm`/`confirmation` field matching an exact string (`400 Bad Request` inline error banner on mismatch) and logs a `tracing::warn!` audit event (`actor`, `client_ip`, `action`, `target`).

#### Shared Session & Auth Routes
- `GET/HEAD /static/<hashed_path>` — Immutable vendored assets (unauthenticated).
- `GET/HEAD/POST /login` — Login form (`?next=...`) and verification.
- `POST /logout` — Clears session cookie and redirects `303` to `/login`.
- `GET/HEAD /` — `303` redirect to `<prefix>/status`.

#### Tab 1 — Status (`/status`)
- `GET/HEAD /status` (`?format=json`) — Daemon health (`2s` budget), active listeners & leaf X.509 certificate metadata, group/repo aggregate totals (`logical_bytes`, `apparent_bytes`, `allocated_bytes`, `reclaimable_bytes`, `snapshot_count`), `S3FifoCache` hit/byte stats, `FdCache` hit/eviction stats, `ReloadState`, and `HttpTelemetry` summary.
- `GET/HEAD /status/events` — Live SSE stream (`status_body.html`).

#### Tab 2 — Groups & Repos (`/groups`)
- `GET/HEAD /groups` (`?format=json`) — Lists all declared groups (backend type `local` / `s3`, `pack_target_size`, user count, repo count, aggregate bytes) plus any orphaned local group directories on disk.
- `GET/HEAD /groups/{group}` (`?format=json`) — Lists repositories in `{group}` with `logical_bytes`, `apparent_bytes`, `allocated_bytes`, `reclaimable_bytes`, `snapshot_count`, `deletes_since_compaction`, `last_modified`, `last_compaction`, `compaction_in_progress`, and pack count.
- `GET/HEAD /groups/{group}/events` — Live SSE stream updating repo rows & active compaction/verify states.
- `GET/HEAD /groups/{group}/repos/{repo}` (`?format=json`) — Single-repo detail: stats, index watermark/health, pack segment inventory (filter: `all | compactable | dead | active`), lock count, `deletes.log` stats, and management forms.
- `GET/HEAD /groups/{group}/repos/{repo}/packs/{vol_id}` (`?format=json`) — Inspects a single `.mrpk` segment (header, sealed status, live vs. dead entries, punched bytes, and paginated TOC entries).
- `POST /groups/{group}/repos/{repo}/compact` — Starts background compaction for all eligible packs (or single `vol_id`), returning HTMX fragment subscribing to SSE progress. Returns `400` for S3 groups.
- `GET/HEAD /groups/{group}/repos/{repo}/compact/events` — Live SSE stream for compaction progress (`bytes_done`, `bytes_total`, `needles_done`, `reclaimed_bytes`, final status/escaped error).
- `POST /groups/{group}/repos/{repo}/verify` — Starts full SHA-256 verification (bypasses `S3FifoCache` and evicts `FdCache` entries first).
- `GET/HEAD /groups/{group}/repos/{repo}/verify/events` — Live SSE stream for verification progress & corruption findings.
- `POST /groups/{group}/repos/{repo}/reindex` — **Typed confirmation:** `{group}/{repo}`. Acquires exclusive repo writer control, rebuilds `index.redb` from `.mrpk` TOCs + active pack tail + `deletes.log` (preserving live `locks` if readable), reports rebuilt object/pack counts. (`400` on S3 groups.)
- `POST /groups/{group}/repos/{repo}/delete` — **Typed confirmation:** `{repo}`. Soft-deletes local repo to `.trash-{repo}-{unixnano}` (`409` if busy, `400` on S3).

#### Tab 3 — Trash (`/trash`)
- `GET/HEAD /trash` (`?format=json`) — Lists all `.trash-*` entries across all groups (`group`, `repo`, `trash_name`, `deleted_at`, `expires_at`, disk size).
- `POST /trash/{group}/{trash_name}/restore` — Restores `.trash-*` to optional `target_name` (defaults to original `{repo}`; `409` if target exists).
- `POST /trash/{group}/{trash_name}/purge` — **Typed confirmation:** exact `{trash_name}`. Immediately renames `.trash-*` → `.purging-*` and permanently removes it.

#### Tab 4 — Requests (`/requests`)
- `GET/HEAD /requests` (`?format=json`) — Supports filters `group`, `repo`, `method`, `op`, `status`, `path`, `min_ms`. Displays in-flight gauges and newest-first ring buffers (`512` recent, `256` errors, `256` slow >= `MEGAREST_UI_SLOW_REQUEST_MS`), strictly omitting query strings, `Authorization`, and `Cookie` headers. The HTML table includes a `Bytes` column (`bytes_summary()`) and displays `body_read` / `storage` phase sub-timings below `duration_ms` when available; `?format=json` emits optional `body_read_ms`, `body_read_us`, `storage_ms`, and `storage_us` fields (`skip_serializing_if = "Option::is_none"`) alongside `duration_ms` / `duration_us`.
- `GET/HEAD /requests/events` — Live SSE stream (`requests_body.html`).

#### Tab 5 — Tools (`/tools`)
- `GET/HEAD /tools` (`?format=json`) — Displays `RedactedConfigSummary` (secrets masked to booleans), `ReloadState` + 64-entry reload history, `ui_users_count`, leaf X.509 cert info, and operational controls.
- `POST /tools/reload` — Executes unified `Reloader::reload(ReloadTrigger::Ui)` across `config.toml`, `ui-users.toml`, and TLS cert/key PEMs, preserving prior valid state per component on partial errors.
- `POST /tools/cache/clear` — Clears `S3FifoCache`.

---

## 7. CLI Subcommands (`megarest` Single Binary)

Parsed with `clap` (`serve` is the default when no subcommand is given):

| Command | Purpose & Key Flags |
|---|---|
| `megarest [serve] [--env-file <path>]` | Starts the server daemon (reads optional env file + `MEGAREST_*` env vars). |
| `megarest copy <source-url> <dest-url> [--concurrency N] [--verify] [--create]` | Parallel diff-based repository copier across REST endpoints. Lists existing object IDs on destination (`keys`, `snapshots`, `index`, `data`) *first* so resumed/incremental copies transfer only missing objects. Supports `http://`/`https://` URLs with Basic Auth creds (credentials masked in all logs; alternatively via `MEGAREST_COPY_SRC_PASS`/`_DST_PASS` env vars to avoid `/proc/pid/cmdline` exposure). Copies `config` → `keys` → `snapshots` → `index` → `data` (skips `locks`); verifies SHA-256 on transfer when `--verify` is set. Treats `403` only after auth check passes (separate initial auth probe distinguishes bad creds from existing immutable object). |
| `megarest hash [--cost <4..=31>] [<password>]` | Generates a bcrypt hash (`cost = 12` default). With no positional argument: disables TTY echo via `termios` and prompts twice with confirmation on interactive terminals, or reads a single line from non-TTY stdin (`<= 1 KiB`). Prints warning to stderr if password is passed as a CLI arg. Usable for both `config.toml` and `ui-users.toml`. |
| `megarest migrate-config <old-toml> [-o <new-toml> \| --stdout]` | Parses Go `megarest`'s PascalCase `config.toml` (`[[Users]]`, `[Default]`, `[Group.*]`), emits clean `snake_case` TOML (`[[users]]`, `[default]`, `[groups.*]`), maps `[Default]` / `S3UseSSL`, and reports any users whose `PasswordHash` is legacy SHA-1 (emitting disabled placeholder or skipping them and failing with non-zero exit unless `--skip-sha1` is passed so operators explicitly reset passwords). |
| `megarest config [--config <path>] [--json] <subcommand>` | Full CRUD parity for `config.toml` (`user {list,add,remove,passwd,set}`, `group {list,create,remove}`, `group user --group=<g> {list,add,remove,passwd,set}`). Output is deterministically sorted; `--json` emits real booleans/numbers; ANSI color disabled when stdout is not a TTY. **Atomic save preserves existing target file mode (`0640`/`0644`) and ownership (`chown` if privileged), never clobbering service-readable permissions with `0600`.** |
| `megarest reindex <repo-dir> [--verify]` | Offline rebuild of `<repo-dir>/index.redb` from `packs/*.mrpk` + `deletes.log` (optionally verifying every needle's SHA-256). Fails if repository lock indicates an active server holds it, or acquires exclusive flock on `index.redb`. |
| `megarest verify <repo-dir> [--concurrency N]` | Offline SHA-256 verification of all live objects in `<repo-dir>` directly against `.mrpk` packs and `deletes.log`. |

---

## 8. Environment Variables (`MEGAREST_*`)

All byte sizes accept `B`, `K`/`KB`, `Ki`/`KiB`, `M`/`MB`, `Mi`/`MiB`, `G`/`GB`, `Gi`/`GiB`, `T`/`TB`, `Ti`/`TiB`. Durations accept `us`, `ms`, `s`/`sec`, `m`/`min`, `h`/`hr`, `d`/`day`/`days`.

| Variable | Default | Description |
|---|---|---|
| `MEGAREST_BASE_PATH` | `/var/lib/megarest` | Root directory containing `{group}/{repo}` repositories (and `.peer-state.redb` when peer replication is enabled). |
| `MEGAREST_AUTH_CONFIG_FILE` | `/etc/megarest/config.toml` (or `$CONFIGURATION_DIRECTORY/config.toml`) | Path to main backup `config.toml`. |
| `MEGAREST_LISTEN_HTTP` | `127.0.0.1:18183` (if no listeners configured) | Comma-separated HTTP/1.1 + `h2c` TCP bind addresses. |
| `MEGAREST_LISTEN_HTTPS` | *(empty)* | Comma-separated TLS TCP addresses (requires TLS cert/key). |
| `MEGAREST_LISTEN_UNIX` | *(empty)* | Comma-separated storage Unix domain socket paths. |
| `MEGAREST_SYSTEMD_TLS` | `false` | Wrap non-`ui` systemd socket FDs with TLS. |
| `MEGAREST_TLS_CERT_FILE` | *(unset)* | PEM certificate chain path (live-reloaded via `Reloader`). |
| `MEGAREST_TLS_KEY_FILE` | *(unset)* | PEM private key path (live-reloaded via `Reloader`). |
| `MEGAREST_PACK_TARGET_SIZE` | `1GiB` | Default target `.mrpk` segment size before sealing (valid `1MiB..=1TiB`; `16GiB` supported natively via `u64` offsets/lengths; overridable per group or `[default]` in `config.toml`). |
| `MEGAREST_DURABILITY` | `group_commit` | Local write durability: `group_commit` (coalesced `fdatasync` before `200 OK`) or `relaxed` (page cache, sync on seal/timer). |
| `MEGAREST_GROUP_COMMIT_WINDOW` | `5ms` | Max wait window to coalesce concurrent local writes before `fdatasync` (`0ms` = flush immediately when uncontended). |
| `MEGAREST_WRITE_LANES` | `4` | Concurrent Stage A pack write lanes per open local repository (valid `1..=16`; coalescing prefers batching small writes on one lane before spilling). |
| `MEGAREST_STAGE_MEM_LIMIT` | `32MiB` | Uploads `<=` this limit stage in RAM with SHA-256 check; larger uploads stream to `tmp/` before appending to `.mrpk`. |
| `MEGAREST_MAX_UPLOAD_SIZE` | `16GiB` | Hard upper limit on single HTTP upload body size (`413` on exceed). |
| `MEGAREST_PUNCH_HOLE` | `false` | Opt-in Linux `fallocate(FALLOC_FL_PUNCH_HOLE \| FALLOC_FL_KEEP_SIZE)` on deleted needles meeting `MEGAREST_PUNCH_HOLE_MIN_BYTES`. |
| `MEGAREST_PUNCH_HOLE_MIN_BYTES` | `1MiB` | Minimum needle payload size eligible for hole punching when `MEGAREST_PUNCH_HOLE=true`. |
| `MEGAREST_BG_COMPACT_ENABLED` | `false` | Enable bounded background compaction of fragmented sealed packs. |
| `MEGAREST_BG_COMPACT_DEAD_RATIO` | `0.50` | Minimum `reclaimable_bytes / apparent_bytes` ratio triggering background compaction. |
| `MEGAREST_BG_COMPACT_MIN_RECLAIMABLE` | `64MiB` | Minimum reclaimable bytes in a sealed pack before background compaction rewrites it. |
| `MEGAREST_BG_COMPACT_CONCURRENCY` | `1` | Max concurrent background compaction jobs server-wide. |
| `MEGAREST_CACHE_BYTES` | `256MiB` | Total capacity of shared `S3FifoCache` for hot metadata and `<= 256KiB` range slices (`0` disables). |
| `MEGAREST_LOCALFS_FD_CACHE_SIZE` | `512` | Max open read-only pack descriptors in 16-shard CLOCK `FdCache` (clamped safely below `RLIMIT_NOFILE`). |
| `MEGAREST_REPO_IDLE_TIMEOUT` | `60s` | Idle duration (zero active refs) before closing an open local repo's `redb` handle (`RepoStats` remain cached). |
| `MEGAREST_MAX_OPEN_REPOS` | `256` | Soft cap accelerating LRU eviction when many local repos are touched concurrently. |
| `MEGAREST_AUTH_CACHE_TTL` | `60s` | TTL of verified bcrypt credential cache (`0` disables; invalidated immediately on `config.toml` reload). |
| `MEGAREST_TRASH_RETENTION` | `720h` | Retention before `.trash-*` directories are permanently purged (`0` disables auto-purge). |
| `MEGAREST_LOG_LEVEL` | `info` | `tracing` / `EnvFilter` level (`trace`, `debug`, `info`, `warn`, `error`). |
| `MEGAREST_UI_ENABLED` | `false` | Enable Admin UI routes (automatically enabled if dedicated UI listeners exist unless explicitly `false`). |
| `MEGAREST_UI_ON_MAIN` | `false` | Expose Admin UI on main storage listeners (`http`/`unix`/`https`). |
| `MEGAREST_LISTEN_UI_HTTP` | *(empty)* | Comma-separated cleartext UI-only TCP bind addresses. |
| `MEGAREST_LISTEN_UI_UNIX` | *(empty)* | Comma-separated UI-only Unix domain socket paths. |
| `MEGAREST_UI_USERS_FILE` | `/etc/megarest/ui-users.toml` | Path to operator credentials TOML file. |
| `MEGAREST_UI_SESSION_SECRET` / `_FILE` | *(ephemeral random)* | HMAC signing secret for `megarest_session` cookies (ephemeral if unset; warns at startup). |
| `MEGAREST_UI_SESSION_TTL` | `24h` | Session cookie lifetime (`> 0`). |
| `MEGAREST_UI_TRUSTED_PROXIES` | `127.0.0.0/8,::1/128` | Comma-separated IPs/CIDRs trusted for `X-Forwarded-*` / `X-Real-IP` headers. |
| `MEGAREST_UI_SLOW_REQUEST_MS` | `500ms` | Latency threshold populating the Admin UI slow-request telemetry ring. |
