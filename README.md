# megarest

Multi-tenant, single-binary Rust `restic` / `rustic` REST v2 backup server with:

- Local append-only pack storage (`.mrpk` + `deletes.log` + disposable `redb` index, configurable `1 MiB..1 TiB` packs, sparse hole-punched compaction) and S3-compatible object storage backends (with S3-native locks and stateless `ConfigStore`).
- Optional multi-peer, tiered active/passive/archive replication (`megarest-peer-v2`) over post-quantum QUIC mTLS (ML-DSA + ML-KEM), with relay forwarding, N-active 2PC, per-group fencing, and optional federated friend peering.
- Managed read-only `bcachefs` subvolume snapshots via direct kernel `ioctl`s with tiered retention and instant `FICLONE` repository restore.
- Embedded 6-tab **Admin Web UI** (`/admin/` or dedicated UI socket) and strictly isolated **User / Friend Self-Service Portal** (`/portal/`) with built-in bcrypt, trusted forward-auth proxy, Google / GitHub / OIDC PKCE SSO, and single-use expiring friend invite links (`/portal/invite/<secret>`).

See the design and sample files for complete specifications:

- [SPEC.md](SPEC.md) — Core single-node specification & wire contracts.
- [DESIGN.md](DESIGN.md) — Storage engine internals, pack/index formats & metrics.
- [REPLICATION.md](REPLICATION.md) — PQC QUIC replication, stateless S3 `ConfigStore`, `bcachefs` snapshots, quotas & User Portal spec.
- [MULTI_PEER_REPLICATION.md](MULTI_PEER_REPLICATION.md) — Multi-peer `megarest-peer-v2` topology, `peers.toml`, N-active 2PC, async tombstones, archive mode, federated peering & v1 → v2 migration guide.
- [megarest.config.toml](megarest.config.toml), [megarest.peers.toml](megarest.peers.toml), [megarest.sysconfig](megarest.sysconfig), [megarest.ui-users.toml](megarest.ui-users.toml) — Sample configuration files.

---

## Build, Test & Packaging

```bash
cargo build --release --locked --bins
cargo test --offline
cargo clippy --offline --all-targets
tito build --test --rpm
```

---

## Single-Hostname Ferron 3 Setup (`backup.stingr.net`)

To serve backups (`/backup/*`, `/t/*`), the friend User Portal (`/portal/*`), and the Admin Web UI (`/admin/*`) on a single domain (`https://backup.stingr.net`) behind **Ferron 3**, pair two systemd Unix sockets:

- `/run/megarest/server.sock` (`megarest.socket`) — serves backups (`/backup/*`, `/t/*`), the User Portal (`/portal/*`, `/static/*`), and redirects `GET /` to `/portal/`. All Admin UI routes return `404` on this socket.
- `/run/megarest/ui.sock` (`megarest-ui.socket`, `ui_only = true`) — serves only the Admin Web UI (`megarest_session`, `Path=/admin`) and rejects `/backup/*`, `/t/*`, and `/portal/*` before auth.

### 1. Systemd Sockets & Socket Permissions

`megarest.socket`, `megarest-ui.socket`, and `megarest-portal.socket` all use `SocketMode=0666` (`megarest:megarest`), so Ferron and other reverse proxies can connect out of the box without adding the proxy user to the `megarest` group:

```bash
sudo systemctl enable --now megarest.socket megarest-ui.socket megarest.service

# On replicated peer nodes (direct UDP QUIC peer replication, not proxied via Ferron):
# sudo systemctl enable --now megarest-peer@18443.socket
```

> [!NOTE]
> On multi-user hosts — especially when enabling `MEGAREST_PORTAL_PROXY_AUTH_ENABLED=true`, which trusts forward-auth headers from Unix socket peers — restrict socket access via a systemd drop-in (`SocketMode=0660`, optionally overriding `SocketGroup=`) and run `sudo usermod -aG megarest ferron`.

Create an admin UI operator if you haven't already:

```bash
sudo megarest ui-user add admin
```

### 2. `/etc/sysconfig/megarest`

Generate a shared 32-byte session secret readable by `megarest` (use the exact same secret file on both nodes in a 2-node cluster so sessions survive failover; in stateless S3 mode `ConfigStore` auto-manages this in S3):

```bash
openssl rand -hex 32 | sudo tee /etc/megarest/session.secret >/dev/null
sudo chown root:megarest /etc/megarest/session.secret
sudo chmod 0640 /etc/megarest/session.secret
```

Set in `/etc/sysconfig/megarest`:

```bash
MEGAREST_BASE_PATH="/var/lib/megarest"
MEGAREST_AUTH_CONFIG_FILE="/etc/megarest/config.toml"

# Admin UI: enabled strictly on megarest-ui.socket, disabled on server.sock
MEGAREST_UI_ENABLED="true"
MEGAREST_UI_ON_MAIN="false"
MEGAREST_UI_SESSION_SECRET_FILE="/etc/megarest/session.secret"

# User Portal: enabled on server.sock (/portal/* and GET / -> /portal/)
MEGAREST_PORTAL_ENABLED="true"
MEGAREST_PORTAL_PUBLIC_URL="https://backup.stingr.net"
# Portal derives an independent HMAC key via SHA256("megarest-portal-session-v1\0" || secret),
# or you can configure MEGAREST_PORTAL_SESSION_SECRET_FILE separately.
```

*(Note: Keep large uploads unbuffered and check Ferron body-size / timeout settings if `restic` uploads large pack blobs.)*

> [!IMPORTANT]
> **Custom `MEGAREST_BASE_PATH` with systemd:** `megarest.service` enables `ProtectSystem=strict` (allowing writes only to `/var/lib/megarest` via `StateDirectory=megarest` and `/etc/megarest`). If you set `MEGAREST_BASE_PATH` to a custom path or dedicated `bcachefs` mountpoint (for example `/srv/backup`), create a drop-in override via `sudo systemctl edit megarest.service` with `[Service]` and `ReadWritePaths=/path/to/base`, and make sure `megarest:megarest` owns the directory — otherwise `megarest` starts cleanly on the existing directory but fails with `EROFS` (`Read-only file system`, `HTTP 500`) on the first repository write.

### 3. Ferron 3 Virtual Host (`ferron.kdl`)

Ferron 3 strips the matched `location` prefix before forwarding, and `megarest` automatically trusts `X-Forwarded-Prefix`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For` from Unix socket peers:

```kdl
backup.stingr.net {
    # Block Prometheus metrics externally (labels expose group and repo names)
    status 404 {
        url /metrics
    }
    status 404 {
        url /admin/metrics
    }

    # Normalize /admin -> /admin/ so relative links and Path=/admin cookies match cleanly
    status 301 {
        url /admin
        location /admin/
    }

    # Admin Web UI on dedicated ui_only socket (optionally restrict by LAN/VPN IP here)
    location /admin {
        proxy {
            upstream http://localhost {
                unix /run/megarest/ui.sock
            }
            request_header X-Forwarded-Prefix "/admin"
        }
    }

    # Backups (/backup/*, /t/*) + User Portal (/portal/*, /static/*, GET / -> /portal/)
    proxy {
        upstream http://localhost {
            unix /run/megarest/server.sock
        }
    }
}
```

#### Nginx Reverse Proxy

Use the following `location` blocks inside an Nginx `server { ... }` block (or an `include`d vhost snippet):

```nginx
# Block Prometheus metrics externally (labels expose group and repo names)
location = /metrics {
    return 404;
}
location = /admin/metrics {
    return 404;
}

# Normalize /admin -> /admin/ so relative links and Path=/admin cookies match cleanly
location = /admin {
    return 301 $scheme://$host/admin/;
}

# Admin Web UI on dedicated ui_only socket (optionally restrict by LAN/VPN IP here)
location /admin/ {
    # allow 10.0.0.0/8;
    # deny all;
    proxy_pass http://unix:/run/megarest/ui.sock:/;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Prefix /admin;
    proxy_buffering off;
    proxy_read_timeout 3600s;
}

# Backups (/backup/*, /t/*) + User Portal (/portal/*, /static/*, GET / -> /portal/)
location / {
    proxy_pass http://unix:/run/megarest/server.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    client_max_body_size 0;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
```

*(Ensure the Nginx worker user—typically `nginx` or `www-data`—can connect to `/run/megarest/*.sock`, for example by adding it to the `megarest` group or adjusting socket permissions. `megarest` also sends `X-Accel-Buffering: no` automatically on SSE endpoints.)*

### 4. OAuth2 / OIDC Callbacks & Local Metrics

- Register these callback URLs with your OAuth2/OIDC providers (matching `[[portal_providers]].id` in `/etc/megarest/config.toml`):
  - `https://backup.stingr.net/portal/auth/google/callback`
  - `https://backup.stingr.net/portal/auth/github/callback`
  - `https://backup.stingr.net/portal/auth/sso/callback`
- Scrape Prometheus locally without exposing `/metrics` publicly:

```bash
curl --unix-socket /run/megarest/server.sock http://localhost/metrics
```

---

## Migrating from Legacy Go `megarest`

1. **Migrate `config.toml`:**
   ```bash
   megarest migrate-config /path/to/old-config.toml -o /etc/megarest/config.toml
   ```
   `megarest` rejects legacy SHA-1 password hashes (`sha1:...`). If any exist in the old config, pass `--skip-sha1` and set fresh bcrypt passwords or capability tokens afterward with `megarest config ...`.

2. **Copy repositories (`megarest copy`):**
   `megarest copy` is a **per-repository** parallel diff copier (`keys`, `snapshots`, `index`, and `data`, skipping `locks/` and already-present IDs):
   ```bash
   export MEGAREST_COPY_SRC_PASS="old-backup-password"
   export MEGAREST_COPY_DST_PASS="new-backup-password"

   megarest copy \
     --create \
     --verify \
     -j 16 \
     https://olduser@old-host.example.com/backup/alice/laptop/ \
     https://newuser@backup.stingr.net/backup/alice/laptop/
   ```
   Key points:
   - Destination can also be a capability URL (`https://backup.stingr.net/t/mr1_.../laptop/`).
   - **Resumable:** Already-copied `config` and objects are skipped on re-runs.
   - **Per-repo:** Run once per repository; in replicated groups, only copy into an active node — PQC QUIC replication automatically syncs the objects to peers.
   - Do not run `restic check` / `prune` against the new repo until `megarest copy` finishes uploading `snapshots/` and `data/`.

---

## Multi-Peer Replication (`megarest-peer-v2`) & `peers.toml`

When `MEGAREST_PEER_ENABLED="true"`, node-local peer identity, ML-DSA certificate pins, `sync_config` trust direction (`none`, `pull`, `push`, `bidirectional`), and optional federated `[[peers.groups]]` remappings live in `MEGAREST_PEERS_FILE` (for example `/etc/megarest/peers.toml`; see [megarest.peers.toml](megarest.peers.toml) and [MULTI_PEER_REPLICATION.md](MULTI_PEER_REPLICATION.md)). `peers.toml` is strictly read-only in the Admin UI and hot-reloaded on `SIGHUP` or `POST /tools/reload`.

Key `megarest-peer-v2` environment variables in `/etc/sysconfig/megarest`:

| Variable | Default | Purpose |
|---|---|---|
| `MEGAREST_PEERS_FILE` | *(required when enabled)* | Path to node-local `peers.toml` |
| `MEGAREST_PEER_TOMBSTONE_MAX_AGE` | `30d` | Max retention age for logical `MRDEL002` tombstones and `soft_deleted_repos` rows |
| `MEGAREST_PEER_TOMBSTONE_MAX_ENTRIES` | `250000` | Max retained logical `MRDEL002` tombstone entries per repo |
| `MEGAREST_PEER_2PC_LEASE` | `10s` | Lease TTL for `PrepareMutation` locks in `tx_journal` |

Legacy `MEGAREST_PEER_ENDPOINT` and `MEGAREST_PEER_CERT_SHA256` were removed from runtime configuration. To upgrade an existing 2-node `megarest-peer-v1` deployment (with both daemons stopped):

```bash
# Preview changes without modifying disk (repeat on both nodes, swapping --node-name/--peer-name)
sudo megarest peer migrate --node-name home --peer-name colo --local-group-owner scratch=home

# Apply atomically with *.v1-backup-<unix> backups and validate
sudo megarest peer migrate --node-name home --peer-name colo --local-group-owner scratch=home --apply
sudo megarest peer validate --peers-file /etc/megarest/peers.toml --config-file /etc/megarest/config.toml
```

---

## Quick CLI Reference

| Command | Purpose |
|---|---|
| `megarest serve [--env-file <path>]` | Run the server daemon (`serve` is the default command) |
| `megarest hash [--cost 12]` | Generate a `$2b$` bcrypt hash without leaking passwords in `argv` |
| `megarest config ...` | Manage users, replication profiles (`profile`), groups, quotas, capability tokens (`mr1_...`), portal users, SSO providers, and invites (`mri1_...`) across local, QUIC, and S3 `ConfigStore` |
| `megarest ui-user {list,add,passwd,remove}` | Manage Admin UI operator accounts in `ui-users.toml` or S3 `ConfigStore` |
| `megarest snapshot {list,create,restore,delete,init-group}` | Manage `bcachefs` subvolumes, RO snapshots, and `FICLONE` restores |
| `megarest peer keygen --out-dir <dir>` | Generate a pinned self-signed ML-DSA-65/87 peer mTLS identity |
| `megarest peer init [--base-path <dir>]` | Initialize `.peer-state.redb` on a mounted storage pool |
| `megarest peer validate [--peers-file <p>] [--config-file <c>] [--json]` | Validate `peers.toml`, pin uniqueness, role mappings, and `config.toml` placement |
| `megarest peer migrate --node-name <self> --peer-name <remote> [--local-group-owner g=n]... [--dry-run \| --apply]` | Offline deterministic v1 → v2 upgrade producing byte-identical `config.toml` across both nodes |
| `megarest peer status [--peer <name>] [--admin-url <url> \| --base-path <dir>] [--json]` | Show multi-peer connection, config sync, epoch, and lag status |
| `megarest peer resync [--peer <name>] [--group <g> \| <group>/<repo>] --admin-url <url> [--json]` | Trigger targeted or full peer anti-entropy reconciliation |
| `megarest peer break-glass --group <g> (--fence-peer <p> \| --all) --confirm "ENABLE STANDALONE MODE"` | Fence one peer or enable standalone mode for a single group |
| `megarest peer rebootstrap --group <g> --from <p> --confirm "REBOOTSTRAP FROM PEER" [--epoch N] [--offline]` | Reset cursors and rebootstrap one group from peer `<p>` |
| `megarest copy <src> <dst> [--create] [--verify] [-j N]` | Diff-copy a restic REST repository between servers |
| `megarest reindex <repo-dir> [--verify]` | Rebuild `index.redb` offline from `.mrpk` packs and `deletes.log` |
| `megarest verify <repo-dir> [-j N]` | Verify SHA-256 integrity of all live blobs offline |
| `megarest migrate-config <old> [-o <new>] [--skip-sha1]` | Convert legacy Go `megarest` TOML configs to snake_case |
