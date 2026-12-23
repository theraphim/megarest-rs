# `megarest` (Rust) — Engine & Architecture Design

This document specifies the internal architecture, binary on-disk formats, concurrency and durability invariants, crash recovery / reindexing algorithms, space reclamation, S3 integration, and phased implementation plan for the greenfield Rust rewrite of `megarest` in `megarest-rs`.

For the external HTTP API, TOML schemas, Admin UI routes, CLI commands, and `MEGAREST_*` environment variables, see [`SPEC.md`](SPEC.md). For the planned Phases 7–13 architecture — 2-node post-quantum QUIC replication, stateless multi-frontend S3 mode (S3-native locks and S3 `ConfigStore`), capability URLs + `404` group-hidden Basic Auth, self-service User Portal (`/portal/`), quotas, and direct-ioctl `bcachefs` subvolume snapshots — see [`REPLICATION.md`](REPLICATION.md).

---

## 1. Design Premises & Workload Model

`megarest` is designed around two contrasting real-world restic/rustic workloads that coexist on the same storage server:

1. **Many hosts doing frequent incremental backups:** Thousands of small `data` packs (`10 KiB – 2 MiB`), `snapshots`, `index`, `keys`, and short-lived `locks`, with periodic `restic forget --prune` churn deleting bursts of aged segments.
2. **Large multi-TiB repositories:** Individual repositories reaching **6.4+ TiB** (`400+` segments of **`16 GiB`** each, with configurable `pack_target_size` beyond `1 GiB`), requiring strict `u64` offsets/lengths everywhere, zero full-file RAM buffering on `GET`/`PUT`, and fast `O(1)` byte-range reads.

### Core Architectural Invariants

1. **100% Disposable Index DB (`index.redb`):**
   - Self-describing `.mrpk` pack segments + `deletes.log` are the **single authoritative source of truth** for every durable repository object (`config`, `keys`, `snapshots`, `index`, `data`).
   - `index.redb` is purely a **derived lookup cache, statistics store, and container for ephemeral `locks`**. If `index.redb` is deleted or corrupted in a crash, the repository automatically rebuilds it from sealed `.mrpk` trailing TOCs, the active `.mrpk` tail, and `deletes.log`.
2. **Zero compression on ciphertext:**
   - Restic/rustic payloads are already compressed and encrypted client-side (uniform random ciphertext). Storing raw uncompressed bytes yields `0` Zstd CPU waste, `1:1` byte-range `pread` with zero read amplification, and eliminates `libzstd` / C dependencies entirely.
3. **Synchronous durability before `200 OK`:**
   - Restic writes `data/*` → `index/*` → `snapshots/*` assuming durability once `POST` returns `200 OK`. Every local write is `fdatasync`ed via per-repo group commit before responding (with an explicit opt-in `relaxed` mode for dev/benchmarks).
4. **Strict per-`{group}/{repo}` isolation on local storage:**
   - Each local repo lives in its own directory (`{group}/{repo}/`), making atomic `rename` soft-delete (`.trash-*`), restore, per-repo compaction, and independent reindexing simple and contention-free.

### Reuse Boundary vs. `/home/stingray/dev/contest/crabfiler`

`megarest` copies and adapts `crabfiler`'s proven outer daemon/operations shell (~40–45% of `crabfiler`) while replacing the inner storage engine cleanly:

| Source Component in `crabfiler` | Disposition in `megarest` | Rationale |
|---|---|---|
| `src/http/mod.rs` (`DynamicCertResolver`, HTTP/1.1 + `h2`/`h2c`, Unix/TCP, drain) | **Copy & adapt** | Production-tested TLS hot-reload + `h2c` + graceful connection drain. |
| `src/http/h3.rs` (`quinn`, `h3`) | **Omit** | Restic/rustic clients speak HTTP/1.1 or HTTP/2; removes QUIC deps. |
| `src/main.rs` (`collect_listeners`, `compute_main_ui_policy`, `sd_notify`, signals) | **Copy & adapt** | Preserves `FileDescriptorName=ui` cleartext socket isolation and `Type=notify-reload`. |
| `src/reload.rs`, `src/x509.rs` | **Copy & adapt** | Unified `Startup`/`Sighup`/`Ui` reload coordinator + zero-dep cert parser. |
| `src/http/telemetry.rs`, `src/telemetry.rs` (Prometheus only) | **Copy & adapt** | Query-redacted request rings and Prometheus exposition; **omit OTLP/Tonic crates** to keep builds lean. |
| `src/ui/{users,auth,limiter,csrf,proxy,flash,assets,sse}.rs`, `static/vendor/*` | **Copy & adapt** | Full UI security, `CrossOriginProtection`, `ProxyMeta`, SSE coalescing, and vendored Bootstrap/HTMX assets; rewrite domain handlers/templates for groups/repos/trash/packs. |
| `src/http/ranges.rs` (`parse_single_byte_range`, RFC3339, percent decode) | **Copy** | Handles `bytes=start-end`, `bytes=start-`, and suffix `bytes=-N` used for restic pack headers. |
| `src/storage/localfs.rs` (`FdCache`, `pread_exact`, `statvfs`) | **Copy & adapt** | 16-shard CLOCK FD cache + `EMFILE` recovery + `pread_exact` accelerates concurrent local `Range` reads. |
| `src/cache/s3fifo.rs` (`S3FifoCache` only) | **Copy & adapt** | Keyed by `(RepoId, Kind, Sha256)` and `(RepoId, VolId, Offset, Len)` for metadata & small `<= 256KiB` range slices. **Do NOT copy `WritebackArena`.** |
| `src/catalog/*` (`CatalogSnapshot`, `ByteChampTrie`, `CowSlab`, `CFCS2`, `CFWL1`) | **Do NOT reuse** | Optimized for shared hierarchical paths & global dedup (`~165 B/obj`). With 0% dedup & 64-hex random keys, would cost `~600 B/obj` (~3 GiB RAM at 5M objects) and breaks per-repo `.trash-*` isolation. |
| `src/codec/*` (`zstd_impl`, `seekable`, `CFPK1`), `blake3` | **Do NOT reuse** | Restic is incompressible SHA-256 ciphertext; `u32` pack offsets break 16 GiB packs; Zstd causes up to 64x `Range` read amplification. |
| `src/storage/s3.rs` | **Replace with `object_store`** | `object_store` (`aws` feature) provides streaming `get_range`, multipart `put_multipart`, retries, and Ceph/MinIO compatibility out of the box. |

---

## 2. On-Disk Directory Layout

```text
$MEGAREST_BASE_PATH/
  .peer-state.redb                       # Node identity, group epochs, cursors & tx journal (peer mode)
  {group}/
    {repo}/                              # Self-contained local repository
      packs/
        pack-0000000000000001.mrpk       # Sealed segment (immutable, trailing TOC + footer)
        pack-0000000000000002.mrpk       # Active segment (or sealed)
      deletes.log                        # Append-only tombstone log
      index.redb                         # Disposable redb index + inline locks + stats + watermark
      tmp/                               # Staging files (up-*, compact-*, deletes.log.tmp)
    .trash-{repo}-{unixnano}/            # Soft-deleted repo (excluded from repo listings)
    .purging-{repo}-{unixnano}/          # Transient directory mid-unlink
```

A local repository exists on disk iff `{group}/{repo}/packs/` exists as a directory (unlike legacy Go `megarest`'s `volumes/`). Startup and `Repo::open` sweep any stale entries inside `{group}/{repo}/tmp/` whose owning operation is no longer running (safe at startup or under exclusive repo open; during live operation, active tmp files are ignored by cleanup unless older than a safety age or tracked in-memory).

---

## 3. Binary Formats (All Little-Endian, `u64` Offsets & Lengths)

Every multi-byte integer across `.mrpk`, `deletes.log`, and `index.redb` is **little-endian**. Every file offset, payload length, and entry count is `u64` so segments of **16 GiB, 64 GiB, or 1 TiB** work identically with zero `u32` wraparound.

### 3.1 `.mrpk` Pack Segment (`packs/pack-{vol_id:016x}.mrpk`)

```text
+-------------------------------------------------------------------------+
| File Header (16 B): magic="MRPK0001" | vol_id: u64                      |
+-------------------------------------------------------------------------+
| Needle 0: [64 B Header (CRC32 over bytes 0..60)] [payload_len raw bytes]|
| Needle 1: [64 B Header (CRC32 over bytes 0..60)] [payload_len raw bytes]|
| ...                                                                     |
+-------------------------------------------------------------------------+  <-- toc_offset (if sealed)
| Marker (8 B): "MRTOC001"                                                |
| TOC Entry 0 (64 B) | TOC Entry 1 (64 B) | ... | TOC Entry N-1 (64 B)    |
+-------------------------------------------------------------------------+  <-- file_len - 32
| Footer (32 B): toc_offset | entry_count | toc_crc32 | footer_crc32 |    |
|                magic="MRPKEND1"                                         |
+-------------------------------------------------------------------------+
```

#### File Header (`16` bytes at offset `0`)

| Offset | Size | Field | Value / Notes |
|---|---|---|---|
| `0` | `8` | `magic` | `b"MRPK0001"` |
| `8` | `8` | `vol_id` | `u64` matching filename `{vol_id:016x}` |

#### Needle Header (`64` bytes before each raw payload)

| Offset | Size | Field | Value / Notes |
|---|---|---|---|
| `0` | `4` | `magic` | `u32 = 0x4D52_4E44` (`"MRND"`, LE) |
| `4` | `1` | `kind` | `0=config`, `1=keys`, `2=locks (reserved)`, `3=snapshots`, `4=index`, `5=data` |
| `5` | `1` | `id_len` | `0` for `config`, `32` for content-addressed objects |
| `6` | `2` | `flags` | `0` (reserved for future flags) |
| `8` | `8` | `seq` | Strictly monotonic per-repo `u64` write sequence |
| `16` | `8` | `payload_len` | Raw uncompressed payload byte length (`u64`) |
| `24` | `32` | `sha256` | Real `Sha256(payload)` for **all** kinds (including `config`, enabling `verify` bit-rot detection on `config`) |
| `56` | `4` | `reserved` | `0` |
| `60` | `4` | `header_crc32` | IEEE CRC32 (`crc32fast`) over header bytes `[0..60]` |

Immediately followed by `payload_len` raw uncompressed payload bytes (`needle_offset + 64 .. needle_offset + 64 + payload_len`).

#### Trailing TOC (`8 + entry_count * 64` bytes at `toc_offset`, written only on seal)

Starts with 8-byte marker `b"MRTOC001"`, followed by `entry_count` fixed **64-byte** records (covering all live and dead needles in the segment so offset alignment matches the file):

| Offset | Size | Field | Value / Notes |
|---|---|---|---|
| `0` | `8` | `needle_offset` | Byte offset of Needle Header (`>= 16`) |
| `8` | `8` | `payload_len` | Raw payload length (`u64`) |
| `16` | `8` | `seq` | Per-repo write sequence (`u64`) |
| `24` | `1` | `kind` | Object kind (`u8`) |
| `25` | `1` | `id_len` | `0` or `32` |
| `26` | `6` | `reserved` | `[0; 6]` |
| `32` | `32` | `sha256` | Payload SHA-256 (`[u8; 32]`) |

*Streaming seal note:* A `16 GiB` pack holding 500,000 small blobs produces a ~32 MiB TOC. Sealing writes the marker and TOC records through a `256 KiB` `BufWriter` while feeding a streaming `crc32fast::Hasher`, keeping seal memory `O(1)` (`< 1 MiB`) when streamed from `redb` / accumulated pack index.

#### Footer (`32` bytes at `file_len - 32`, written last on seal)

| Offset | Size | Field | Value / Notes |
|---|---|---|---|
| `0` | `8` | `toc_offset` | File byte offset where `b"MRTOC001"` begins |
| `8` | `8` | `entry_count` | Number of 64-byte TOC records (`u64`) |
| `16` | `4` | `toc_crc32` | IEEE CRC32 over `[toc_offset .. file_len - 32]` (marker + all TOC records) |
| `20` | `4` | `footer_crc32` | IEEE CRC32 over footer bytes `[0..20]` concatenated with `[24..32]` |
| `24` | `8` | `magic` | `b"MRPKEND1"` |

A pack is considered **validly sealed** iff `file_len >= 16 + 8 + 32`, the trailing 32 bytes decode `b"MRPKEND1"`, `footer_crc32` passes, `toc_offset >= 16`, `file_len - 32 - toc_offset == 8 + entry_count * 64`, `b"MRTOC001"` matches at `toc_offset`, and streaming CRC32 over `[toc_offset .. file_len - 32]` matches `toc_crc32`.

---

### 3.2 `deletes.log` Tombstone Log

Records durable deletions targeting exact needle instances `(vol_id, needle_offset)` so a rebuild of `index.redb` never resurrects deleted `snapshots`/`index`/old `config` or misidentifies a re-uploaded object with the same hash.

#### File Header (`16` bytes at offset `0`)

| Offset | Size | Field | Value / Notes |
|---|---|---|---|
| `0` | `8` | `magic` | `b"MRDEL001"` |
| `8` | `8` | `log_gen` | Monotonic generation `u64` (starts at `1`; incremented on every log rewrite/compaction) |

#### Fixed Record (`32` bytes per tombstone)

| Offset | Size | Field | Value / Notes |
|---|---|---|---|
| `0` | `4` | `magic` | `u32 = 0x4D52_444C` (`"MRDL"`, LE) |
| `4` | `8` | `vol_id` | Target `.mrpk` volume ID (`u64`) |
| `12` | `8` | `needle_offset` | Exact Needle Header offset in `vol_id` (`u64`) |
| `20` | `8` | `seq` | Per-repo `u64` sequence when delete was committed |
| `28` | `4` | `crc32` | IEEE CRC32 over record bytes `[0..28]` |

#### `deletes.log` Compaction / Rewrite Rule

When a sealed `.mrpk` pack is `unlink`ed or replaced by compaction, its tombstones become obsolete. When obsolete tombstones exceed `50%` of `deletes.log` and `deletes.log` size exceeds `1 MiB` (or opportunistically after compaction), `CommitActor` rewrites `tmp/deletes.log.tmp` with `log_gen + 1` retaining only tombstones whose `vol_id` still exists in `packs/`, calls `fdatasync`, atomically `rename`s over `deletes.log`, syncs the repo directory, and updates the `meta` watermark in `index.redb`.

---

### 3.3 Disposable `index.redb` Tables

`index.redb` contains five `redb` tables (`TableDefinition`):

| Table | Key | Value | Purpose |
|---|---|---|---|
| `blobs` | `&[u8]` (`[kind: u8]` (1 B) for `config`, `[kind: u8][sha256: 32B]` (33 B) for all others) | `[u8; 32]` (`vol_id: u64`, `needle_offset: u64`, `payload_len: u64`, `seq: u64`) | Fast point lookup (`GET`/`HEAD`/overwrite check) and ordered kind prefix scans (`LIST v1`/`v2`). |
| `packs` | `u64` (`vol_id`) | `[u8; 80]` fixed LE `PackRecord` (`sealed: u8`, `pad: [u8; 7]`, `live_blobs: u64`, `total_blobs: u64`, `live_bytes: u64`, `dead_bytes: u64`, `punched_bytes: u64`, `apparent_bytes: u64`, `allocated_bytes: u64`, `created_unix: u64`, `sealed_unix: u64`) | `O(1)` pack health tracking, UI pack table, dead-pack detection, compaction eligibility. |
| `locks` | `&[u8; 32]` (`sha256`) | `&[u8]` (raw lock payload) | Ephemeral restic lock blobs stored directly without touching `.mrpk` files. |
| `seq_index` | `u64` (`seq`) | `[origin: u8][kind: u8][has_id: u8][id: 32B]` | Monotonic replication changelog populated in contiguous `seq` order by `CommitActor`. |
| `meta` | `&str` | `&[u8]` | `"schema_version"` (`u32`), `"watermark"` (`active_vol_id: u64`, `active_vol_offset: u64`, `deletes_log_gen: u64`, `deletes_log_offset: u64`, `next_seq: u64`), `"stats"` (persisted `RepoStats` counters). |

---

## 4. Write Path, Multi-Lane Writers, Ordered `CommitActor` & Read Path

```mermaid
flowchart LR
    P["HTTP POST / DELETE"] -->|"Stage <= 32MiB RAM or tmp/up-*"| H["Sha256 + Size + InFlightKeys"]
    H -->|"Stage A: Lazy WriteLanePool (MEGAREST_WRITE_LANES)"| WL["pwrite / copy_file_range + fdatasync"]
    WL -->|"Ticket + offsets -> Stage B"| CA["Ordered CommitActor"]
    CA -->|"1. Apply tombstones + index.redb + packs_cache"| R["Reply 200 OK"]
    CA -->|"2. Post-commit punch_hole (if !VolReadPin)"| PH["fallocate / unlink"]
    G["HTTP GET / HEAD Range"] -->|"MVCC redb read"| RDB["index.redb"]
    RDB -->|"(vol_id, offset, len)"| C{"S3FifoCache?"}
    C -->|"Hit (metadata / <= 256KiB slice)"| RESP["HTTP 200 / 206"]
    C -->|"Miss -> short io_lock.read() + VolReadPin"| FD["FdCache + read_io_sem async pread"]
    FD --> RESP
```

### 4.1 Concurrent `POST` Staging (Zero Pack Stalls & Pre-Write Integrity)

HTTP request tasks never hold pack or repository locks while reading slow network sockets:

1. **Known `Content-Length <= MEGAREST_STAGE_MEM_LIMIT` (`32 MiB` default):** Read body into RAM while updating `Sha256`.
2. **Large uploads (`> 32 MiB`) or unsized chunked/HTTP2 uploads (`Content-Length < 0`):** Stream through `tokio::io::BufWriter` (`256 KiB` buffer) into `tmp/up-<uuid>` while updating `Sha256`, bounded by `MEGAREST_MAX_UPLOAD_SIZE` (`16 GiB`).
3. **Pre-commit validation & per-key gate:**
   - Before staging, immutable kinds perform a fast lock-free `redb` read check and immediately return **`403 Forbidden`** if already present.
   - After `Sha256(body) == parsed.id` passes (`400 Bad Request` on mismatch, deleting `tmp/up-*`), the caller acquires an async per-key slot in `InFlightKeys` (`io_db_key`), re-checks `redb` immutability under the key lock, and submits to Stage A.

### 4.2 Stage A Multi-Lane `WriteLanePool` & Stage B Ordered `CommitActor`

Local writes split I/O concurrency from metadata ordering into two stages:

1. **Stage A (`WriteLanePool`, configured via `MEGAREST_WRITE_LANES`, default `4`, range `1..=16`):**
   - `LaneSchedulerState` spawns lane drivers lazily up to `MEGAREST_WRITE_LANES`.
   - Under `DurabilityMode::GroupCommit`, a lane driver seeing small queued items (`< 256 KiB`, `< MAX_BATCH_COMMANDS = 128`) enters the async `group_commit_window` (`5 ms` default) with `CoalesceGuard` (`coalescing_drivers > 0`), letting concurrent small `POST`s coalesce onto one active lane rather than fragmenting into extra `.mrpk` files; when busy or large, additional lanes run concurrently on separate pack volumes.
   - **Pre-batch rotation & overflow split:** Before touching `SeqAllocator`, if `lane.offset + need_0 > pack_target_size`, the lane seals its current pack first using its in-memory `Vec<TocEntry>` (zero `scan_pack_needles` pack re-read!). Any trailing batch items that would overflow `pack_target_size` are returned to the front of `pending` for the next batch/pack so every pack stays within target bounds.
   - **Payload-first zero-seek I/O:** Payloads write to precomputed needle payload offsets via `pwrite_all_at` (RAM) or `copy_file_range_to_offset` (Linux `copy_file_range` with `pread`/`pwrite` fallback from `tmp/up-*`), **before** reserving `(ticket, start_seq)` from `SeqAllocator`.
   - **Phase 2 header & sync:** Once payloads succeed, the lane reserves contiguous `(ticket, start_seq)`, `pwrite_all_at`s all 64-byte `NeedleHeader`s, calls `fdatasync` once in `GroupCommit` mode (`record_writer_batch_size`, `record_writer_fdatasync`), updates its in-memory `toc`, and sends `PackBatchCommitted` to `CommitActor`.

2. **Stage B (`CommitActorState`):**
   - Reorders Stage A `PackBatchCommitted` / `PackBatchFailed` messages by monotonic `ticket` (`expected_ticket` + `reorder_buf`) so `seq_index` becomes visible in strict contiguous `seq` order with no sequence holes for peers polling `/since`.
   - Batches all queued ready tickets plus immediate `DeleteBlob`, `PutLock`, and `DeleteLock` commands into a single `lookup_batch_state` `redb` read txn and one `redb` write txn (`Durability::None` normally, `Durability::Immediate` on unsealed->dead-pack removal, `PacksSealed`, `CompactSwap`, `FlushNow`, 30s timer, or clean `Shutdown`), updating in-memory `packs_cache` and `RepoStats`.
   - Coordinates lifecycle barriers (`seal_if_dirty`, `flush`, `reindex`, `close`) through `BarrierGuard` (`draining_for_barrier` + `barrier_notify`).

### 4.3 Non-Blocking Read Path & Caching (`S3FifoCache`, `FdCache` & `ActiveVolPins`)

1. **`HEAD /...` and `GET /.../list`:** Answered 100% from an MVCC `redb` read transaction on `blobs` (`0` pack file I/O).
2. **`GET /...` (`full` or HTTP `Range`):**
   - **Cache fast path:** For ranges `<= 256 KiB` (`CACHE_MAX_RANGE_BYTES`), probe `blobs` + `S3FifoCache` keyed by `(repo, vol_id, abs_offset, len)` before touching pack FDs or `io_lock`.
   - **Short-lock FD lookup + pin (`open_blob_for_read`):** On miss or large stream, acquire `io_lock.read()`, look up `blobs`, fetch/open the pack FD via `FdCache` (`get_cached` lock-free fast path or `spawn_blocking` `open_or_get`), acquire a `VolReadPin` in `ActiveVolPins` when `MEGAREST_PUNCH_HOLE=true`, and **immediately drop `io_lock`** before any payload I/O.
   - **Bounded async streaming & page cache hygiene:** Slow HTTP/QUIC readers never stall `CommitActor` or `io_lock.write()`. Full/large responses verify the `NeedleHeader` and first `256 KiB` chunk upfront (allowing transparent bit-rot self-heal before HTTP status `200`/`206` is committed), then stream remaining `512 KiB` chunks in an async `tokio::spawn` task gated by a shared 64-permit `read_io_sem`. Streams `>= 1 MiB` invoke `advise_dontneed_range` (`POSIX_FADV_DONTNEED` on Linux) on completion so concurrent `rustic check --read-data` runs do not evict hot working sets.

---

## 5. Crash Recovery, Watermark Catch-Up & Full Reindex

When `MultiRepo` opens `{group}/{repo}`:

1. **Clean up staging:** Delete stale files in `tmp/` (`up-*`, `compact-*`, `deletes.log.tmp`).
2. **Try opening `index.redb`:**
   - If `index.redb` does not exist, fails integrity/open, lacks `"schema_version"` matching the current version, or fails a quick structural sanity check (e.g., `meta.watermark` missing or `active_vol_id` / `packs` refer to missing pack files), fall through directly to **Full Reindex (§5.1)**.
3. **Fast Incremental Watermark Catch-Up (`< 1 ms` after power cut, multi-lane aware):**
   - Read watermark `(active_vol_id, active_vol_offset, deletes_log_gen, deletes_log_offset, next_seq)` from `meta`.
   - Verify `deletes.log` exists and its header `log_gen == watermark.deletes_log_gen` (if not, run Full Reindex).
   - Identify every on-disk pack in `packs/` that is either not yet in `packs_map` or still marked unsealed (`!sealed`) — covering multiple concurrent Stage A lanes open at crash time.
   - Scan needle headers linearly from the last recorded offset (using TOC fast-path only for previously unknown already-sealed packs), truncating any partial/CRC-invalid needle or incomplete seal footer back to `valid_end_offset` + `fdatasync`.
   - Track all still-unsealed packs in order and **seal all non-final unsealed packs** (writing TOC + footer + `fdatasync` + `sync_dir`) so recovery restores the single-active-pack invariant on `watermark.active_vol_id`.
   - Scan `deletes.log` starting at `watermark.deletes_log_offset` (truncating partial tail records `< 32` B or bad CRC32 + `fdatasync`) and apply tombstones to surviving/new needles.
   - Commit updated watermark and `RepoStats` (`Durability::Immediate`).

### 5.1 Full Reindex Algorithm (Missing or Corrupt `index.redb`)

Triggered automatically on missing/corrupt `index.redb`, or explicitly via UI `/reindex` or CLI `megarest reindex`:

1. **Preserve live `locks` if readable:** If an existing `index.redb` can still be opened read-only and has a `locks` table, snapshot its `locks` entries in RAM before recreating `index.redb` (otherwise `locks` starts empty — restic handles stale/missing locks safely after a crash).
2. **Scan `packs/pack-*.mrpk` sorted by `vol_id` ascending:**
   - Verify 16-byte header (`MRPK0001` and `header.vol_id == filename vol_id`).
   - **Fast path (valid sealed pack):** Validate footer + streaming TOC CRC32. Stream the 64-byte TOC records (zero payload reads!).
   - **Slow path (active pack or interrupted seal):** Linearly scan needle headers from offset `16`. At the first corrupt/truncated needle header or payload extending past EOF (or partial TOC lacking valid footer), record `last_good_offset` and truncate the file to `last_good_offset` + `fdatasync`.
   - Record every discovered needle instance `(vol_id, needle_offset) -> (kind, id, payload_len, seq)` and compute per-pack totals (`total_blobs`, `apparent_bytes`, `allocated_bytes`).
3. **Apply `deletes.log`:**
   - Validate 16-byte header (`MRDEL001`, `log_gen`).
   - Scan 32-byte records; truncate any corrupt/partial trailing record and `fdatasync`.
   - Insert every valid `(vol_id, needle_offset)` into a `deleted_set`.
4. **Resolve surviving live objects:**
   - Filter out any needle in `deleted_set` (adding its `payload_len` to `PackRecord.dead_bytes`; if `MEGAREST_PUNCH_HOLE` or sparse allocation detected via `allocated_bytes < apparent_bytes`, estimate/track `punched_bytes` from aligned interior regions).
   - **Duplicate handling (mid-compaction crash disambiguation):** If two non-deleted needles share `(kind, sha256)`:
     - Keep the entry with the **highest `seq`** (for `config`, newest overwrite always wins; for immutable types, a compaction rewrite always copies with a newer or equal semantic identity—if `seq` ties on an interrupted compaction copy, prefer the newer `vol_id` and count the shadowed copy as `dead_bytes` in the old pack).
   - Write `blobs`, `packs`, preserved `locks`, `meta.watermark`, and recomputed `RepoStats` into a fresh `index.redb.tmp`, `Durability::Immediate`, rename over `index.redb`, and `sync_dir`.

*(Performance on user's 6.4 TiB / 400 × 16 GiB pack scale: reading 400 trailing TOCs takes < 0.5–2 seconds instead of reading 6.4 TiB of disk data!)*

---

## 6. Space Reclamation, `FALLOC_FL_PUNCH_HOLE` & Non-Blocking Compaction

### 6.1 Automatic `O(1)` Dead-Pack Unlink

Whenever a delete (or `deletes.log` replay) reduces a **sealed** pack's `live_blobs` to `0`:
1. `CommitActor` commits the `blobs` deletion + `deletes.log` `fdatasync` + `packs` removal in `index.redb` (`Durability::Immediate`).
2. Acquires `io_lock.blocking_write()`, evicts `FdCache` / `S3FifoCache` for `vol_id`, and calls `fs::remove_file(packs/pack-{vol_id:016x}.mrpk)`, then releases `io_lock` before `sync_dir`. Zero payload rewriting required.

### 6.2 Post-Commit `FALLOC_FL_PUNCH_HOLE` (`MEGAREST_PUNCH_HOLE=true`) & `ActiveVolPins`

For workloads with occasional large (`>= 1 MiB`) packs inside `.mrpk` segments that get pruned before the whole 1–16 GiB segment empties:

- **Eligibility:** `cfg.punch_hole == true`, target needle `payload_len >= cfg.punch_hole_min_bytes` (`1 MiB` default), and executed **strictly after** `deletes.log` is `fdatasync`ed **and** `index.redb` has committed removal of the deleted key (so a live reader can no longer discover the punched needle after the punch check).
- **Reader safety (`ActiveVolPins` deferral):** `CommitActor` checks `active_vol_pins.is_pinned(vol_id)` under `io_lock.blocking_write()`. If any streaming/verify/compaction reader currently holds a `VolReadPin` on `vol_id`, the punch coordinates stay queued in `deferred_punches` and retry on the next commit/flush/close instead of blocking writes or zeroing blocks under an active reader.
- **Strict Header Preservation:** Punching NEVER touches the 64-byte needle header or adjacent needles:
  ```text
  punch_start = align_up(needle_offset + 64, 4096)
  punch_end   = align_down(needle_offset + 64 + payload_len, 4096)
  ```
  If `punch_end > punch_start` and the volume is unpinned, invoke `libc::fallocate(fd, libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE, punch_start as i64, (punch_end - punch_start) as i64)` outside `io_lock` (gracefully ignoring `EOPNOTSUPP` on filesystems without hole-punch support), update `PackRecord` disk stats, and record `megarest_punch_hole_reclaimed_bytes_total`.
- **Accurate Space Accounting:**
  - `PackRecord.apparent_bytes` = `file.metadata().len()` (`st_size`).
  - `PackRecord.allocated_bytes` = `file.metadata().blocks() * 512` (`st_blocks * 512`).
  - `PackRecord.punched_bytes += (punch_end - punch_start)`.
  - `PackRecord.reclaimable_bytes()` = `dead_bytes.saturating_sub(punched_bytes)`.
  - Compaction triggers (`dead_ratio`, `min_reclaimable`) compare against `reclaimable_bytes` (so already hole-punched segments don't trigger pointless compaction rewrites until tiny unpunched dead headers/blobs accumulate).

### 6.3 Non-Blocking Incremental Compaction, Per-Pack Verify & Lock Hierarchy

```mermaid
flowchart TD
    CL["1. compact_lock (serializes compactions/reindex per repo)"] --> BG["2. barrier_lock -> CommitActor (serializes pack swap, deletes.log, redb writes)"]
    BG --> IOW["3. io_lock.write() (brief: pin check, FdCache evict + pack unlink)"]
    GET["GET / Range / Verify / Compact Read"] --> IOR["short io_lock.read() (lookup + FdCache + VolReadPin -> drop) -> pread/fadvise"]
```

**Strict Lock Ordering (`compact_lock` → `barrier_lock` / `CommitActor` → `io_lock.read()` / `io_lock.write()`):**
- Readers (`GET` / `HEAD`) read MVCC `redb` snapshots and acquire `io_lock.read()` only long enough to atomically resolve `(vol_id, needle_offset)`, obtain the cached `Arc<File>`, and acquire a `VolReadPin`; they **never** wait on `CommitActor`, `barrier_lock`, or `compact_lock`, and `io_lock.read()` is never held across streaming network writes or `pread` payload reads.
- `CommitActor` never waits on `compact_lock`.
- `io_lock.write()` is held only for instantaneous metadata/cache mutations (`active_vol_pins` check, `FdCache` eviction, `unlink`), never across data copies, `sync_dir`, or `fallocate`.

**Non-Blocking Single-Pass Compaction Flow:**
1. Acquire `compact_lock` on the repo.
2. Snapshot eligible sealed pack(s) (`vol_id` list) from `redb` (if `seal_active_if_dirty`, acquire `BarrierGuard` and seal via Stage A -> `PacksSealed` first). Drop empty sealed packs immediately via `DropEmptySealedPacks`.
3. **Copy phase (NO locks held against concurrent `POST`/`GET`/`DELETE`!):**
   - Under a short `io_lock.read()`, read live entries for the pack from `index.redb`, open/pin `src_file`, then drop `io_lock` immediately before reading payloads.
   - Reserve a fresh `new_vol_id` from `next_vol_id`.
   - Write `tmp/compact-{new_vol_id:016x}.mrpk` in a single `spawn_blocking` pass via `256 KiB` buffers, verifying `Sha256(payload) == needle.sha256` (using a `seen` dedup set so a damaged duplicate is logged & dropped *without* marking `seen`, allowing a healthy copy in a later pack to survive, preserving Go `megarest`'s resilience), calling `advise_dontneed_range` on `src_file`, writing trailing TOC + footer, and calling `fdatasync`. (If live entries total `0`, drop empty temp pack and submit `DropEmptySealedPacks`.)
4. **Atomic commit phase (`CompactSwap` inside `CommitActor`):**
   - Atomically `rename(tmp/compact-{new_vol_id:016x}.mrpk, packs/pack-{new_vol_id:016x}.mrpk)` + `sync_dir`.
   - Check every copied entry against current `blobs` in **one** `lookup_batch_state` read txn:
     - If still live at `(old_vol_id, old_offset)`: remap `blobs[key]` → `(new_vol_id, new_offset, payload_len, seq)`.
     - If deleted *while* the copy phase was running: append a tombstone for `(new_vol_id, new_offset)` to `deletes.log` (`fdatasync`) and increment dead bytes on the new pack so a future crash rebuild cannot resurrect it!
   - Commit `redb` (`Durability::Immediate`).
   - Acquire `io_lock.blocking_write()`, evict `FdCache` and `S3FifoCache` entries for old `vol_id`(s), `unlink` old `packs/pack-*.mrpk`, release `io_lock`, then `sync_dir`.

*(Similarly, `verify_with_corrupt_ids` opens/pins packs per `vol_id` under short `io_lock.read()` guards, verifies needles outside `io_lock`, calls `advise_dontneed_range`, and performs a second-pass `index.get_blob` check if concurrent compaction moved or deleted a blob mid-verify. Optional background compactor runs bounded by `MEGAREST_BG_COMPACT_CONCURRENCY = 1`, recording `megarest_compaction_reclaimed_bytes_total`, waking periodically to scan sealed packs where `reclaimable_bytes >= min_reclaimable` and `reclaimable_bytes / apparent_bytes >= dead_ratio`, cancelling cleanly on shutdown or `DELETE /backup/{group}/{repo}/`.)*

---

## 7. `MultiRepo` Lifecycle & S3 Backend (`object_store`)

### 7.1 `MultiRepo` Lifecycle, Singleflight Free-Space & Cancellation

- **Uncontended open fast path & RAII `RepoGuard`:** `MultiRepo.inner` uses `parking_lot::RwLock` (never held across `.await`), so hits on already-open repositories take an uncontended read lock and acquire a lightweight `RepoGuard` (`entry: Arc<RepoEntry>`) without touching global stats maps or waiting behind cold repo opens.
- **Bounded idle & LRU eviction:** Repositories with `active_refs == 0` and `!compaction_in_progress` idle past `MEGAREST_REPO_IDLE_TIMEOUT` (`60s`) — or oldest idle repos when open count exceeds `MEGAREST_MAX_OPEN_REPOS` (`256`) — flush `index.redb` (`Durability::Immediate`) and close cleanly. Open requests wait via `Notify` if an open or close for the same key is in flight.
- **`flock`-safe async stats warming (`warm_local_stats`):** Discovers local repository directories off-runtime via `list_local_repos_in_groups`, coordinates each warmup probe through `pending_open` + `OpenSlotGuard` so `warm_local_stats` never collides with concurrent `open_repo` on `redb` `flock`, and closes temporary `RedbIndex` handles cleanly (`close_without_flush`).
- **Quota & singleflight free-space cache:** `group_logical_bytes_local` sums open and cached local repo stats without cloning the server-wide repository map. `StorageManager::refresh_free_bytes_async` singleflights `bcachefs`/filesystem `statvfs` probes behind `fs_free_refresh_lock`, while local HTTP `POST` handlers call `note_local_bytes_written` to decrement the 1s TTL free-space estimate instead of expiring it per blob.
- **Clean shutdown cancellation (`CancellationToken`):** Unlike Go `megarest`'s `context.Background()` bug, `MultiRepo` receives the server's root `CancellationToken`, propagating cancellation to all background S3/local stats warmers, active compactions, verifications, and idle sweepers, then drains Stage A `WriteLanePool` and joins `CommitActor` (`Durability::Immediate`) before `server` sends `STOPPING=1` completion.
- **Soft-delete serialization:** `MultiRepo::delete_repo` checks `active_refs == 0` and `!compaction_in_progress` atomically under `inner.write()` (returning `409 Conflict` if busy), marks `closing`, closes the repo, invalidates `FdCache`/`S3FifoCache`, and atomically renames `{group}/{repo}` → `{group}/.trash-{repo}-{unixnano}`.

### 7.2 Per-Group S3 Backend (`object_store`)

Each S3-configured group constructs an `Arc<AmazonS3>` via `object_store::aws::AmazonS3Builder` (sharing a tuned `reqwest` connection pool / TLS config per `config.toml` reload):

- **Operations mapping:**
  - `HEAD` → `store.head(&path)` (`Error::NotFound` → `404`).
  - `GET` / `Range` → `store.get_opts(&path, GetOptions { range, .. })` streaming `Bytes` chunks directly to `hyper` (`Content-Type: application/octet-stream`), with `S3FifoCache` caching `<= 256 KiB` metadata/range slices.
  - `POST` → Stream `<= stage_mem_limit` in RAM (or `> stage_mem_limit` via `store.put_multipart(&path)` streaming `8 MiB` parts while updating `Sha256`): **only call `upload.complete()` if `Sha256 == id`** (else `upload.abort().await` and return `400 Bad Request`). For non-`config` objects, pass `PutMode::Create` (`If-None-Match: *`) where supported (`Error::AlreadyExists` → `403 Forbidden`).
  - `LIST v1/v2` → `store.list(Some(&prefix))` mapping `ObjectMeta { location, size }` and **immediately aborting with `500`/`502` on any stream `Err`** (never returning truncated `200 OK`).
  - `DELETE` → `store.delete(&path)` (`Error::NotFound` → `404`).
- **Locks:** Stored natively in S3 at `s3://{bucket}/{prefix}/{repo}/locks/{64hex}` using `PutMode::Create` (`If-None-Match: *`) and bypassing `S3FifoCache`, so stateless multi-frontend S3 deployments require zero local disk state (replaced the legacy `.s3-locks.redb` store in Phase 7).
- **Async Stats Warming:** Startup and reload spawn bounded-concurrency (`4`) S3 prefix scanners under the server's `CancellationToken` to populate cached `RepoStats` (`logical_bytes`, `snapshot_count`, `disk_bytes == logical_bytes`, `garbage_bytes == 0`), updated incrementally on live traffic and rescanned when stale (`> 1h`).

---

## 8. Telemetry, Dependencies, Module Layout & Implementation Plan

### 8.1 Prometheus Metrics (`GET /metrics`)

Metrics are registered via `metrics` + `metrics-exporter-prometheus`. `/metrics` reads atomic counters and cached `RepoStats` in memory (zero S3 calls, zero blocking disk walks):

- **HTTP & Auth:** `megarest_http_requests_total{method,status,group}`, `megarest_http_request_duration_seconds{method,status,group,repo}` (populated post-auth only!), `megarest_http_bytes_total{dir="in|out",group}`, `megarest_http_in_flight_requests`, `megarest_http_in_flight_sse_streams`, `megarest_auth_cache_total{result="hit|miss|invalidated"}`, `megarest_ui_logins_total{result}`.
- **Per-Repo Gauges (`group`, `repo`):** `megarest_repo_disk_bytes` (`allocated_bytes`), `megarest_repo_apparent_bytes`, `megarest_repo_logical_bytes`, `megarest_repo_reclaimable_bytes`, `megarest_repo_snapshot_count`, `megarest_repo_deletes_since_compaction`, `megarest_repo_last_modified_seconds`, `megarest_repo_last_compaction_seconds`, `megarest_repo_compaction_running`.
- **Engine, Storage & Cache:** `megarest_writer_batch_size`, `megarest_writer_fdatasync_duration_seconds`, `megarest_compaction_reclaimed_bytes_total`, `megarest_punch_hole_reclaimed_bytes_total`, `megarest_reindex_total{trigger}`, `megarest_cache_requests_total{tier="small|main|miss"}`, `megarest_cache_bytes{queue}`, `megarest_localfs_fd_cache_requests_total{result}`, `megarest_localfs_fd_cache_evictions_total`, `megarest_s3_ops_total{op,status}`.

### 8.2 Dependencies (`Cargo.toml` Delta from `crabfiler`)

- **Core HTTP / TLS / Async:** `tokio` (`1`, `full` or minimal server features), `hyper` (`1`), `hyper-util` (`0.1`), `http` (`1`), `http-body` (`1`), `http-body-util` (`0.1`), `httpdate` (`1`), `tower-service` (`0.3`), `rustls` (`0.23`, `ring`), `tokio-rustls` (`0.26`), `rustls-pemfile` (`2`), `rustls-pki-types` (`1`), `rustls-native-certs` (`0.8`), `reqwest` (`0.12`, `rustls-tls`, for `megarest copy` HTTP client).
- **Storage, Crypto & Integrity:** `redb` (`2`), `object_store` (`0.11`/`0.12`, `aws` feature), `sha2` (`0.10`), `hmac` (`0.12`), `crc32fast` (`1`), `bcrypt` (`0.17`), `arc-swap` (`1`), `bytes` (`1`), `parking_lot` (`0.12`), `tokio-util` (`0.7`, `CancellationToken`), `futures` (`0.3`), `uuid` (`1`, v4 for `tmp/up-*`).
- **Systemd, Metrics, UI & CLI:** `sd-notify` (`0.4`), `socket2` (`0.6`), `libc` (`0.2`), `metrics` (`0.24`), `metrics-exporter-prometheus` (`0.16`), `tracing` (`0.1`), `tracing-subscriber` (`0.3`), `askama` (`0.14`), `clap` (`4`, `derive`, `env`), `serde` (`1`), `serde_json` (`1`), `toml` (`0.8`), `base64` (`0.22`), `hex` (`0.4`), `rand` (`0.9`), `thiserror` (`2`), `anyhow` (`1`), `percent-encoding` (`2`), `url` (`2`), `indicatif` (`0.17`, progress bars in `megarest copy`).
- **Omitted vs. `crabfiler`:** `zstd-safe` (and native `libzstd-devel`), `blake3`, `quinn`, `h3`, `h3-quinn`, `ed25519-dalek`, `imbl`, `compact_str`, `smallvec`, `opentelemetry*`, `tracing-opentelemetry`. Zero C/C++ build dependencies.

### 8.3 Proposed Module Tree (`megarest-rs/`)

```text
megarest-rs/
├── Cargo.toml
├── SPEC.md
├── DESIGN.md
├── megarest.spec
├── megarest.sysconfig
├── megarest.sysusers
├── systemd/
│   ├── megarest.service              # Type=notify-reload, WatchdogSec=60s, ProtectSystem=strict
│   ├── megarest.socket               # /run/megarest/server.sock
│   ├── megarest-ui.socket            # /run/megarest/ui.sock (FileDescriptorName=ui)
│   └── megarest-tcp@.socket          # TCP listener template
├── static/
│   ├── app.css, app.js
│   └── vendor/                       # bootstrap.min.css, bootstrap.bundle.min.js, htmx.min.js
├── templates/                        # askama flat HTML templates (5 tabs + layout + login)
└── src/
    ├── lib.rs
    ├── main.rs                       # clap CLI dispatch, systemd socket activation, sd_notify, SIGHUP/shutdown
    ├── config.rs                     # MEGAREST_* env/file loader, RedactedConfigSummary, parse_bytes/duration, IpNet
    ├── auth/
    │   ├── mod.rs                    # snake_case config.toml loader, [default] inheritance, verified credential cache
    │   └── migrate.rs                # Go PascalCase -> snake_case `migrate-config` + SHA-1 flagging
    ├── cli/
    │   ├── mod.rs
    │   ├── hash.rs                   # `megarest hash` (termios hidden prompt + stdin)
    │   ├── cfgtool.rs                # `megarest config` CRUD with mode/owner-preserving atomic Save
    │   └── copy.rs                   # Parallel diff-based `megarest copy`
    ├── reload.rs                     # Unified Reloader (config.toml, ui-users.toml, TLS certs, 64-entry history)
    ├── x509.rs                       # Zero-dep DER leaf certificate parser
    ├── cache/
    │   └── s3fifo.rs                 # Sharded S3FifoCache (metadata + <= 256KiB ranges)
    ├── storage/
    │   ├── mod.rs                    # Common traits, ObjectKind, ObjectRepo, ObjectId, RepoStats
    │   ├── fd_cache.rs               # 16-shard CLOCK FdCache + get_cached, pwrite_all_at, copy_file_range, fadvise, statvfs
    │   ├── pack_format.rs            # MRPK0001 / MRND / MRTOC001 / MRPKEND1 / MRDEL001 / MRDL codecs
    │   ├── redb_index.rs             # Disposable index.redb wrapper, multi-unsealed catch-up, lookup_batch_state, full reindex
    │   ├── local_repo.rs             # Staging, Stage A WriteLanePool + Stage B CommitActor, ActiveVolPins + async Range streaming, post-commit punch_hole, non-blocking compact, verify
    │   ├── s3_repo.rs                # object_store S3Backend (streaming Range, multipart SHA-256, native S3 locks)
    │   ├── multi_repo.rs             # RwLock-backed coalesced open, RAII RepoGuard, flock-safe warm_local_stats, singleflight free-space, idle/LRU eviction, trash & auto-purge
    │   └── verify.rs                 # Shared SHA-256 verification + offline verify/reindex entrypoints
    ├── http/
    │   ├── mod.rs                    # DynamicCertResolver, TLS ALPN, HTTP/1.1 + h2/h2c + Unix listeners
    │   ├── handlers.rs               # Raw-URI restic v1/v2 router, /healthz, /metrics, UI handoff
    │   ├── ranges.rs                 # parse_single_byte_range (bytes=start-end / start- / -N)
    │   └── telemetry.rs              # ListenerPolicy, PeerInfo, HttpTelemetry (512/256/256 rings) + Prometheus
    └── ui/
        ├── mod.rs
        ├── assets.rs, auth.rs, csrf.rs, flash.rs, limiter.rs, proxy.rs, sse.rs, users.rs
        └── handlers.rs               # 5-tab UI (Status, Groups/Repos/Packs, Trash, Requests, Tools) + ?format=json
```

### 8.4 Phased Implementation Plan

- **Phase 1 — Formats, Config & Auth Core:**
  - `config.rs` (`MEGAREST_*`, `parse_bytes` up to `TiB`, `IpNet`), `auth/mod.rs` (`config.toml` `snake_case`, `[default]` inheritance, bcrypt validation, `auth_gen` credential cache), `pack_format.rs` (`.mrpk` + `deletes.log` codecs), and unit/proptest fuzzing on binary encoding & corrupt tails.
- **Phase 2 — Disposable Local Storage Engine & `MultiRepo`:**
  - `fd_cache.rs`, `redb_index.rs`, `local_repo.rs` (`writer_actor` group-commit, streaming staging, `pread` Range, watermark catch-up, full TOC reindex, `O(1)` dead-pack unlink, opt-in `FALLOC_FL_PUNCH_HOLE`, non-blocking incremental compaction, `verify`), `multi_repo.rs` (RAII `RepoGuard`, coalesced opens, idle/LRU eviction, `.trash-*`/`.purging-*`).
  - Intensive crash-simulation, 16 GiB offset boundary (`> 4 GiB` sparse seek tests), concurrent compact + delete, and corruption-recovery tests.
- **Phase 3 — S3 Backend (`object_store`) & `S3FifoCache`:**
  - `s3_repo.rs` (streaming `get_range`, multipart SHA-256 upload, strict list error handling, bounded background stats warming; locks initially in `.s3-locks.redb`, replaced with S3-native `{prefix}/{repo}/locks/{64hex}` in Phase 7), `has_local_repos` safety guard, `s3fifo.rs` integration, and MinIO/mock `InMemory` integration tests.
- **Phase 4 — HTTP Server, Restic Wire Protocol & Daemon Lifecycle:**
  - Port `crabfiler` `http/mod.rs`, `ranges.rs`, `telemetry.rs`, `reload.rs`, `x509.rs`, `systemd` socket activation & `sd_notify`.
  - Implement `/backup/{group}/{repo}/{path...}`, `/healthz`, `/metrics`, plus comprehensive HTTP integration tests covering v1/v2 `[]`, `Range` + suffix ranges, `HEAD /config`, missing lock `404`, chunked HTTP/2 uploads, `can_delete`/`can_delete_repo`, and auth cache invalidation.
- **Phase 5 — Embedded 5-Tab Admin Web UI:**
  - Port `crabfiler` `src/ui/` plumbing + vendored assets; build the 5 tabs + SSE compact/verify progress + typed-confirmation reindex/delete/purge + `?format=json` + UI security/CSRF/proxy/session tests.
- **Phase 6 — CLI Tools & RPM Packaging:**
  - `hash`, `migrate-config`, `config` (mode/owner-preserving save), parallel diff-based `copy`, offline `reindex`/`verify`, `megarest.spec`, systemd units, and end-to-end `restic` / `rustic` smoke tests (`init`, `backup`, `restore`, `check`, `prune`).
