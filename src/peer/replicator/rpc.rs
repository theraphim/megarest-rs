//! Server-side `megarest-peer-v2` RPC dispatch (`PeerRpcHandler`) with strict
//! remote→local group translation and role authorization matrix enforcement.

use std::collections::HashMap;
use std::sync::Weak;
use std::sync::atomic::Ordering;
use std::time::Instant;

use crate::auth::{EffectiveBackend, GroupLocalRole};
use crate::config_store::ConfigTarget;
use crate::hash::sha256_bytes;
use crate::storage::redb_index::SeqEntryOp;
use crate::storage::{
    ObjectId, ObjectKind, ObjectRepo, StorageError, parse_hex_sha256, validate_repo_or_group_name,
};
use crate::telemetry;

use super::super::config::PeerGroupRole;
use super::super::transport::{PeerRpcHandler, PeerTargetMeta, RpcBoxFuture};
use super::super::wire::{
    AbortMutationRequest, AbortMutationResponse, BasicErrorResponse, CommitMutationRequest,
    CommitMutationResponse, ConfigPushRequest, ConfigPushResponse, FetchBlobRequest,
    FetchBlobResponseHeader, ListKindHashesRequest, ListKindHashesResponse, ListReposRequest,
    ListReposResponse, ListSeqSinceRequest, ListSeqSinceResponse, PeerLockDeleteRequest,
    PeerLockDeleteResponse, PeerLockGetRequest, PeerLockGetResponseHeader, PeerLockListRequest,
    PeerLockListResponse, PeerLockPutRequest, PeerLockPutResponse, PeerOp,
    PrepareMutationRequest, PrepareMutationResponse, PrepareMutationStatus, QueryTxRequest,
    QueryTxResponse, RepoHeadInfo, SeqNotifyAck, SeqNotifyMessage, WireBlobHash, WireError,
    WireSeqEntry, WireSeqOp, WireSoftDeletedRepo, stream_copy_with_sha256, write_frame_header,
};
use super::{
    InFlightGuard, PeerReplicationEngine, add_us, parse_wire_object_id, race_cancel,
};

struct AuthorizedGroup {
    local_group: String,
    peer_role: PeerGroupRole,
    local_role: GroupLocalRole,
    pack_target_size: u64,
}

impl PeerReplicationEngine {
    /// Centralized group translation and role authorization gate for every inbound RPC.
    fn authorize_group_rpc(
        &self,
        peer_name: &str,
        remote_group: &str,
        allowed_roles: &[PeerGroupRole],
        require_local_active: bool,
    ) -> Result<AuthorizedGroup, (&'static str, String)> {
        let local_group = {
            let peers_guard = self.peers_config.load();
            let Some(peers_cfg) = (**peers_guard).as_ref() else {
                return Err(("forbidden_group", "peers config not loaded".to_string()));
            };
            peers_cfg
                .translate_remote_to_local(peer_name, remote_group)
                .map(str::to_owned)
        }
        .ok_or_else(|| {
            (
                "forbidden_group",
                format!("group {remote_group:?} is not mapped/authorized for peer {peer_name:?}"),
            )
        })?;

        let auth_snap = self.auth.snapshot();
        let Some(g) = auth_snap.groups.get(&local_group) else {
            return Err((
                "forbidden_group",
                format!("group {local_group:?} not found on this node"),
            ));
        };
        if !g.is_hosted() {
            return Err((
                "forbidden_group",
                format!("group {local_group:?} is not hosted on this node"),
            ));
        }
        let pack_target_size = match g.backend {
            EffectiveBackend::Local { pack_target_size } => pack_target_size,
            EffectiveBackend::S3(_) | EffectiveBackend::NotHosted { .. } => {
                return Err((
                    "forbidden_group",
                    format!("group {local_group:?} is not a local replicated group"),
                ));
            }
        };
        let Some(assign) = g.peer_assignments.iter().find(|a| a.peer_name == peer_name) else {
            return Err((
                "forbidden_group",
                format!("peer {peer_name:?} is not assigned to group {local_group:?}"),
            ));
        };
        if assign.remote_group != remote_group {
            return Err((
                "forbidden_group",
                format!("group {remote_group:?} does not match mapping for {local_group:?}"),
            ));
        }
        if !allowed_roles.contains(&assign.role) {
            return Err((
                "forbidden_role",
                format!(
                    "peer {peer_name:?} role {} is not permitted for this operation on {local_group:?}",
                    assign.role
                ),
            ));
        }
        if require_local_active && g.local_role != GroupLocalRole::Active {
            return Err((
                "forbidden_role",
                format!(
                    "local group {local_group:?} role {} does not accept active mutations",
                    g.local_role
                ),
            ));
        }

        Ok(AuthorizedGroup {
            local_group,
            peer_role: assign.role,
            local_role: g.local_role,
            pack_target_size,
        })
    }

    async fn handle_list_repos(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: ListReposRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::ListRepos,
                    &ListReposResponse {
                        ok: false,
                        error: Some(format!("bad ListRepos request: {e}")),
                        repos: Vec::new(),
                        soft_deleted_repos: Vec::new(),
                        soft_deletes_truncated: false,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let allowed = [PeerGroupRole::Active, PeerGroupRole::PassiveTarget];
        let mut authorized: Vec<(String, String, u64)> = Vec::new();
        let mut local_to_remote: HashMap<String, String> = HashMap::new();

        if req.groups.is_empty() {
            let auth_snap = self.auth.snapshot();
            for g in auth_snap.groups.values() {
                if !g.is_hosted() {
                    continue;
                }
                let EffectiveBackend::Local { pack_target_size } = g.backend else {
                    continue;
                };
                if let Some(assign) = g.peer_assignments.iter().find(|a| a.peer_name == peer_name)
                    && allowed.contains(&assign.role)
                    && !self.is_group_fenced_for_peer(&g.name, peer_name)
                {
                    let rg = self
                        .remote_group_for(peer_name, &g.name)
                        .unwrap_or_else(|| assign.remote_group.clone());
                    local_to_remote.insert(g.name.clone(), rg.clone());
                    authorized.push((g.name.clone(), rg, pack_target_size));
                }
            }
        } else {
            // Explicit group queries are used by targeted rebootstrap; allow read-only
            // listing even if the requesting peer is fenced from mutations/incremental sync.
            for rg in req.groups {
                if let Ok(ag) = self.authorize_group_rpc(peer_name, &rg, &allowed, false) {
                    local_to_remote.insert(ag.local_group.clone(), rg.clone());
                    authorized.push((ag.local_group, rg, ag.pack_target_size));
                }
            }
        }

        let local_groups: Vec<String> = authorized.iter().map(|(l, _, _)| l.clone()).collect();
        let pack_by_local: HashMap<String, u64> = authorized
            .iter()
            .map(|(l, _, p)| (l.clone(), *p))
            .collect();

        let repos = if local_groups.is_empty() {
            Vec::new()
        } else {
            match self
                .storage
                .local()
                .list_local_repos_in_groups(&local_groups)
                .await
            {
                Ok(list) => list,
                Err(e) => {
                    let _ = write_frame_header(
                        &mut send,
                        PeerOp::ListRepos,
                        &ListReposResponse {
                            ok: false,
                            error: Some(e.to_string()),
                            repos: Vec::new(),
                            soft_deleted_repos: Vec::new(),
                            soft_deletes_truncated: false,
                        },
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
            }
        };

        let mut infos = Vec::with_capacity(repos.len());
        for rk in repos {
            let Some(&pack_target_size) = pack_by_local.get(&rk.group) else {
                continue;
            };
            let Some(remote_group) = local_to_remote.get(&rk.group) else {
                continue;
            };
            let Ok(guard) = self.storage.local().open_repo(&rk, pack_target_size).await else {
                continue;
            };
            let max_seq = guard.max_seq().unwrap_or(0);
            let has_config = guard.head_blob(&ObjectId::config()).is_ok();
            let logical_bytes = guard.stats_snapshot().logical_bytes;
            infos.push(RepoHeadInfo {
                group: remote_group.clone(),
                repo: rk.repo,
                max_local_seq: max_seq,
                has_config,
                logical_bytes,
            });
        }

        let mut soft_deleted_repos = Vec::new();
        let mut soft_deletes_truncated = false;
        for (local_group, remote_group, _) in &authorized {
            let epoch_state = self.group_epoch_state(local_group);
            if epoch_state.oldest_retained_soft_delete_unix > 0 {
                soft_deletes_truncated = true;
            }
            if let Ok(list) = self.peer_state.list_soft_deleted_repos(local_group) {
                for sd in list {
                    soft_deleted_repos.push(WireSoftDeletedRepo {
                        group: remote_group.clone(),
                        repo: sd.repo,
                        deleted_unix: sd.deleted_unix,
                        group_epoch: sd.group_epoch,
                        origin_node: sd.origin_node,
                    });
                }
            }
        }

        let _ = write_frame_header(
            &mut send,
            PeerOp::ListRepos,
            &ListReposResponse {
                ok: true,
                error: None,
                repos: infos,
                soft_deleted_repos,
                soft_deletes_truncated,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_list_seq_since(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: ListSeqSinceRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_list_seq_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        if let Err(e) = validate_repo_or_group_name(&req.repo) {
            let _ = send_list_seq_err(&mut send, "invalid_input", e).await;
            return;
        }
        let ag = match self.authorize_group_rpc(
            peer_name,
            &req.group,
            &[PeerGroupRole::Active, PeerGroupRole::PassiveTarget],
            false,
        ) {
            Ok(ag) => ag,
            Err((code, msg)) => {
                let _ = send_list_seq_err(&mut send, code, msg).await;
                return;
            }
        };
        // Allow read-only ListSeqSince for fenced peers so targeted rebootstrap's
        // Data+Keys -> Index consistent-prefix barrier succeeds while mutations,
        // locks, notifications, and empty-group discovery remain blocked.
        let is_fenced = self.is_group_fenced_for_peer(&ag.local_group, peer_name);
        let repo_key = ObjectRepo {
            group: ag.local_group,
            repo: req.repo,
        };
        if !is_fenced {
            self.record_peer_ack(peer_name, peer_node_id, &repo_key, req.after_seq);
        }

        let guard = match self
            .storage
            .local()
            .open_repo(&repo_key, ag.pack_target_size)
            .await
        {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_list_seq_err(&mut send, "repo_not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_list_seq_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        let limit = req.limit.clamp(1, 2000);
        let (peer_max_seq, min_retained_delete_seq, entries, has_more) =
            match guard.list_seq_since_for_peer(Some(peer_node_id), req.after_seq, limit) {
                Ok(v) => v,
                Err(e) => {
                    let _ = send_list_seq_err(&mut send, "storage_error", e.to_string()).await;
                    return;
                }
            };

        let tombstones_truncated = req.after_seq > 0 && req.after_seq < min_retained_delete_seq;
        let wire_entries: Vec<WireSeqEntry> = entries
            .into_iter()
            .map(|e| WireSeqEntry {
                seq: e.seq,
                op: match e.op {
                    SeqEntryOp::Put => WireSeqOp::Put,
                    SeqEntryOp::Delete => WireSeqOp::Delete,
                },
                kind: e.kind as u8,
                sha256_hex: e.sha256.map(hex::encode),
                payload_len: e.payload_len,
            })
            .collect();

        let _ = write_frame_header(
            &mut send,
            PeerOp::ListSeqSince,
            &ListSeqSinceResponse {
                ok: true,
                code: None,
                error: None,
                peer_max_local_seq: peer_max_seq,
                has_more,
                tombstones_truncated,
                entries: wire_entries,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_list_kind_hashes(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: ListKindHashesRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_list_hashes_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        if let Err(e) = validate_repo_or_group_name(&req.repo) {
            let _ = send_list_hashes_err(&mut send, "invalid_input", e).await;
            return;
        }
        let ag = match self.authorize_group_rpc(
            peer_name,
            &req.group,
            &[PeerGroupRole::Active, PeerGroupRole::PassiveTarget],
            false,
        ) {
            Ok(ag) => ag,
            Err((code, msg)) => {
                let _ = send_list_hashes_err(&mut send, code, msg).await;
                return;
            }
        };
        // Allow read-only full-set hash listing for fenced peers executing targeted rebootstrap;
        // incremental sync (`ListSeqSince`), locks, notifications, and 2PC remain blocked.
        let Some(kind) = ObjectKind::from_u8(req.kind) else {
            let _ = send_list_hashes_err(&mut send, "invalid_input", "unknown object kind".into())
                .await;
            return;
        };
        if kind == ObjectKind::Locks {
            let _ = send_list_hashes_err(
                &mut send,
                "invalid_input",
                "locks use PeerLockList".into(),
            )
            .await;
            return;
        }
        let repo_key = ObjectRepo {
            group: ag.local_group,
            repo: req.repo,
        };
        let guard = match self
            .storage
            .local()
            .open_repo(&repo_key, ag.pack_target_size)
            .await
        {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_list_hashes_err(&mut send, "repo_not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_list_hashes_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        let limit = req.limit.clamp(1, 2000);
        let (_, list, has_more) =
            match guard.list_kind_hashes(kind, req.after_hex.as_deref(), limit) {
                Ok(v) => v,
                Err(e) => {
                    let _ = send_list_hashes_err(&mut send, "storage_error", e.to_string()).await;
                    return;
                }
            };
        let peer_max_seq = guard.max_seq().unwrap_or(0);
        let entries = list
            .into_iter()
            .map(|(sha256_hex, payload_len)| WireBlobHash {
                sha256_hex,
                payload_len,
            })
            .collect();

        let _ = write_frame_header(
            &mut send,
            PeerOp::ListKindHashes,
            &ListKindHashesResponse {
                ok: true,
                code: None,
                error: None,
                peer_max_local_seq: peer_max_seq,
                has_more,
                entries,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_fetch_blob(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        if self.cancel.is_cancelled() {
            let _ = send.reset(1u32.into());
            return;
        }
        let req: FetchBlobRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_fetch_err(&mut send, "invalid_input", e.to_string()).await;
                return;
            }
        };
        if let Err(e) = validate_repo_or_group_name(&req.repo) {
            let _ = send_fetch_err(&mut send, "invalid_input", e).await;
            return;
        }
        let ag = match self.authorize_group_rpc(
            peer_name,
            &req.group,
            &[PeerGroupRole::Active, PeerGroupRole::PassiveTarget],
            false,
        ) {
            Ok(ag) => ag,
            Err((code, msg)) => {
                let _ = send_fetch_err(&mut send, code, msg).await;
                return;
            }
        };
        // Allow read-only blob fetches for fenced peers executing targeted rebootstrap;
        // incremental sync (`ListSeqSince`), locks, notifications, and 2PC remain blocked.
        let obj_id = match parse_wire_object_id(req.kind, req.sha256_hex.as_deref()) {
            Ok(id) if id.kind != ObjectKind::Locks => id,
            Ok(_) => {
                let _ = send_fetch_err(&mut send, "invalid_input", "locks use PeerLockGet".into())
                    .await;
                return;
            }
            Err(msg) => {
                let _ = send_fetch_err(&mut send, "invalid_input", msg).await;
                return;
            }
        };

        let repo_key = ObjectRepo {
            group: ag.local_group,
            repo: req.repo,
        };
        let pipeline = self.pipeline_for_peer(peer_name);
        let bw = self.bucket_for_peer(peer_name);
        let _in_flight = InFlightGuard::enter(&pipeline.out_in_flight);

        let t_open = Instant::now();
        let guard = self
            .storage
            .local()
            .open_repo(&repo_key, ag.pack_target_size)
            .await;
        add_us(&pipeline.out_open_index_us, t_open.elapsed());
        let guard = match guard {
            Ok(g) => g,
            Err(StorageError::NotFound(m)) => {
                let _ = send_fetch_err(&mut send, "repo_not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_fetch_err(&mut send, "storage_error", e.to_string()).await;
                return;
            }
        };

        if obj_id.kind == ObjectKind::Config {
            let t_read = Instant::now();
            let size = match guard.head_blob(&obj_id) {
                Ok(s) => s,
                Err(StorageError::NotFound(m)) => {
                    let _ = send_fetch_err(&mut send, "not_found", m).await;
                    return;
                }
                Err(e) => {
                    let _ = send_fetch_err(&mut send, "storage_error", e.to_string()).await;
                    return;
                }
            };
            let bytes = match guard.read_blob_range(&obj_id, 0, size).await {
                Ok(b) => b,
                Err(StorageError::NotFound(m)) => {
                    let _ = send_fetch_err(&mut send, "not_found", m).await;
                    return;
                }
                Err(e) => {
                    let _ = send_fetch_err(&mut send, "corrupt", e.to_string()).await;
                    return;
                }
            };
            add_us(&pipeline.out_disk_read_us, t_read.elapsed());
            let sha = sha256_bytes(&bytes);
            let payload_len = bytes.len() as u64;
            let t_write = Instant::now();
            let wrote_ok = write_frame_header(
                &mut send,
                PeerOp::FetchBlob,
                &FetchBlobResponseHeader {
                    ok: true,
                    code: None,
                    error: None,
                    payload_len,
                    sha256_hex: Some(hex::encode(sha)),
                },
            )
            .await
            .is_ok()
                && matches!(
                    race_cancel(&self.cancel, send.write_chunk(bytes)).await,
                    Ok(Ok(()))
                );
            add_us(&pipeline.out_quic_write_us, t_write.elapsed());
            if wrote_ok {
                pipeline.out_chunks.fetch_add(1, Ordering::Relaxed);
                let t_fin = Instant::now();
                let fin_ok = send.finish().is_ok();
                add_us(&pipeline.out_finish_us, t_fin.elapsed());
                if fin_ok {
                    pipeline.out_blobs.fetch_add(1, Ordering::Relaxed);
                    pipeline.out_bytes.fetch_add(payload_len, Ordering::Relaxed);
                    telemetry::record_peer_replicated(peer_name, "out", 1, payload_len);
                } else {
                    let _ = send.reset(1u32.into());
                }
            } else {
                let _ = send.reset(1u32.into());
                let _ = send.finish();
            }
            return;
        }

        let t_read = Instant::now();
        let stream_res = guard.stream_blob_uncached(&obj_id).await;
        add_us(&pipeline.out_disk_read_us, t_read.elapsed());
        let (payload_len, first_chunk, rx_opt) = match stream_res {
            Ok(v) => v,
            Err(StorageError::NotFound(m)) => {
                let _ = send_fetch_err(&mut send, "not_found", m).await;
                return;
            }
            Err(e) => {
                let _ = send_fetch_err(&mut send, "corrupt", e.to_string()).await;
                return;
            }
        };

        let t_write_hdr = Instant::now();
        let hdr_res = write_frame_header(
            &mut send,
            PeerOp::FetchBlob,
            &FetchBlobResponseHeader {
                ok: true,
                code: None,
                error: None,
                payload_len,
                sha256_hex: obj_id.id.map(hex::encode),
            },
        )
        .await;
        add_us(&pipeline.out_quic_write_us, t_write_hdr.elapsed());
        if hdr_res.is_err() {
            return;
        }

        if !first_chunk.is_empty() {
            if !bw.acquire(first_chunk.len() as u64, &self.cancel).await {
                let _ = send.reset(1u32.into());
                return;
            }
            let t_w = Instant::now();
            let write_res = race_cancel(&self.cancel, send.write_chunk(first_chunk)).await;
            add_us(&pipeline.out_quic_write_us, t_w.elapsed());
            if matches!(write_res, Ok(Ok(()))) {
                pipeline.out_chunks.fetch_add(1, Ordering::Relaxed);
            } else {
                let _ = send.reset(1u32.into());
                return;
            }
        }

        if let Some(mut rx) = rx_opt {
            loop {
                let t_rx = Instant::now();
                let chunk_opt = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => {
                        let _ = send.reset(1u32.into());
                        return;
                    }
                    res = rx.recv() => res,
                };
                add_us(&pipeline.out_disk_read_us, t_rx.elapsed());
                let Some(chunk_res) = chunk_opt else {
                    break;
                };
                let Ok(chunk) = chunk_res else {
                    let _ = send.reset(1u32.into());
                    return;
                };
                if !bw.acquire(chunk.len() as u64, &self.cancel).await {
                    let _ = send.reset(1u32.into());
                    return;
                }
                let t_w = Instant::now();
                let write_res = race_cancel(&self.cancel, send.write_chunk(chunk)).await;
                add_us(&pipeline.out_quic_write_us, t_w.elapsed());
                if matches!(write_res, Ok(Ok(()))) {
                    pipeline.out_chunks.fetch_add(1, Ordering::Relaxed);
                } else {
                    let _ = send.reset(1u32.into());
                    return;
                }
            }
        }

        let t_fin = Instant::now();
        let fin_ok = send.finish().is_ok();
        add_us(&pipeline.out_finish_us, t_fin.elapsed());
        if fin_ok {
            pipeline.out_blobs.fetch_add(1, Ordering::Relaxed);
            pipeline.out_bytes.fetch_add(payload_len, Ordering::Relaxed);
            telemetry::record_peer_replicated(peer_name, "out", 1, payload_len);
        } else {
            let _ = send.reset(1u32.into());
        }
    }

    async fn handle_seq_notify(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: SeqNotifyMessage = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(_) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::SeqNotify,
                    &SeqNotifyAck {
                        ok: false,
                        peer_pulled_seq: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        if validate_repo_or_group_name(&req.repo).is_err() {
            let _ = write_frame_header(
                &mut send,
                PeerOp::SeqNotify,
                &SeqNotifyAck {
                    ok: false,
                    peer_pulled_seq: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        let Ok(ag) = self.authorize_group_rpc(
            peer_name,
            &req.group,
            &[
                PeerGroupRole::Active,
                PeerGroupRole::PassiveTarget,
                PeerGroupRole::PassiveSource,
            ],
            false,
        ) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::SeqNotify,
                &SeqNotifyAck {
                    ok: false,
                    peer_pulled_seq: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let rk = ObjectRepo {
            group: ag.local_group.clone(),
            repo: req.repo,
        };
        if let Some(acked) = req.ack_peer_pulled_seq {
            self.record_peer_ack(peer_name, peer_node_id, &rk, acked);
        }

        let cur_pulled = self
            .peer_state
            .get_cursor_for_peer(peer_node_id, &rk.group, &rk.repo)
            .ok()
            .flatten()
            .map(|c| c.peer_pulled_seq)
            .unwrap_or(0);

        // PassiveTarget peers are pull-only consumers; treat SeqNotify from them as ack-only.
        if matches!(
            ag.peer_role,
            PeerGroupRole::Active | PeerGroupRole::PassiveSource
        ) && !self.is_group_fenced_for_peer(&ag.local_group, peer_name)
        {
            self.update_repo_metric(peer_name, peer_node_id, &rk, |m| {
                m.peer_known_max_local_seq = m.peer_known_max_local_seq.max(req.max_local_seq);
                m.lag_seqs = m.peer_known_max_local_seq.saturating_sub(cur_pulled);
            });
            if req.soft_deleted == Some(true) && ag.local_role == GroupLocalRole::Passive {
                let _ = self.discover_and_schedule_peer(peer_name).await;
            } else if req.max_local_seq > cur_pulled
                || !self.storage.local().repo_exists_on_disk(&rk)
            {
                self.schedule_pull(peer_name, rk);
            }
        }

        let _ = write_frame_header(
            &mut send,
            PeerOp::SeqNotify,
            &SeqNotifyAck {
                ok: true,
                peer_pulled_seq: cur_pulled,
            },
        )
        .await;
        let _ = send.finish();
    }

    async fn handle_prepare_mutation_rpc(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) {
        let req: PrepareMutationRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PrepareMutation,
                    &PrepareMutationResponse {
                        ok: false,
                        status: PrepareMutationStatus::Error,
                        holder_node_id: None,
                        peer_max_seq: None,
                        peer_epoch: None,
                        message: Some(e.to_string()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        if let Err(e) = validate_repo_or_group_name(&req.repo) {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PrepareMutation,
                &PrepareMutationResponse {
                    ok: false,
                    status: PrepareMutationStatus::Error,
                    holder_node_id: None,
                    peer_max_seq: None,
                    peer_epoch: None,
                    message: Some(e),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        let ag = match self.authorize_group_rpc(
            peer_name,
            &req.group,
            &[PeerGroupRole::Active],
            true,
        ) {
            Ok(ag) => ag,
            Err((code, msg)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PrepareMutation,
                    &PrepareMutationResponse {
                        ok: false,
                        status: PrepareMutationStatus::Error,
                        holder_node_id: None,
                        peer_max_seq: None,
                        peer_epoch: None,
                        message: Some(format!("{code}: {msg}")),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let resp = self
            .handle_prepare_mutation(
                peer_name,
                peer_node_id,
                &ag.local_group,
                ag.pack_target_size,
                req,
                recv,
            )
            .await;
        let _ = write_frame_header(&mut send, PeerOp::PrepareMutation, &resp).await;
        let _ = send.finish();
    }

    async fn handle_commit_mutation_rpc(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: CommitMutationRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::CommitMutation,
                    &CommitMutationResponse {
                        ok: false,
                        code: Some("invalid_input".to_string()),
                        error: Some(e.to_string()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        if let Err(e) = validate_repo_or_group_name(&req.repo) {
            let _ = write_frame_header(
                &mut send,
                PeerOp::CommitMutation,
                &CommitMutationResponse {
                    ok: false,
                    code: Some("invalid_input".to_string()),
                    error: Some(e),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        if let Err((code, msg)) = self.authorize_group_rpc(
            peer_name,
            &req.group,
            &[PeerGroupRole::Active],
            true,
        ) {
            let _ = write_frame_header(
                &mut send,
                PeerOp::CommitMutation,
                &CommitMutationResponse {
                    ok: false,
                    code: Some(code.to_string()),
                    error: Some(msg),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        let resp = self.handle_commit_mutation(peer_name, req).await;
        let _ = write_frame_header(&mut send, PeerOp::CommitMutation, &resp).await;
        let _ = send.finish();
    }

    async fn handle_abort_mutation_rpc(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: AbortMutationRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::AbortMutation,
                    &AbortMutationResponse {
                        ok: false,
                        code: Some("invalid_input".to_string()),
                        error: Some(e.to_string()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        if let Err(e) = validate_repo_or_group_name(&req.repo) {
            let _ = write_frame_header(
                &mut send,
                PeerOp::CommitMutation,
                &CommitMutationResponse {
                    ok: false,
                    code: Some("invalid_input".to_string()),
                    error: Some(e),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        if let Err((code, msg)) = self.authorize_group_rpc(
            peer_name,
            &req.group,
            &[PeerGroupRole::Active],
            true,
        ) {
            let _ = write_frame_header(
                &mut send,
                PeerOp::AbortMutation,
                &AbortMutationResponse {
                    ok: false,
                    code: Some(code.to_string()),
                    error: Some(msg),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        let resp = self.handle_abort_mutation(req).await;
        let _ = write_frame_header(&mut send, PeerOp::AbortMutation, &resp).await;
        let _ = send.finish();
    }

    async fn handle_query_tx_rpc(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: QueryTxRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(_) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::QueryTx,
                    &QueryTxResponse {
                        ok: false,
                        decision: super::super::wire::WireTxDecision::Unknown,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        // Ensure requester is an active co-owner of the transaction's group (when known).
        if let Ok(Some(tx)) = self.peer_state.get_tx(req.tx_id)
            && !matches!(
                self.peer_group_role(peer_name, &tx.group),
                Some((PeerGroupRole::Active, _))
            )
        {
            let _ = write_frame_header(
                &mut send,
                PeerOp::QueryTx,
                &QueryTxResponse {
                    ok: false,
                    decision: super::super::wire::WireTxDecision::Unknown,
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let resp = self.handle_query_tx(req);
        let _ = write_frame_header(&mut send, PeerOp::QueryTx, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_put(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let req: PeerLockPutRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockPut,
                    &PeerLockPutResponse {
                        ok: false,
                        already_exists: false,
                        error: Some(e.to_string()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let ag = match self.authorize_group_rpc(peer_name, &req.group, &[PeerGroupRole::Active], true)
        {
            Ok(ag) if !self.is_group_fenced_for_peer(&ag.local_group, peer_name) => ag,
            Ok(_) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockPut,
                    &PeerLockPutResponse {
                        ok: false,
                        already_exists: false,
                        error: Some("group_fenced".into()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
            Err((code, msg)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockPut,
                    &PeerLockPutResponse {
                        ok: false,
                        already_exists: false,
                        error: Some(format!("{code}: {msg}")),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let Ok(digest) = parse_hex_sha256(&req.sha256_hex) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockPut,
                &PeerLockPutResponse {
                    ok: false,
                    already_exists: false,
                    error: Some("invalid lock sha256".into()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };
        if req.payload_len > 16 * 1024 * 1024 {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockPut,
                &PeerLockPutResponse {
                    ok: false,
                    already_exists: false,
                    error: Some("lock payload too large".into()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
        let mut buf = Vec::with_capacity(req.payload_len as usize);
        if let Err(e) =
            stream_copy_with_sha256(&mut recv, &mut buf, req.payload_len, Some(&digest)).await
        {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockPut,
                &PeerLockPutResponse {
                    ok: false,
                    already_exists: false,
                    error: Some(e.to_string()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let rk = ObjectRepo {
            group: ag.local_group,
            repo: req.repo,
        };
        let resp = match self
            .storage
            .local()
            .open_repo(&rk, ag.pack_target_size)
            .await
        {
            Ok(guard) => {
                let lock_id = ObjectId::with_digest(ObjectKind::Locks, digest).unwrap();
                match guard.put_blob_bytes(lock_id, &buf).await {
                    Ok(()) => PeerLockPutResponse {
                        ok: true,
                        already_exists: false,
                        error: None,
                    },
                    Err(StorageError::AlreadyExists(_)) => PeerLockPutResponse {
                        ok: true,
                        already_exists: true,
                        error: None,
                    },
                    Err(e) => PeerLockPutResponse {
                        ok: false,
                        already_exists: false,
                        error: Some(e.to_string()),
                    },
                }
            }
            Err(e) => PeerLockPutResponse {
                ok: false,
                already_exists: false,
                error: Some(e.to_string()),
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerLockPut, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_delete(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerLockDeleteRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockDelete,
                    &PeerLockDeleteResponse {
                        ok: false,
                        deleted: false,
                        not_found: false,
                        error: Some(e.to_string()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let ag = match self.authorize_group_rpc(peer_name, &req.group, &[PeerGroupRole::Active], true)
        {
            Ok(ag) if !self.is_group_fenced_for_peer(&ag.local_group, peer_name) => ag,
            Ok(_) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockDelete,
                    &PeerLockDeleteResponse {
                        ok: false,
                        deleted: false,
                        not_found: false,
                        error: Some("group_fenced".into()),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
            Err((code, msg)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockDelete,
                    &PeerLockDeleteResponse {
                        ok: false,
                        deleted: false,
                        not_found: false,
                        error: Some(format!("{code}: {msg}")),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let Ok(digest) = parse_hex_sha256(&req.sha256_hex) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockDelete,
                &PeerLockDeleteResponse {
                    ok: false,
                    deleted: false,
                    not_found: false,
                    error: Some("invalid lock sha256".into()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let rk = ObjectRepo {
            group: ag.local_group,
            repo: req.repo,
        };
        let resp = match self
            .storage
            .local()
            .open_repo(&rk, ag.pack_target_size)
            .await
        {
            Ok(guard) => {
                let lock_id = ObjectId::with_digest(ObjectKind::Locks, digest).unwrap();
                match guard.delete_blob(&lock_id).await {
                    Ok(_) => PeerLockDeleteResponse {
                        ok: true,
                        deleted: true,
                        not_found: false,
                        error: None,
                    },
                    Err(StorageError::NotFound(_)) => PeerLockDeleteResponse {
                        ok: true,
                        deleted: false,
                        not_found: true,
                        error: None,
                    },
                    Err(e) => PeerLockDeleteResponse {
                        ok: false,
                        deleted: false,
                        not_found: false,
                        error: Some(e.to_string()),
                    },
                }
            }
            Err(StorageError::NotFound(_)) => PeerLockDeleteResponse {
                ok: true,
                deleted: false,
                not_found: true,
                error: None,
            },
            Err(e) => PeerLockDeleteResponse {
                ok: false,
                deleted: false,
                not_found: false,
                error: Some(e.to_string()),
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerLockDelete, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_list(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerLockListRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockList,
                    &PeerLockListResponse {
                        ok: false,
                        error: Some(e.to_string()),
                        entries: Vec::new(),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let ag = match self.authorize_group_rpc(peer_name, &req.group, &[PeerGroupRole::Active], true)
        {
            Ok(ag) if !self.is_group_fenced_for_peer(&ag.local_group, peer_name) => ag,
            Ok(_) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockList,
                    &PeerLockListResponse {
                        ok: false,
                        error: Some("group_fenced".into()),
                        entries: Vec::new(),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
            Err((code, msg)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockList,
                    &PeerLockListResponse {
                        ok: false,
                        error: Some(format!("{code}: {msg}")),
                        entries: Vec::new(),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let rk = ObjectRepo {
            group: ag.local_group,
            repo: req.repo,
        };
        let resp = match self
            .storage
            .local()
            .open_repo(&rk, ag.pack_target_size)
            .await
        {
            Ok(guard) => match guard.list_blobs(ObjectKind::Locks) {
                Ok(list) => PeerLockListResponse {
                    ok: true,
                    error: None,
                    entries: list
                        .into_iter()
                        .map(|e| WireBlobHash {
                            sha256_hex: e.name,
                            payload_len: e.size,
                        })
                        .collect(),
                },
                Err(e) => PeerLockListResponse {
                    ok: false,
                    error: Some(e.to_string()),
                    entries: Vec::new(),
                },
            },
            Err(StorageError::NotFound(_)) => PeerLockListResponse {
                ok: true,
                error: None,
                entries: Vec::new(),
            },
            Err(e) => PeerLockListResponse {
                ok: false,
                error: Some(e.to_string()),
                entries: Vec::new(),
            },
        };

        let _ = write_frame_header(&mut send, PeerOp::PeerLockList, &resp).await;
        let _ = send.finish();
    }

    async fn handle_peer_lock_get(
        &self,
        peer_name: &str,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: PeerLockGetRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: false,
                        error: Some(e.to_string()),
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let ag = match self.authorize_group_rpc(peer_name, &req.group, &[PeerGroupRole::Active], true)
        {
            Ok(ag) if !self.is_group_fenced_for_peer(&ag.local_group, peer_name) => ag,
            Ok(_) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: false,
                        error: Some("group_fenced".into()),
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
            Err((code, msg)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: false,
                        error: Some(format!("{code}: {msg}")),
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let Ok(digest) = parse_hex_sha256(&req.sha256_hex) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockGet,
                &PeerLockGetResponseHeader {
                    ok: false,
                    not_found: false,
                    error: Some("invalid lock sha256".into()),
                    payload_len: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let rk = ObjectRepo {
            group: ag.local_group,
            repo: req.repo,
        };
        let guard = match self
            .storage
            .local()
            .open_repo(&rk, ag.pack_target_size)
            .await
        {
            Ok(g) => g,
            Err(StorageError::NotFound(_)) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: true,
                        error: None,
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::PeerLockGet,
                    &PeerLockGetResponseHeader {
                        ok: false,
                        not_found: false,
                        error: Some(e.to_string()),
                        payload_len: 0,
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let lock_id = ObjectId::with_digest(ObjectKind::Locks, digest).unwrap();
        let Ok(size) = guard.head_blob(&lock_id) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockGet,
                &PeerLockGetResponseHeader {
                    ok: false,
                    not_found: true,
                    error: None,
                    payload_len: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };
        let Ok(data) = guard.read_blob_range(&lock_id, 0, size).await else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::PeerLockGet,
                &PeerLockGetResponseHeader {
                    ok: false,
                    not_found: false,
                    error: Some("failed to read lock".into()),
                    payload_len: 0,
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        if write_frame_header(
            &mut send,
            PeerOp::PeerLockGet,
            &PeerLockGetResponseHeader {
                ok: true,
                not_found: false,
                error: None,
                payload_len: data.len() as u64,
            },
        )
        .await
        .is_ok()
        {
            let _ = send.write_all(&data).await;
        }
        let _ = send.finish();
    }

    async fn handle_config_push(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
    ) {
        let req: ConfigPushRequest = match serde_json::from_slice(&header_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame_header(
                    &mut send,
                    PeerOp::ConfigPush,
                    &ConfigPushResponse {
                        ok: false,
                        applied: false,
                        conflict: false,
                        code: Some("invalid_request".to_string()),
                        error: Some(e.to_string()),
                        current_version: 0,
                        current_sha256: [0; 32],
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        let can_accept = {
            let cfg_guard = self.peers_config.load();
            (**cfg_guard)
                .as_ref()
                .is_some_and(|c| c.can_accept_config_push(peer_name))
        };
        if !can_accept {
            telemetry::record_config_store_sync("quic", "forbidden");
            let _ = write_frame_header(
                &mut send,
                PeerOp::ConfigPush,
                &ConfigPushResponse {
                    ok: false,
                    applied: false,
                    conflict: false,
                    code: Some("config_sync_forbidden".to_string()),
                    error: Some(format!(
                        "peer {peer_name:?} is not authorized to push config to this node"
                    )),
                    current_version: 0,
                    current_sha256: [0; 32],
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let Some(cs) = self.config_store.get().and_then(Weak::upgrade) else {
            let _ = write_frame_header(
                &mut send,
                PeerOp::ConfigPush,
                &ConfigPushResponse {
                    ok: false,
                    applied: false,
                    conflict: false,
                    code: Some("unsupported".to_string()),
                    error: Some("ConfigStore is not attached on this node".to_string()),
                    current_version: 0,
                    current_sha256: [0; 32],
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let prev_local_sha = ConfigTarget::from_str_name(&req.target)
            .map(|t| {
                let m = self.peer_state.node_meta();
                match t {
                    ConfigTarget::Config => m.config_sha256,
                    ConfigTarget::UiUsers => m.ui_users_sha256,
                }
            })
            .unwrap_or([0u8; 32]);

        let (resp, should_forward) = {
            let _guard = self.config_sync_lock.lock().await;
            cs.apply_remote_push(
                peer_name,
                peer_node_id,
                &req,
                req.payload_toml.as_bytes(),
            )
            .await
        };

        if let Some(target) = ConfigTarget::from_str_name(&req.target)
            && resp.ok
            && let Some(pt) = self.transport()
        {
            pt.update_peer_target_meta(
                peer_name,
                target.is_ui_users(),
                PeerTargetMeta {
                    version: req.version,
                    updated_unix: req.updated_unix,
                    origin_node: req.origin_node,
                    sha256: req.payload_sha256,
                },
            );
        }

        let _ = write_frame_header(&mut send, PeerOp::ConfigPush, &resp).await;
        let _ = send.finish();

        if should_forward && let Some(target) = ConfigTarget::from_str_name(&req.target) {
            self.forward_config_push_to_others(target, peer_name, prev_local_sha)
                .await;
        }

        if resp.applied && req.target == ConfigTarget::Config.as_str() {
            if let Some(pt) = self.transport() {
                for p in pt.connected_peers() {
                    let _ = self.discover_and_schedule_peer(&p).await;
                }
            }
        }
    }
}

impl PeerRpcHandler for PeerReplicationEngine {
    fn handle_stream<'a>(
        &'a self,
        peer_name: &'a str,
        peer_node_id: [u8; 16],
        op: PeerOp,
        header_json: Vec<u8>,
        mut send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> RpcBoxFuture<'a> {
        Box::pin(async move {
            match op {
                PeerOp::ListRepos => self.handle_list_repos(peer_name, header_json, send).await,
                PeerOp::ListSeqSince => {
                    self.handle_list_seq_since(peer_name, peer_node_id, header_json, send)
                        .await
                }
                PeerOp::ListKindHashes => {
                    self.handle_list_kind_hashes(peer_name, header_json, send)
                        .await
                }
                PeerOp::FetchBlob => self.handle_fetch_blob(peer_name, header_json, send).await,
                PeerOp::SeqNotify => {
                    self.handle_seq_notify(peer_name, peer_node_id, header_json, send)
                        .await
                }
                PeerOp::PrepareMutation => {
                    self.handle_prepare_mutation_rpc(
                        peer_name,
                        peer_node_id,
                        header_json,
                        send,
                        recv,
                    )
                    .await
                }
                PeerOp::CommitMutation => {
                    self.handle_commit_mutation_rpc(peer_name, header_json, send)
                        .await
                }
                PeerOp::AbortMutation => {
                    self.handle_abort_mutation_rpc(peer_name, header_json, send)
                        .await
                }
                PeerOp::QueryTx => self.handle_query_tx_rpc(peer_name, header_json, send).await,
                PeerOp::PeerLockPut => {
                    self.handle_peer_lock_put(peer_name, header_json, send, recv)
                        .await
                }
                PeerOp::PeerLockDelete => {
                    self.handle_peer_lock_delete(peer_name, header_json, send)
                        .await
                }
                PeerOp::PeerLockList => {
                    self.handle_peer_lock_list(peer_name, header_json, send)
                        .await
                }
                PeerOp::PeerLockGet => {
                    self.handle_peer_lock_get(peer_name, header_json, send)
                        .await
                }
                PeerOp::ConfigPush => {
                    self.handle_config_push(peer_name, peer_node_id, header_json, send)
                        .await
                }
                PeerOp::Hello | PeerOp::Ping => {
                    let err = BasicErrorResponse {
                        ok: false,
                        code: "unsupported".to_string(),
                        message: format!("peer operation {op:?} is not valid on RPC stream"),
                    };
                    let _ = write_frame_header(&mut send, op, &err).await;
                    let _ = send.finish();
                }
            }
        })
    }
}

async fn send_list_seq_err(
    send: &mut quinn::SendStream,
    code: &str,
    msg: String,
) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::ListSeqSince,
        &ListSeqSinceResponse {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            peer_max_local_seq: 0,
            has_more: false,
            tombstones_truncated: false,
            entries: Vec::new(),
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

async fn send_list_hashes_err(
    send: &mut quinn::SendStream,
    code: &str,
    msg: String,
) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::ListKindHashes,
        &ListKindHashesResponse {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            peer_max_local_seq: 0,
            has_more: false,
            entries: Vec::new(),
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

async fn send_fetch_err(
    send: &mut quinn::SendStream,
    code: &str,
    msg: String,
) -> Result<(), WireError> {
    write_frame_header(
        send,
        PeerOp::FetchBlob,
        &FetchBlobResponseHeader {
            ok: false,
            code: Some(code.to_string()),
            error: Some(msg),
            payload_len: 0,
            sha256_hex: None,
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}
