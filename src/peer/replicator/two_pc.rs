//! N-active 2-phase commit (2PC) coordinator, participant RPC logic, leased
//! per-repo transaction locks, and `QueryTx` crash recovery.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::hash::sha256_bytes;
use crate::storage::peer_state::{SoftDeletedRepo, TxJournalEntry, TxMutation, TxRole, TxState};
use crate::storage::redb_index::WriteSource;
use crate::storage::{ObjectId, ObjectKind, ObjectRepo, StorageError, unix_now_secs};
use crate::telemetry;

use super::super::transport::{PeerError, PeerTransport};
use super::super::wire::{
    AbortMutationRequest, AbortMutationResponse, CommitMutationRequest, CommitMutationResponse,
    PeerOp, PrepareMutationRequest, PrepareMutationResponse, PrepareMutationStatus, QueryTxRequest,
    QueryTxResponse, WireError, WireTxDecision, WireTxMutation, read_typed_frame,
    stream_copy_with_sha256, write_frame_header,
};
use super::{
    PeerReplicationEngine, REMOTE_LOCK_ACQUIRE_TIMEOUT, RESOLVED_TX_MAX_AGE_SECS, SyncOpError,
    parse_wire_object_id, unix_now_ms,
};

#[derive(Debug, Clone)]
pub(crate) struct ActiveTxLease {
    pub(crate) tx_id: [u8; 16],
    pub(crate) holder_node_id: [u8; 16],
    #[allow(dead_code)]
    pub(crate) lease_expires_unix_ms: u64,
}

pub(crate) struct LocalLeaseGuard<'a> {
    engine: &'a PeerReplicationEngine,
    repo: ObjectRepo,
    tx_id: [u8; 16],
    released: bool,
}

impl<'a> LocalLeaseGuard<'a> {
    fn release(&mut self) {
        if !self.released {
            self.released = true;
            self.engine.release_tx_lease(&self.repo, self.tx_id);
        }
    }
}

impl Drop for LocalLeaseGuard<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

enum PreparePhaseOutcome {
    AllPrepared,
    RetryBusy { holder_node_id: [u8; 16] },
    RetrySeqAdvanced,
    Fatal(SyncOpError, &'static str),
}

impl PeerReplicationEngine {
    pub(crate) fn try_acquire_tx_lease(
        &self,
        repo: &ObjectRepo,
        tx_id: [u8; 16],
        holder_node_id: [u8; 16],
        lease_ms: u64,
    ) -> Result<(), [u8; 16]> {
        let now_ms = unix_now_ms();
        let mut locks = self.tx_locks.lock();
        if let Some(cur) = locks.get(repo) {
            if cur.tx_id == tx_id {
                return Ok(());
            }
            return Err(cur.holder_node_id);
        }
        locks.insert(
            repo.clone(),
            ActiveTxLease {
                tx_id,
                holder_node_id,
                lease_expires_unix_ms: now_ms.saturating_add(lease_ms),
            },
        );
        Ok(())
    }

    pub(crate) fn release_tx_lease(&self, repo: &ObjectRepo, tx_id: [u8; 16]) {
        let released = {
            let mut locks = self.tx_locks.lock();
            if locks.get(repo).is_some_and(|l| l.tx_id == tx_id) {
                locks.remove(repo);
                true
            } else {
                false
            }
        };
        if released {
            self.tx_lock_notify.notify_waiters();
        }
    }

    pub(crate) fn clear_tx_leases_for_group(&self, group: &str) {
        {
            let mut locks = self.tx_locks.lock();
            locks.retain(|rk, _| rk.group != group);
        }
        let mut removed_staged: Vec<PathBuf> = Vec::new();
        if let Ok(txs) = self.peer_state.list_txs() {
            for mut tx in txs {
                if tx.group == group && tx.state == TxState::Prepared {
                    if let Some(sp) = tx.staged_path.take() {
                        removed_staged.push(PathBuf::from(sp));
                    }
                    tx.state = TxState::Aborted;
                    tx.updated_unix = unix_now_secs();
                    let _ = self.peer_state.put_tx(&tx);
                }
            }
        }
        for p in removed_staged {
            let _ = fs::remove_file(p);
        }
        self.tx_lock_notify.notify_waiters();
    }

    async fn acquire_local_tx_lease<'a>(
        &'a self,
        repo: &ObjectRepo,
        tx_id: [u8; 16],
        deadline: tokio::time::Instant,
    ) -> Result<LocalLeaseGuard<'a>, SyncOpError> {
        let my_id = self.peer_state.node_meta().node_id;
        let lease_ms = self.peer_cfg.two_pc_lease.as_millis() as u64;
        loop {
            match self.try_acquire_tx_lease(repo, tx_id, my_id, lease_ms) {
                Ok(()) => {
                    return Ok(LocalLeaseGuard {
                        engine: self,
                        repo: repo.clone(),
                        tx_id,
                        released: false,
                    });
                }
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(SyncOpError::Timeout503(format!(
                            "timed out waiting for local 2PC lease on {repo}"
                        )));
                    }
                    let notified = self.tx_lock_notify.notified();
                    let wake_at = (tokio::time::Instant::now() + Duration::from_millis(25))
                        .min(deadline);
                    tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => {
                            return Err(SyncOpError::Offline503("shutting down".to_string()));
                        }
                        _ = notified => {}
                        _ = tokio::time::sleep_until(wake_at) => {}
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Coordinator public API
    // -------------------------------------------------------------------------

    pub async fn sync_delete_blob(
        &self,
        rk: &ObjectRepo,
        id: ObjectId,
    ) -> Result<u64, SyncOpError> {
        if id.kind == ObjectKind::Locks {
            return Err(SyncOpError::Storage(StorageError::InvalidInput(
                "locks must use mirror_lock_delete".to_string(),
            )));
        }
        let pack_target_size = self
            .local_pack_size(&rk.group, &rk.repo)
            .map_err(|(_, msg)| SyncOpError::Storage(StorageError::InvalidInput(msg)))?;

        let active_peers = self.active_peer_names_for_group(&rk.group);
        if active_peers.is_empty() {
            let guard = self.storage.local().open_repo(rk, pack_target_size).await?;
            let deleted = guard
                .delete_blob_with_source(&id, WriteSource::Local)
                .await?;
            let _ = guard.flush().await;
            let local_max = guard.max_seq().unwrap_or(0);
            drop(guard);
            self.storage.invalidate_free_bytes_cache();
            self.notify_local_write(rk, local_max);
            return Ok(deleted);
        }

        let mutation = WireTxMutation::DeleteBlob {
            kind: id.kind as u8,
            sha256_hex: id.id.map(hex::encode),
        };
        let tx_mutation = TxMutation::DeleteBlob {
            kind: id.kind as u8,
            sha256: id.id,
        };
        self.run_two_pc(
            "delete",
            rk,
            pack_target_size,
            &active_peers,
            mutation,
            tx_mutation,
            None,
            true,
            Some(id),
        )
        .await
    }

    pub async fn sync_create_repo(&self, rk: &ObjectRepo) -> Result<(), SyncOpError> {
        let pack_target_size = self
            .local_pack_size(&rk.group, &rk.repo)
            .map_err(|(_, msg)| SyncOpError::Storage(StorageError::InvalidInput(msg)))?;

        let active_peers = self.active_peer_names_for_group(&rk.group);
        if active_peers.is_empty() {
            self.storage.local().create_repo(rk, pack_target_size).await?;
            let _ = self.peer_state.remove_soft_deleted_repo(&rk.group, &rk.repo);
            self.notify_local_write(rk, 0);
            return Ok(());
        }

        self.run_two_pc(
            "create_repo",
            rk,
            pack_target_size,
            &active_peers,
            WireTxMutation::CreateRepo,
            TxMutation::CreateRepo,
            None,
            false,
            None,
        )
        .await
        .map(|_| ())
    }

    pub async fn sync_put_config(&self, rk: &ObjectRepo, bytes: Bytes) -> Result<(), SyncOpError> {
        let pack_target_size = self
            .local_pack_size(&rk.group, &rk.repo)
            .map_err(|(_, msg)| SyncOpError::Storage(StorageError::InvalidInput(msg)))?;
        let sha = sha256_bytes(&bytes);

        let active_peers = self.active_peer_names_for_group(&rk.group);
        if active_peers.is_empty() {
            let guard = self.storage.local().open_repo(rk, pack_target_size).await?;
            guard.put_blob_bytes(ObjectId::config(), &bytes).await?;
            let _ = guard.flush().await;
            let local_max = guard.max_seq().unwrap_or(0);
            drop(guard);
            self.storage.invalidate_free_bytes_cache();
            self.notify_local_write(rk, local_max);
            return Ok(());
        }

        let mutation = WireTxMutation::PutConfig {
            sha256_hex: hex::encode(sha),
            payload_len: bytes.len() as u64,
        };
        let tx_mutation = TxMutation::PutConfig {
            sha256: sha,
            payload_len: bytes.len() as u64,
        };
        self.run_two_pc(
            "put_config",
            rk,
            pack_target_size,
            &active_peers,
            mutation,
            tx_mutation,
            Some(bytes),
            true,
            None,
        )
        .await
        .map(|_| ())
    }

    /// Retries `delete_repo` briefly on transient `Conflict` (e.g. concurrent `ListRepos`
    /// holding `active_refs` open right after reconnect) while holding the repo pull lock.
    async fn delete_repo_retrying_conflict(&self, rk: &ObjectRepo) -> Result<(), StorageError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            match self.storage.local().delete_repo(rk).await {
                Ok(_) => return Ok(()),
                Err(StorageError::Conflict(_)) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub async fn sync_soft_delete_repo(&self, rk: &ObjectRepo) -> Result<(), SyncOpError> {
        let _pack_target_size = self
            .local_pack_size(&rk.group, &rk.repo)
            .map_err(|(_, msg)| SyncOpError::Storage(StorageError::InvalidInput(msg)))?;

        let active_peers = self.active_peer_names_for_group(&rk.group);
        if active_peers.is_empty() {
            let deadline = tokio::time::Instant::now() + self.peer_cfg.sync_timeout;
            let tx_id = *Uuid::new_v4().as_bytes();
            let _lease = self.acquire_local_tx_lease(rk, tx_id, deadline).await?;
            let pull_lock = self.repo_pull_lock(rk);
            let _pull_g = pull_lock.lock().await;
            let _ = self.storage.local().delete_repo(rk).await?;
            let my_id = self.peer_state.node_meta().node_id;
            let epoch = self.group_epoch_state(&rk.group).group_epoch;
            let _ = self.peer_state.put_soft_deleted_repo(&SoftDeletedRepo {
                group: rk.group.clone(),
                repo: rk.repo.clone(),
                deleted_unix: unix_now_secs(),
                group_epoch: epoch,
                origin_node: my_id,
                source_node_id: my_id,
            });
            self.remove_repo_tracking_all_peers(rk);
            self.storage.invalidate_free_bytes_cache();
            self.notify_downstream_peers_except(rk, 0, None, Some(true));
            return Ok(());
        }

        self.run_two_pc(
            "soft_delete_repo",
            rk,
            _pack_target_size,
            &active_peers,
            WireTxMutation::SoftDeleteRepo,
            TxMutation::SoftDeleteRepo,
            None,
            false,
            None,
        )
        .await
        .map(|_| ())
    }

    // -------------------------------------------------------------------------
    // Generic N-active 2PC coordinator loop
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn run_two_pc(
        &self,
        op_label: &'static str,
        rk: &ObjectRepo,
        pack_target_size: u64,
        active_peers: &[String],
        wire_mutation: WireTxMutation,
        tx_mutation: TxMutation,
        put_config_bytes: Option<Bytes>,
        require_repo_exists: bool,
        check_delete_blob: Option<ObjectId>,
    ) -> Result<u64, SyncOpError> {
        let mut epoch_mismatch = false;
        let res = self
            .run_two_pc_inner(
                op_label,
                rk,
                pack_target_size,
                active_peers,
                wire_mutation,
                tx_mutation,
                put_config_bytes,
                require_repo_exists,
                check_delete_blob,
                &mut epoch_mismatch,
            )
            .await;
        match &res {
            Ok(_) => telemetry::record_peer_2pc_op(op_label, "committed"),
            Err(e) => {
                let result = if epoch_mismatch {
                    "epoch_mismatch"
                } else {
                    two_pc_err_metric_label(e)
                };
                telemetry::record_peer_2pc_op(op_label, result);
            }
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_two_pc_inner(
        &self,
        op_label: &'static str,
        rk: &ObjectRepo,
        pack_target_size: u64,
        active_peers: &[String],
        wire_mutation: WireTxMutation,
        tx_mutation: TxMutation,
        put_config_bytes: Option<Bytes>,
        require_repo_exists: bool,
        check_delete_blob: Option<ObjectId>,
        epoch_mismatch: &mut bool,
    ) -> Result<u64, SyncOpError> {
        if self.is_group_needs_rebootstrap(&rk.group) {
            *epoch_mismatch = true;
            return Err(SyncOpError::Offline503(format!(
                "group {:?} needs rebootstrap",
                rk.group
            )));
        }

        let Some(pt) = self.transport() else {
            return Err(SyncOpError::Offline503(
                "peer transport is not started".to_string(),
            ));
        };

        let local_epoch = self.group_epoch_state(&rk.group).group_epoch;
        let my_id = self.peer_state.node_meta().node_id;
        let deadline = tokio::time::Instant::now() + self.peer_cfg.sync_timeout;

        // Pre-validate every non-fenced active peer is connected with matching group_epoch.
        let mut participants: Vec<(String, [u8; 16], String)> =
            Vec::with_capacity(active_peers.len());
        for peer_name in active_peers {
            if !pt.is_connected(peer_name) {
                return Err(SyncOpError::Offline503(format!(
                    "active peer {peer_name:?} is unreachable for {op_label}"
                )));
            }
            let Some(peer_node_id) = pt.peer_node_id(peer_name) else {
                return Err(SyncOpError::Offline503(format!(
                    "active peer {peer_name:?} missing node_id"
                )));
            };
            let Some(remote_group) = self.remote_group_for(peer_name, &rk.group) else {
                return Err(SyncOpError::Offline503(format!(
                    "active peer {peer_name:?} not authorized for group {:?}",
                    rk.group
                )));
            };
            // Authoritative epoch validation happens live inside Phase 1 `PrepareMutation`
            // so surviving peers that bumped a group epoch via break-glass without dropping
            // their QUIC link continue 2PC seamlessly instead of rejecting on stale `Hello` cache.
            participants.push((peer_name.clone(), peer_node_id, remote_group));
        }

        let is_delete_blob = matches!(wire_mutation, WireTxMutation::DeleteBlob { .. });
        let is_soft_delete = matches!(wire_mutation, WireTxMutation::SoftDeleteRepo);
        let is_create_repo = matches!(wire_mutation, WireTxMutation::CreateRepo);
        let lease_ms = self.peer_cfg.two_pc_lease.as_millis() as u64;

        loop {
            if self.cancel.is_cancelled() {
                return Err(SyncOpError::Offline503("shutting down".to_string()));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SyncOpError::Timeout503(format!(
                    "2PC {op_label} timed out after {:?}",
                    self.peer_cfg.sync_timeout
                )));
            }

            let tx_id = *Uuid::new_v4().as_bytes();
            let mut lease_guard = self.acquire_local_tx_lease(rk, tx_id, deadline).await?;

            // Phase 0: Parallel bidirectional catch-up across all K-1 active peers (for existing repos).
            let expected_max_by_peer: Vec<(String, [u8; 16], String, u64)> =
                if require_repo_exists || is_delete_blob {
                    let catch_futs =
                        participants
                            .iter()
                            .map(|(peer_name, peer_node_id, remote_group)| {
                                let pt = Arc::clone(&pt);
                                async move {
                                let expected_peer_max =
                                    match self.pull_repo_delta_from_peer(peer_name, rk).await {
                                        Ok(seq) => seq,
                                        Err(PeerError::NotConnected | PeerError::NeedsRebootstrap) => {
                                            return Err(SyncOpError::Offline503(format!(
                                                "active peer {peer_name:?} lost during catch-up"
                                            )));
                                        }
                                        Err(e) => return Err(SyncOpError::Offline503(e.to_string())),
                                    };

                                let local_max = match self
                                    .storage
                                    .local()
                                    .open_repo(rk, pack_target_size)
                                    .await
                                {
                                    Ok(g) => g.max_seq().unwrap_or(0),
                                    Err(StorageError::NotFound(_)) => 0,
                                    Err(e) => return Err(SyncOpError::Storage(e)),
                                };

                                while self.peer_acked_seq_for(*peer_node_id, rk) < local_max {
                                    if !pt.is_connected(peer_name) {
                                        return Err(SyncOpError::Offline503(format!(
                                            "active peer {peer_name:?} disconnected awaiting ack"
                                        )));
                                    }
                                    if tokio::time::Instant::now() >= deadline {
                                        return Err(SyncOpError::Timeout503(format!(
                                            "timed out waiting for {peer_name:?} to catch up local writes"
                                        )));
                                    }
                                    if let Ok(ack) = self
                                        .send_seq_notify(
                                            &pt,
                                            peer_name,
                                            rk,
                                            local_max,
                                            Some(expected_peer_max),
                                            None,
                                        )
                                        .await
                                    {
                                        self.record_peer_ack(
                                            peer_name,
                                            *peer_node_id,
                                            rk,
                                            ack.peer_pulled_seq,
                                        );
                                        if self.peer_acked_seq_for(*peer_node_id, rk) >= local_max {
                                            break;
                                        }
                                    }
                                    let wake_at =
                                        (tokio::time::Instant::now() + Duration::from_millis(100))
                                            .min(deadline);
                                    tokio::select! {
                                        biased;
                                        _ = self.cancel.cancelled() => {
                                            return Err(SyncOpError::Offline503("shutting down".to_string()));
                                        }
                                        _ = self.ack_notify.notified() => {}
                                        _ = tokio::time::sleep_until(wake_at) => {}
                                    }
                                }

                                Ok((
                                    peer_name.clone(),
                                    *peer_node_id,
                                    remote_group.clone(),
                                    expected_peer_max,
                                ))
                                }
                            });
                    futures::future::try_join_all(catch_futs).await?
                } else {
                    participants
                        .iter()
                        .map(|(peer_name, peer_node_id, remote_group)| {
                            (peer_name.clone(), *peer_node_id, remote_group.clone(), 0)
                        })
                        .collect()
                };

            if let Some(ref obj_id) = check_delete_blob {
                let guard = self.storage.local().open_repo(rk, pack_target_size).await?;
                if guard.head_blob(obj_id).is_err() {
                    return Err(SyncOpError::Storage(StorageError::NotFound(format!(
                        "blob {obj_id:?}"
                    ))));
                }
            }
            if is_create_repo && self.storage.local().repo_exists_on_disk(rk) {
                return Err(SyncOpError::Storage(StorageError::RepoAlreadyExists(
                    rk.to_string(),
                )));
            }

            // Phase 1: Parallel PrepareMutation across all K-1 active peers.
            let mut prepared_peers: Vec<(String, String)> = Vec::new();
            let prep_outcome = self
                .run_prepare_phase(
                    &pt,
                    tx_id,
                    rk,
                    local_epoch,
                    lease_ms,
                    &expected_max_by_peer,
                    &wire_mutation,
                    put_config_bytes.as_ref(),
                    deadline,
                    &mut prepared_peers,
                )
                .await;

            match prep_outcome {
                PreparePhaseOutcome::AllPrepared => {}
                PreparePhaseOutcome::RetryBusy { holder_node_id } => {
                    self.abort_prepared_best_effort(&pt, tx_id, &rk.repo, &prepared_peers)
                        .await;
                    lease_guard.release();
                    let backoff = if my_id > holder_node_id {
                        Duration::from_millis(10)
                    } else {
                        Duration::from_millis(50)
                    };
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                PreparePhaseOutcome::RetrySeqAdvanced => {
                    self.abort_prepared_best_effort(&pt, tx_id, &rk.repo, &prepared_peers)
                        .await;
                    lease_guard.release();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                PreparePhaseOutcome::Fatal(err, metric_result) => {
                    if metric_result == "epoch_mismatch" {
                        *epoch_mismatch = true;
                    }
                    self.abort_prepared_best_effort(&pt, tx_id, &rk.repo, &prepared_peers)
                        .await;
                    lease_guard.release();
                    return Err(err);
                }
            }

            // Phase 2: Durable coordinator decision BEFORE mutating storage or sending CommitMutation.
            let commit_unix = unix_now_secs();
            let coord_entry = TxJournalEntry {
                tx_id,
                role: TxRole::Coordinator,
                coordinator_node_id: my_id,
                group: rk.group.clone(),
                repo: rk.repo.clone(),
                group_epoch: local_epoch,
                mutation: tx_mutation.clone(),
                state: TxState::Committed,
                lease_expires_unix_ms: unix_now_ms().saturating_add(lease_ms),
                staged_path: None,
                updated_unix: commit_unix,
            };
            if let Err(e) = self.peer_state.put_tx(&coord_entry) {
                self.abort_prepared_best_effort(&pt, tx_id, &rk.repo, &prepared_peers)
                    .await;
                return Err(SyncOpError::Storage(e));
            }

            let mut freed_bytes = 0u64;
            let mut local_not_found = false;
            // Hold the repo pull lock across local delete and CommitMutation fan-out so
            // stale background pulls cannot probe a not-yet-deleted peer and recreate rk.
            let mut _soft_delete_pull_guard: Option<tokio::sync::OwnedMutexGuard<()>> = None;
            match &wire_mutation {
                WireTxMutation::DeleteBlob { .. } => {
                    let obj_id = check_delete_blob.expect("delete blob id present");
                    let guard = self.storage.local().open_repo(rk, pack_target_size).await?;
                    match guard
                        .delete_blob_with_source(&obj_id, WriteSource::Local)
                        .await
                    {
                        Ok(b) => {
                            freed_bytes = b;
                            let _ = guard.flush().await;
                            let local_max = guard.max_seq().unwrap_or(0);
                            drop(guard);
                            self.storage.invalidate_free_bytes_cache();
                            self.notify_downstream_peers_except(rk, local_max, None, None);
                        }
                        Err(StorageError::NotFound(_)) => {
                            local_not_found = true;
                        }
                        Err(e) => return Err(SyncOpError::Storage(e)),
                    }
                }
                WireTxMutation::CreateRepo => {
                    match self.storage.local().create_repo(rk, pack_target_size).await {
                        Ok(()) | Err(StorageError::RepoAlreadyExists(_)) => {
                            let _ = self.peer_state.remove_soft_deleted_repo(&rk.group, &rk.repo);
                            self.notify_downstream_peers_except(rk, 0, None, None);
                        }
                        Err(e) => return Err(SyncOpError::Storage(e)),
                    }
                }
                WireTxMutation::PutConfig { .. } => {
                    let data = put_config_bytes.as_ref().expect("put_config bytes present");
                    let guard = self.storage.local().open_repo(rk, pack_target_size).await?;
                    guard.put_blob_bytes(ObjectId::config(), data).await?;
                    let _ = guard.flush().await;
                    let local_max = guard.max_seq().unwrap_or(0);
                    drop(guard);
                    self.storage.invalidate_free_bytes_cache();
                    self.notify_downstream_peers_except(rk, local_max, None, None);
                }
                WireTxMutation::SoftDeleteRepo => {
                    let pull_lock = self.repo_pull_lock(rk);
                    _soft_delete_pull_guard = Some(pull_lock.lock_owned().await);
                    match self.delete_repo_retrying_conflict(rk).await {
                        Ok(()) => {
                            let _ = self.peer_state.put_soft_deleted_repo(&SoftDeletedRepo {
                                group: rk.group.clone(),
                                repo: rk.repo.clone(),
                                deleted_unix: commit_unix,
                                group_epoch: local_epoch,
                                origin_node: my_id,
                                source_node_id: my_id,
                            });
                            self.remove_repo_tracking_all_peers(rk);
                            self.storage.invalidate_free_bytes_cache();
                            self.notify_downstream_peers_except(rk, 0, None, Some(true));
                        }
                        Err(StorageError::NotFound(_)) => {
                            self.remove_repo_tracking_all_peers(rk);
                            local_not_found = true;
                        }
                        Err(e) => return Err(SyncOpError::from(e)),
                    }
                }
            }

            // Send CommitMutation to all K-1 prepared participants in parallel.
            // If a participant drops mid-commit, it recovers cleanly via QueryTx on reconnect.
            let mut commit_js = JoinSet::new();
            for (peer_name, remote_group) in prepared_peers {
                let pt_c = Arc::clone(&pt);
                let repo_c = rk.repo.clone();
                commit_js.spawn(async move {
                    let req = CommitMutationRequest {
                        tx_id,
                        group: remote_group,
                        repo: repo_c,
                        commit_unix,
                    };
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        rpc_commit_mutation(&pt_c, &peer_name, &req),
                    )
                    .await
                    {
                        Ok(Ok(resp)) if !resp.ok => {
                            tracing::warn!(
                                peer = %peer_name,
                                tx = %hex::encode(tx_id),
                                error = ?resp.error,
                                "CommitMutation rejected by participant; recovery will reconcile"
                            );
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(err)) => {
                            tracing::warn!(
                                peer = %peer_name,
                                tx = %hex::encode(tx_id),
                                error = %err,
                                "CommitMutation failed; participant will resolve via QueryTx on reconnect"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                peer = %peer_name,
                                tx = %hex::encode(tx_id),
                                error = %err,
                                "CommitMutation timed out; participant will resolve via QueryTx on reconnect"
                            );
                        }
                    }
                });
            }
            while commit_js.join_next().await.is_some() {}

            if local_not_found && is_soft_delete {
                return Err(SyncOpError::Storage(StorageError::NotFound(format!(
                    "repository {rk} does not exist"
                ))));
            }
            if local_not_found && is_delete_blob {
                return Err(SyncOpError::Storage(StorageError::NotFound(format!(
                    "blob {:?}",
                    check_delete_blob
                ))));
            }
            return Ok(freed_bytes);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_prepare_phase(
        &self,
        pt: &Arc<PeerTransport>,
        tx_id: [u8; 16],
        rk: &ObjectRepo,
        local_epoch: u64,
        lease_ms: u64,
        expected_max_by_peer: &[(String, [u8; 16], String, u64)],
        wire_mutation: &WireTxMutation,
        put_config_bytes: Option<&Bytes>,
        deadline: tokio::time::Instant,
        prepared_peers: &mut Vec<(String, String)>,
    ) -> PreparePhaseOutcome {
        let mut js = JoinSet::new();
        for (peer_name, _, remote_group, expected_peer_max) in expected_max_by_peer {
            let pt_c = Arc::clone(pt);
            let p_name = peer_name.clone();
            let r_group = remote_group.clone();
            let req = PrepareMutationRequest {
                tx_id,
                group: remote_group.clone(),
                repo: rk.repo.clone(),
                group_epoch: local_epoch,
                expected_peer_max_seq: *expected_peer_max,
                lease_ms,
                mutation: wire_mutation.clone(),
            };
            let cfg_bytes = put_config_bytes.cloned();
            js.spawn(async move {
                let res = tokio::time::timeout_at(
                    deadline,
                    rpc_prepare_mutation(&pt_c, &p_name, &req, cfg_bytes),
                )
                .await;
                (p_name, r_group, res)
            });
        }

        let mut outcome: Option<PreparePhaseOutcome> = None;
        while let Some(joined) = js.join_next().await {
            let (peer_name, remote_group, res) = match joined {
                Ok(v) => v,
                Err(e) => {
                    outcome.get_or_insert(PreparePhaseOutcome::Fatal(
                        SyncOpError::Offline503(format!("prepare task panicked: {e}")),
                        "aborted",
                    ));
                    continue;
                }
            };
            match res {
                Ok(Ok(resp)) if resp.ok && resp.status == PrepareMutationStatus::Prepared => {
                    prepared_peers.push((peer_name, remote_group));
                }
                Ok(Ok(resp)) => match resp.status {
                    PrepareMutationStatus::Busy => {
                        let holder = resp.holder_node_id.unwrap_or([0u8; 16]);
                        outcome.get_or_insert(PreparePhaseOutcome::RetryBusy {
                            holder_node_id: holder,
                        });
                    }
                    PrepareMutationStatus::SeqAdvanced => {
                        outcome.get_or_insert(PreparePhaseOutcome::RetrySeqAdvanced);
                    }
                    PrepareMutationStatus::EpochMismatch => {
                        if let Some(peer_epoch) = resp.peer_epoch
                            && peer_epoch > local_epoch
                            && !self.is_group_fenced_for_peer(&rk.group, &peer_name)
                        {
                            let _ = self.peer_state.update_group_epoch(&rk.group, |e| {
                                if peer_epoch > e.group_epoch
                                    && !e.fenced_peers.contains(&peer_name)
                                {
                                    e.needs_rebootstrap = true;
                                }
                                Ok(())
                            });
                        }
                        let msg = resp
                            .message
                            .unwrap_or_else(|| "group epoch mismatch".to_string());
                        outcome.get_or_insert(PreparePhaseOutcome::Fatal(
                            SyncOpError::Offline503(format!("{peer_name}: {msg}")),
                            "epoch_mismatch",
                        ));
                    }
                    PrepareMutationStatus::Conflict => {
                        let msg = resp.message.unwrap_or_else(|| "conflict".to_string());
                        let err = if msg.starts_with("already_exists") {
                            SyncOpError::Storage(StorageError::RepoAlreadyExists(rk.to_string()))
                        } else {
                            SyncOpError::Conflict409(msg)
                        };
                        outcome.get_or_insert(PreparePhaseOutcome::Fatal(err, "conflict"));
                    }
                    PrepareMutationStatus::Error | PrepareMutationStatus::Prepared => {
                        let msg = resp.message.unwrap_or_else(|| "prepare error".to_string());
                        let err = if msg.starts_with("repo_not_found") {
                            SyncOpError::Storage(StorageError::NotFound(format!(
                                "repository {rk} does not exist"
                            )))
                        } else {
                            SyncOpError::Offline503(format!("{peer_name}: {msg}"))
                        };
                        outcome.get_or_insert(PreparePhaseOutcome::Fatal(err, "aborted"));
                    }
                },
                Ok(Err(e)) => {
                    outcome.get_or_insert(PreparePhaseOutcome::Fatal(
                        SyncOpError::Offline503(format!("PrepareMutation({peer_name}) failed: {e}")),
                        "aborted",
                    ));
                }
                Err(_) => {
                    outcome.get_or_insert(PreparePhaseOutcome::Fatal(
                        SyncOpError::Timeout503(format!("PrepareMutation({peer_name}) timed out")),
                        "timeout",
                    ));
                }
            }
        }

        outcome.unwrap_or(PreparePhaseOutcome::AllPrepared)
    }

    async fn abort_prepared_best_effort(
        &self,
        pt: &Arc<PeerTransport>,
        tx_id: [u8; 16],
        repo: &str,
        prepared_peers: &[(String, String)],
    ) {
        if prepared_peers.is_empty() {
            return;
        }
        let mut js = JoinSet::new();
        for (peer_name, remote_group) in prepared_peers {
            let pt_c = Arc::clone(pt);
            let p_name = peer_name.clone();
            let req = AbortMutationRequest {
                tx_id,
                group: remote_group.clone(),
                repo: repo.to_string(),
            };
            js.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    rpc_abort_mutation(&pt_c, &p_name, &req),
                )
                .await;
            });
        }
        while js.join_next().await.is_some() {}
    }

    // -------------------------------------------------------------------------
    // Participant RPC handlers
    // -------------------------------------------------------------------------

    pub(crate) async fn handle_prepare_mutation(
        &self,
        peer_name: &str,
        peer_node_id: [u8; 16],
        local_group: &str,
        pack_target_size: u64,
        req: PrepareMutationRequest,
        mut recv: quinn::RecvStream,
    ) -> PrepareMutationResponse {
        let local_epoch_state = self.group_epoch_state(local_group);
        if local_epoch_state.standalone_mode {
            return prep_err(
                PrepareMutationStatus::EpochMismatch,
                Some(local_epoch_state.group_epoch),
                "group is in standalone break-glass mode",
            );
        }
        if local_epoch_state.fenced_peers.contains(peer_name)
            || local_epoch_state.needs_rebootstrap
            || req.group_epoch != local_epoch_state.group_epoch
        {
            return prep_err(
                PrepareMutationStatus::EpochMismatch,
                Some(local_epoch_state.group_epoch),
                format!(
                    "group epoch mismatch (local={}, req={})",
                    local_epoch_state.group_epoch, req.group_epoch
                ),
            );
        }

        let rk = ObjectRepo {
            group: local_group.to_string(),
            repo: req.repo.clone(),
        };

        // Acquire leased per-repo lock (bounded wait so contention returns Busy promptly).
        let acquire_deadline = tokio::time::Instant::now() + REMOTE_LOCK_ACQUIRE_TIMEOUT;
        loop {
            match self.try_acquire_tx_lease(&rk, req.tx_id, peer_node_id, req.lease_ms) {
                Ok(()) => break,
                Err(holder) => {
                    if tokio::time::Instant::now() >= acquire_deadline {
                        return PrepareMutationResponse {
                            ok: false,
                            status: PrepareMutationStatus::Busy,
                            holder_node_id: Some(holder),
                            peer_max_seq: None,
                            peer_epoch: Some(local_epoch_state.group_epoch),
                            message: Some("repository locked by another 2PC transaction".into()),
                        };
                    }
                    let notified = self.tx_lock_notify.notified();
                    let wake_at =
                        (tokio::time::Instant::now() + Duration::from_millis(20)).min(acquire_deadline);
                    tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => {
                            return prep_err(PrepareMutationStatus::Error, Some(local_epoch_state.group_epoch), "shutting down");
                        }
                        _ = notified => {}
                        _ = tokio::time::sleep_until(wake_at) => {}
                    }
                }
            }
        }

        // Idempotent re-prepare for an already-prepared tx_id.
        if let Ok(Some(existing)) = self.peer_state.get_tx(req.tx_id)
            && existing.state == TxState::Prepared
        {
            return PrepareMutationResponse {
                ok: true,
                status: PrepareMutationStatus::Prepared,
                holder_node_id: None,
                peer_max_seq: None,
                peer_epoch: Some(local_epoch_state.group_epoch),
                message: None,
            };
        }

        let mut staged_path: Option<String> = None;
        let tx_mutation: TxMutation = match &req.mutation {
            WireTxMutation::DeleteBlob { kind, sha256_hex } => {
                let obj_id = match parse_wire_object_id(*kind, sha256_hex.as_deref()) {
                    Ok(id) if id.kind != ObjectKind::Locks => id,
                    Ok(_) => {
                        self.release_tx_lease(&rk, req.tx_id);
                        return prep_err(
                            PrepareMutationStatus::Error,
                            Some(local_epoch_state.group_epoch),
                            "locks must use PeerLockDelete",
                        );
                    }
                    Err(msg) => {
                        self.release_tx_lease(&rk, req.tx_id);
                        return prep_err(
                            PrepareMutationStatus::Error,
                            Some(local_epoch_state.group_epoch),
                            msg,
                        );
                    }
                };
                match self.storage.local().open_repo(&rk, pack_target_size).await {
                    Ok(guard) => {
                        let cur_max = guard.max_seq().unwrap_or(0);
                        if cur_max > req.expected_peer_max_seq {
                            self.release_tx_lease(&rk, req.tx_id);
                            return PrepareMutationResponse {
                                ok: false,
                                status: PrepareMutationStatus::SeqAdvanced,
                                holder_node_id: None,
                                peer_max_seq: Some(cur_max),
                                peer_epoch: Some(local_epoch_state.group_epoch),
                                message: Some(format!(
                                    "peer max_seq ({cur_max}) > expected ({})",
                                    req.expected_peer_max_seq
                                )),
                            };
                        }
                    }
                    Err(StorageError::NotFound(_)) => {
                        // Allow idempotent delete commit if repo already absent on participant.
                    }
                    Err(e) => {
                        self.release_tx_lease(&rk, req.tx_id);
                        return prep_err(
                            PrepareMutationStatus::Error,
                            Some(local_epoch_state.group_epoch),
                            e.to_string(),
                        );
                    }
                }
                TxMutation::DeleteBlob {
                    kind: obj_id.kind as u8,
                    sha256: obj_id.id,
                }
            }
            WireTxMutation::CreateRepo => {
                if self.storage.local().repo_exists_on_disk(&rk) {
                    match self.storage.local().open_repo(&rk, pack_target_size).await {
                        Ok(guard) => {
                            let empty = guard.stats_snapshot().logical_bytes == 0
                                && guard.head_blob(&ObjectId::config()).is_err()
                                && guard.max_seq().unwrap_or(1) == 0;
                            if !empty {
                                self.release_tx_lease(&rk, req.tx_id);
                                return prep_err(
                                    PrepareMutationStatus::Conflict,
                                    Some(local_epoch_state.group_epoch),
                                    format!("already_exists: repository {rk} already exists"),
                                );
                            }
                        }
                        Err(e) => {
                            self.release_tx_lease(&rk, req.tx_id);
                            return prep_err(
                                PrepareMutationStatus::Error,
                                Some(local_epoch_state.group_epoch),
                                e.to_string(),
                            );
                        }
                    }
                }
                TxMutation::CreateRepo
            }
            WireTxMutation::PutConfig {
                sha256_hex,
                payload_len,
            } => {
                let expected_sha = match crate::storage::parse_hex_sha256(sha256_hex) {
                    Ok(d) => d,
                    Err(e) => {
                        self.release_tx_lease(&rk, req.tx_id);
                        return prep_err(
                            PrepareMutationStatus::Error,
                            Some(local_epoch_state.group_epoch),
                            e,
                        );
                    }
                };
                if *payload_len > self.storage.storage_cfg().max_upload_size {
                    self.release_tx_lease(&rk, req.tx_id);
                    return prep_err(
                        PrepareMutationStatus::Error,
                        Some(local_epoch_state.group_epoch),
                        "config payload exceeds max_upload_size",
                    );
                }
                if let Err(e) = self
                    .storage
                    .check_inbound_replication_free_space(ObjectKind::Config, *payload_len)
                    .await
                {
                    self.release_tx_lease(&rk, req.tx_id);
                    return prep_err(
                        PrepareMutationStatus::Error,
                        Some(local_epoch_state.group_epoch),
                        e.to_string(),
                    );
                }
                match self.storage.local().open_repo(&rk, pack_target_size).await {
                    Ok(guard) => {
                        let cur_max = guard.max_seq().unwrap_or(0);
                        if cur_max > req.expected_peer_max_seq {
                            self.release_tx_lease(&rk, req.tx_id);
                            return PrepareMutationResponse {
                                ok: false,
                                status: PrepareMutationStatus::SeqAdvanced,
                                holder_node_id: None,
                                peer_max_seq: Some(cur_max),
                                peer_epoch: Some(local_epoch_state.group_epoch),
                                message: Some(format!(
                                    "peer max_seq ({cur_max}) > expected ({})",
                                    req.expected_peer_max_seq
                                )),
                            };
                        }
                    }
                    Err(StorageError::NotFound(m)) => {
                        self.release_tx_lease(&rk, req.tx_id);
                        return prep_err(
                            PrepareMutationStatus::Error,
                            Some(local_epoch_state.group_epoch),
                            format!("repo_not_found: {m}"),
                        );
                    }
                    Err(e) => {
                        self.release_tx_lease(&rk, req.tx_id);
                        return prep_err(
                            PrepareMutationStatus::Error,
                            Some(local_epoch_state.group_epoch),
                            e.to_string(),
                        );
                    }
                }

                let tmp_dir = self
                    .storage
                    .local()
                    .base_path()
                    .join(&rk.group)
                    .join(&rk.repo)
                    .join("tmp");
                let _ = tokio::fs::create_dir_all(&tmp_dir).await;
                let sp = tmp_dir.join(format!("tx-{}.staged", hex::encode(req.tx_id)));
                let mut f = match tokio::fs::File::create(&sp).await {
                    Ok(f) => f,
                    Err(e) => {
                        self.release_tx_lease(&rk, req.tx_id);
                        return prep_err(
                            PrepareMutationStatus::Error,
                            Some(local_epoch_state.group_epoch),
                            format!("create staged config: {e}"),
                        );
                    }
                };
                if let Err(e) =
                    stream_copy_with_sha256(&mut recv, &mut f, *payload_len, Some(&expected_sha))
                        .await
                {
                    drop(f);
                    let _ = tokio::fs::remove_file(&sp).await;
                    self.release_tx_lease(&rk, req.tx_id);
                    return prep_err(
                        PrepareMutationStatus::Error,
                        Some(local_epoch_state.group_epoch),
                        format!("stage config checksum/length: {e}"),
                    );
                }
                if let Err(e) = f.sync_all().await {
                    drop(f);
                    let _ = tokio::fs::remove_file(&sp).await;
                    self.release_tx_lease(&rk, req.tx_id);
                    return prep_err(
                        PrepareMutationStatus::Error,
                        Some(local_epoch_state.group_epoch),
                        format!("fsync staged config: {e}"),
                    );
                }
                staged_path = Some(sp.to_string_lossy().into_owned());
                TxMutation::PutConfig {
                    sha256: expected_sha,
                    payload_len: *payload_len,
                }
            }
            WireTxMutation::SoftDeleteRepo => {
                if let Ok(guard) = self.storage.local().open_repo(&rk, pack_target_size).await
                    && guard.stats_snapshot().compaction_in_progress
                {
                    self.release_tx_lease(&rk, req.tx_id);
                    return prep_err(
                        PrepareMutationStatus::Conflict,
                        Some(local_epoch_state.group_epoch),
                        "repository compaction in progress",
                    );
                }
                TxMutation::SoftDeleteRepo
            }
        };

        let journal_entry = TxJournalEntry {
            tx_id: req.tx_id,
            role: TxRole::Participant,
            coordinator_node_id: peer_node_id,
            group: rk.group.clone(),
            repo: rk.repo.clone(),
            group_epoch: req.group_epoch,
            mutation: tx_mutation,
            state: TxState::Prepared,
            lease_expires_unix_ms: unix_now_ms().saturating_add(req.lease_ms),
            staged_path,
            updated_unix: unix_now_secs(),
        };
        if let Err(e) = self.peer_state.put_tx(&journal_entry) {
            if let Some(ref sp) = journal_entry.staged_path {
                let _ = fs::remove_file(sp);
            }
            self.release_tx_lease(&rk, req.tx_id);
            return prep_err(
                PrepareMutationStatus::Error,
                Some(local_epoch_state.group_epoch),
                e.to_string(),
            );
        }

        PrepareMutationResponse {
            ok: true,
            status: PrepareMutationStatus::Prepared,
            holder_node_id: None,
            peer_max_seq: None,
            peer_epoch: Some(local_epoch_state.group_epoch),
            message: None,
        }
    }

    pub(crate) async fn handle_commit_mutation(
        &self,
        peer_name: &str,
        req: CommitMutationRequest,
    ) -> CommitMutationResponse {
        let entry = match self.peer_state.get_tx(req.tx_id) {
            Ok(Some(e)) => e,
            Ok(None) => {
                return CommitMutationResponse {
                    ok: false,
                    code: Some("tx_not_found".to_string()),
                    error: Some("transaction not found in tx_journal".to_string()),
                };
            }
            Err(e) => {
                return CommitMutationResponse {
                    ok: false,
                    code: Some("storage_error".to_string()),
                    error: Some(e.to_string()),
                };
            }
        };

        if entry.state == TxState::Committed {
            let rk = ObjectRepo {
                group: entry.group,
                repo: entry.repo,
            };
            self.release_tx_lease(&rk, entry.tx_id);
            return CommitMutationResponse {
                ok: true,
                code: None,
                error: None,
            };
        }
        if entry.state == TxState::Aborted {
            return CommitMutationResponse {
                ok: false,
                code: Some("aborted".to_string()),
                error: Some("transaction was already aborted".to_string()),
            };
        }

        match self
            .apply_participant_commit(&entry, req.commit_unix, Some(peer_name))
            .await
        {
            Ok(()) => CommitMutationResponse {
                ok: true,
                code: None,
                error: None,
            },
            Err(msg) => CommitMutationResponse {
                ok: false,
                code: Some("storage_error".to_string()),
                error: Some(msg),
            },
        }
    }

    pub(crate) async fn handle_abort_mutation(
        &self,
        req: AbortMutationRequest,
    ) -> AbortMutationResponse {
        let entry = match self.peer_state.get_tx(req.tx_id) {
            Ok(Some(e)) => e,
            Ok(None) => {
                return AbortMutationResponse {
                    ok: true,
                    code: Some("unknown".to_string()),
                    error: None,
                };
            }
            Err(e) => {
                return AbortMutationResponse {
                    ok: false,
                    code: Some("storage_error".to_string()),
                    error: Some(e.to_string()),
                };
            }
        };
        if entry.state == TxState::Committed {
            return AbortMutationResponse {
                ok: false,
                code: Some("already_committed".to_string()),
                error: Some("cannot abort an already-committed transaction".to_string()),
            };
        }
        if entry.state != TxState::Aborted {
            self.apply_participant_abort(&entry).await;
        }
        AbortMutationResponse {
            ok: true,
            code: Some("aborted".to_string()),
            error: None,
        }
    }

    pub(crate) fn handle_query_tx(&self, req: QueryTxRequest) -> QueryTxResponse {
        // Check active tx_locks BEFORE tx_journal: the coordinator persists Committed before
        // releasing its tx_lock, so checking in this order prevents on_peer_connected recovery
        // from aborting a live Phase 1 transaction as Unknown.
        let in_flight = self.tx_locks.lock().values().any(|l| l.tx_id == req.tx_id);
        match self.peer_state.get_tx(req.tx_id) {
            Ok(Some(e)) => match e.state {
                TxState::Committed => QueryTxResponse {
                    ok: true,
                    decision: WireTxDecision::Committed,
                },
                TxState::Aborted => QueryTxResponse {
                    ok: true,
                    decision: WireTxDecision::Aborted,
                },
                TxState::Prepared => QueryTxResponse {
                    ok: !in_flight,
                    decision: WireTxDecision::Unknown,
                },
            },
            Ok(None) | Err(_) => QueryTxResponse {
                ok: !in_flight,
                decision: WireTxDecision::Unknown,
            },
        }
    }

    async fn apply_participant_commit(
        &self,
        entry: &TxJournalEntry,
        commit_unix: u64,
        exclude_notify_peer: Option<&str>,
    ) -> Result<(), String> {
        let rk = ObjectRepo {
            group: entry.group.clone(),
            repo: entry.repo.clone(),
        };
        let pack_target_size = self
            .local_pack_size(&rk.group, &rk.repo)
            .map_err(|(_, msg)| msg)?;
        let source = WriteSource::Peer(entry.coordinator_node_id);

        match &entry.mutation {
            TxMutation::DeleteBlob { kind, sha256 } => {
                let Some(k) = ObjectKind::from_u8(*kind) else {
                    return Err(format!("invalid object kind {kind} in tx_journal"));
                };
                let obj_id = ObjectId {
                    kind: k,
                    id: *sha256,
                };
                match self.storage.local().open_repo(&rk, pack_target_size).await {
                    Ok(guard) => {
                        match guard.delete_blob_with_source(&obj_id, source).await {
                            Ok(_) => {
                                let _ = guard.flush().await;
                                let max_seq = guard.max_seq().unwrap_or(0);
                                drop(guard);
                                self.storage.invalidate_free_bytes_cache();
                                self.notify_downstream_peers_except(
                                    &rk,
                                    max_seq,
                                    exclude_notify_peer,
                                    None,
                                );
                            }
                            Err(StorageError::NotFound(_)) => {}
                            Err(e) => return Err(e.to_string()),
                        }
                    }
                    Err(StorageError::NotFound(_)) => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            TxMutation::CreateRepo => {
                match self.storage.local().create_repo(&rk, pack_target_size).await {
                    Ok(()) | Err(StorageError::RepoAlreadyExists(_)) => {
                        let _ = self.peer_state.remove_soft_deleted_repo(&rk.group, &rk.repo);
                        self.notify_downstream_peers_except(&rk, 0, exclude_notify_peer, None);
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            TxMutation::PutConfig { sha256, .. } => {
                let Some(ref sp) = entry.staged_path else {
                    return Err("PutConfig tx missing staged_path".to_string());
                };
                let data = tokio::fs::read(sp)
                    .await
                    .map_err(|e| format!("read staged config {sp}: {e}"))?;
                if sha256_bytes(&data) != *sha256 {
                    return Err("staged config checksum mismatch on commit".to_string());
                }
                let guard = self
                    .storage
                    .local()
                    .open_repo(&rk, pack_target_size)
                    .await
                    .map_err(|e| e.to_string())?;
                guard
                    .put_replicated_blob_bytes(ObjectId::config(), &data, source)
                    .await
                    .map_err(|e| e.to_string())?;
                guard.flush().await.map_err(|e| e.to_string())?;
                let max_seq = guard.max_seq().unwrap_or(0);
                drop(guard);
                let _ = tokio::fs::remove_file(sp).await;
                self.storage.invalidate_free_bytes_cache();
                self.notify_downstream_peers_except(&rk, max_seq, exclude_notify_peer, None);
            }
            TxMutation::SoftDeleteRepo => {
                let pull_lock = self.repo_pull_lock(&rk);
                let _pull_g = pull_lock.lock().await;
                match self.delete_repo_retrying_conflict(&rk).await {
                    Ok(()) | Err(StorageError::NotFound(_)) => {
                        let _ = self.peer_state.put_soft_deleted_repo(&SoftDeletedRepo {
                            group: rk.group.clone(),
                            repo: rk.repo.clone(),
                            deleted_unix: commit_unix,
                            group_epoch: entry.group_epoch,
                            origin_node: entry.coordinator_node_id,
                            source_node_id: entry.coordinator_node_id,
                        });
                        self.remove_repo_tracking_all_peers(&rk);
                        self.storage.invalidate_free_bytes_cache();
                        self.notify_downstream_peers_except(
                            &rk,
                            0,
                            exclude_notify_peer,
                            Some(true),
                        );
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
        }

        let mut committed = entry.clone();
        committed.state = TxState::Committed;
        committed.staged_path = None;
        committed.updated_unix = unix_now_secs();
        self.peer_state
            .put_tx(&committed)
            .map_err(|e| e.to_string())?;
        self.release_tx_lease(&rk, entry.tx_id);
        Ok(())
    }

    async fn apply_participant_abort(&self, entry: &TxJournalEntry) {
        if let Some(ref sp) = entry.staged_path {
            let _ = tokio::fs::remove_file(sp).await;
        }
        let mut aborted = entry.clone();
        aborted.state = TxState::Aborted;
        aborted.staged_path = None;
        aborted.updated_unix = unix_now_secs();
        let _ = self.peer_state.put_tx(&aborted);
        let rk = ObjectRepo {
            group: entry.group.clone(),
            repo: entry.repo.clone(),
        };
        self.release_tx_lease(&rk, entry.tx_id);
    }

    // -------------------------------------------------------------------------
    // Crash recovery via QueryTx
    // -------------------------------------------------------------------------

    /// Resolves any `Participant` + `Prepared` transactions coordinated by `peer_node_id`
    /// by querying `QueryTx` on `peer_name` (never unilaterally aborting before checking).
    pub async fn recover_unresolved_txs_for_peer(&self, peer_name: &str, peer_node_id: [u8; 16]) {
        let _ = self
            .peer_state
            .prune_resolved_txs(RESOLVED_TX_MAX_AGE_SECS, unix_now_secs());

        let Some(pt) = self.transport() else {
            return;
        };
        if !pt.is_connected(peer_name) {
            return;
        }
        let Ok(all_txs) = self.peer_state.list_txs() else {
            return;
        };
        for tx in all_txs {
            if self.cancel.is_cancelled() {
                break;
            }
            if tx.role != TxRole::Participant
                || tx.state != TxState::Prepared
                || tx.coordinator_node_id != peer_node_id
            {
                continue;
            }
            let req = QueryTxRequest { tx_id: tx.tx_id };
            match tokio::time::timeout(
                Duration::from_secs(5),
                rpc_query_tx(&pt, peer_name, &req),
            )
            .await
            {
                Ok(Ok(resp)) if resp.ok => {
                    // Re-check journal state before acting in case Commit/Abort resolved tx
                    // concurrently while QueryTx was in flight.
                    let still_prepared = matches!(
                        self.peer_state.get_tx(tx.tx_id),
                        Ok(Some(ref cur)) if cur.state == TxState::Prepared
                    );
                    if !still_prepared {
                        continue;
                    }
                    match resp.decision {
                        WireTxDecision::Committed => {
                            if let Err(err) = self
                                .apply_participant_commit(&tx, unix_now_secs(), Some(peer_name))
                                .await
                            {
                                tracing::error!(
                                    peer = %peer_name,
                                    tx = %hex::encode(tx.tx_id),
                                    error = %err,
                                    "failed to replay committed 2PC tx during recovery"
                                );
                            }
                        }
                        WireTxDecision::Aborted | WireTxDecision::Unknown => {
                            self.apply_participant_abort(&tx).await;
                        }
                    }
                }
                _ => {
                    tracing::debug!(
                        peer = %peer_name,
                        tx = %hex::encode(tx.tx_id),
                        "QueryTx recovery deferred until next reconnect"
                    );
                }
            }
        }
    }
}

fn prep_err(
    status: PrepareMutationStatus,
    peer_epoch: Option<u64>,
    msg: impl Into<String>,
) -> PrepareMutationResponse {
    PrepareMutationResponse {
        ok: false,
        status,
        holder_node_id: None,
        peer_max_seq: None,
        peer_epoch,
        message: Some(msg.into()),
    }
}

fn two_pc_err_metric_label(err: &SyncOpError) -> &'static str {
    match err {
        SyncOpError::Offline503(_) => "aborted",
        SyncOpError::Timeout503(_) => "timeout",
        SyncOpError::Conflict409(_) => "conflict",
        SyncOpError::Storage(StorageError::RepoAlreadyExists(_)) => "conflict",
        SyncOpError::Storage(_) => "aborted",
    }
}

async fn rpc_prepare_mutation(
    pt: &PeerTransport,
    peer_name: &str,
    req: &PrepareMutationRequest,
    put_config_bytes: Option<Bytes>,
) -> Result<PrepareMutationResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    write_frame_header(&mut send, PeerOp::PrepareMutation, req).await?;
    if let Some(bytes) = put_config_bytes {
        send.write_all(&bytes).await.map_err(WireError::from)?;
    }
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::PrepareMutation).await?)
}

async fn rpc_commit_mutation(
    pt: &PeerTransport,
    peer_name: &str,
    req: &CommitMutationRequest,
) -> Result<CommitMutationResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    write_frame_header(&mut send, PeerOp::CommitMutation, req).await?;
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::CommitMutation).await?)
}

async fn rpc_abort_mutation(
    pt: &PeerTransport,
    peer_name: &str,
    req: &AbortMutationRequest,
) -> Result<AbortMutationResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    write_frame_header(&mut send, PeerOp::AbortMutation, req).await?;
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::AbortMutation).await?)
}

async fn rpc_query_tx(
    pt: &PeerTransport,
    peer_name: &str,
    req: &QueryTxRequest,
) -> Result<QueryTxResponse, PeerError> {
    let (mut send, mut recv) = pt.open_bi(peer_name).await?;
    write_frame_header(&mut send, PeerOp::QueryTx, req).await?;
    send.finish().map_err(|_| PeerError::NotConnected)?;
    Ok(read_typed_frame(&mut recv, PeerOp::QueryTx).await?)
}
