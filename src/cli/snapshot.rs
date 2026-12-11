//! CLI subcommands for managed `bcachefs` subvolumes and read-only snapshots
//! (`megarest snapshot {list, create, restore, delete, init-group}`).

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::bail;
use clap::{Args, Subcommand};
use tokio_util::sync::CancellationToken;

use crate::config::{
    BcachefsSnapshotMode, Config, StorageConfig, human_bytes, parse_bytes, validate_pack_target_size,
};
use crate::http::ranges::format_rfc3339_ns;
use crate::storage::bcachefs::{BcachefsBackend, KernelBcachefsBackend};
use crate::storage::multi_repo::StorageManager;

use super::cfgtool::write_table;

#[derive(Debug, Clone, Args)]
pub struct SnapshotArgs {
    #[arg(
        long = "base-path",
        global = true,
        env = "MEGAREST_BASE_PATH",
        default_value = "/var/lib/megarest",
        help = "Root storage base path ($MEGAREST_BASE_PATH)"
    )]
    pub base_path: PathBuf,

    #[arg(long = "json", global = true, help = "Output as JSON")]
    pub json: bool,

    #[command(subcommand)]
    pub command: SnapshotSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum SnapshotSubcommand {
    /// List read-only snapshots and cached CoW byte accounting for a group
    List { group: String },
    /// Create an immediate read-only bcachefs subvolume snapshot for a group
    Create { group: String },
    /// Restore a repository from a read-only snapshot using FICLONE reflinks
    Restore {
        group: String,
        snapshot: String,
        repo: String,
        #[arg(long, help = "Target repository name to create in the same group")]
        target: String,
        #[arg(long, help = "Optional pack target size override for index rebuild")]
        pack_target_size: Option<String>,
    },
    /// Destroy a read-only bcachefs snapshot subvolume
    Delete { group: String, snapshot: String },
    /// Migrate an existing plain group directory into a bcachefs subvolume while idle
    InitGroup { group: String },
}

fn fmt_unix(ts: u64) -> String {
    if ts == 0 {
        "-".to_string()
    } else {
        format_rfc3339_ns((ts as i64).saturating_mul(1_000_000_000))
    }
}

/// Testable async implementation allowing an explicit `BcachefsBackend` (kernel or mock).
pub async fn run_snapshot_with_backend<W: Write>(
    args: SnapshotArgs,
    mode: BcachefsSnapshotMode,
    default_pack_target_size: u64,
    backend: Arc<dyn BcachefsBackend>,
    ansi_color: bool,
    out: &mut W,
) -> anyhow::Result<()> {
    let storage_cfg = StorageConfig {
        base_path: args.base_path.clone(),
        pack_target_size: default_pack_target_size,
        bcachefs_snapshots: mode,
        ..StorageConfig::default()
    };
    let cancel = CancellationToken::new();
    let storage = Arc::new(
        StorageManager::open_with_bcachefs_backend(storage_cfg, cancel, backend)
            .map_err(|e| anyhow::anyhow!("{e}"))?,
    );

    let res: anyhow::Result<()> = async {
        match args.command {
            SnapshotSubcommand::List { group } => {
                let status = storage
                    .snapshots()
                    .list_group_snapshots(&group)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if args.json {
                    serde_json::to_writer_pretty(&mut *out, &status)?;
                    writeln!(out)?;
                } else {
                    writeln!(
                        out,
                        "Group: {}  Subvolume: {}  Snapshots: {}  Total Exclusive CoW: {}",
                        status.group,
                        status.is_subvolume,
                        status.snapshots.len(),
                        human_bytes(status.total_exclusive_bytes),
                    )?;
                    let rows: Vec<Vec<String>> = status
                        .snapshots
                        .iter()
                        .map(|s| {
                            vec![
                                s.name.clone(),
                                fmt_unix(s.created_unix),
                                human_bytes(s.exclusive_bytes),
                                human_bytes(s.cumulative_bytes),
                                s.repos.join(","),
                            ]
                        })
                        .collect();
                    write_table(
                        &["Snapshot", "Created (UTC)", "Exclusive", "Cumulative", "Repos"],
                        &rows,
                        ansi_color,
                        out,
                    )?;
                }
            }
            SnapshotSubcommand::Create { group } => {
                let entry = storage
                    .snapshots()
                    .take_snapshot(&group, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if args.json {
                    serde_json::to_writer_pretty(&mut *out, &entry)?;
                    writeln!(out)?;
                } else {
                    writeln!(
                        out,
                        "Created snapshot {}/{} (exclusive={}, repos={:?})",
                        group,
                        entry.name,
                        human_bytes(entry.exclusive_bytes),
                        entry.repos
                    )?;
                }
            }
            SnapshotSubcommand::Restore {
                group,
                snapshot,
                repo,
                target,
                pack_target_size,
            } => {
                let pts = match pack_target_size {
                    Some(raw) => {
                        let b = parse_bytes(&raw).map_err(anyhow::Error::msg)?;
                        validate_pack_target_size(b).map_err(anyhow::Error::msg)?;
                        b
                    }
                    None => default_pack_target_size,
                };
                let outcome = storage
                    .snapshots()
                    .restore_repo_from_snapshot(
                        &storage,
                        &group,
                        &snapshot,
                        &repo,
                        &target,
                        pts,
                        None,
                        false,
                        None,
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if args.json {
                    serde_json::to_writer_pretty(&mut *out, &outcome)?;
                    writeln!(out)?;
                } else {
                    writeln!(
                        out,
                        "Restored {}/{}/{} -> {}/{} ({} reflinked, {} copied, {}, logical_bytes={}, seq={})",
                        outcome.source_group,
                        outcome.source_snapshot,
                        outcome.source_repo,
                        outcome.source_group,
                        outcome.target_repo,
                        outcome.files_reflinked,
                        outcome.files_copied,
                        human_bytes(outcome.total_bytes),
                        human_bytes(outcome.stats.logical_bytes),
                        outcome.max_local_seq,
                    )?;
                }
            }
            SnapshotSubcommand::Delete { group, snapshot } => {
                storage
                    .snapshots()
                    .delete_snapshot(&group, &snapshot)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if args.json {
                    serde_json::to_writer_pretty(
                        &mut *out,
                        &serde_json::json!({ "deleted": format!("{group}/{snapshot}") }),
                    )?;
                    writeln!(out)?;
                } else {
                    writeln!(out, "Deleted snapshot {group}/{snapshot}")?;
                }
            }
            SnapshotSubcommand::InitGroup { group } => {
                if !storage.snapshots().is_enabled() {
                    bail!(
                        "bcachefs snapshots are not enabled on {} (check filesystem type or MEGAREST_BCACHEFS_SNAPSHOTS)",
                        args.base_path.display()
                    );
                }
                let outcome = storage
                    .snapshots()
                    .init_group_subvolume(&group, storage.local())
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if args.json {
                    serde_json::to_writer_pretty(&mut *out, &outcome)?;
                    writeln!(out)?;
                } else {
                    writeln!(out, "init-group {group}: {outcome:?}")?;
                }
            }
        }
        Ok(())
    }
    .await;

    storage.shutdown().await;
    res
}

/// CLI entrypoint for `megarest snapshot ...`.
pub fn run_snapshot(args: SnapshotArgs) -> anyhow::Result<()> {
    let env_cfg = Config::from_env().unwrap_or_default();
    let mode = env_cfg.storage.bcachefs_snapshots;
    let pts = env_cfg.storage.pack_target_size;
    let ansi_color = std::io::stdout().is_terminal() && !args.json;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut stdout = std::io::stdout().lock();
    runtime.block_on(run_snapshot_with_backend(
        args,
        mode,
        pts,
        Arc::new(KernelBcachefsBackend),
        ansi_color,
        &mut stdout,
    ))
}
