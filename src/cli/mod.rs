//! CLI subcommand implementations (`hash`, `migrate-config`, `config`, `ui-user`, `snapshot`, `copy`, `reindex`, `verify`, `peer`).

pub mod cfgtool;
pub mod copy;
pub mod hash;
pub mod peer;
pub mod snapshot;
pub mod ui_user;

#[cfg(test)]
mod tests;

use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};

use crate::auth::migrate::migrate_go_config;
use crate::storage::verify::{reindex_repo_dir, verify_repo_dir_with_concurrency};

/// Testable implementation of `megarest migrate-config`.
pub fn run_migrate_config_with_io<W: Write, E: Write>(
    input: &Path,
    output: Option<&Path>,
    to_stdout: bool,
    skip_sha1: bool,
    out: &mut W,
    err_out: &mut E,
) -> anyhow::Result<()> {
    if output.is_some() && to_stdout {
        bail!("cannot specify both -o/--output and --stdout");
    }

    let raw = std::fs::read_to_string(input)
        .with_context(|| format!("read legacy Go config {}", input.display()))?;
    let report = migrate_go_config(&raw).map_err(anyhow::Error::msg)?;

    for w in &report.warnings {
        writeln!(err_out, "warning: {w}")?;
    }

    if !report.sha1_users.is_empty() {
        writeln!(
            err_out,
            "warning: omitted {} user(s) with legacy SHA-1 password_hash (bcrypt required):",
            report.sha1_users.len()
        )?;
        for u in &report.sha1_users {
            writeln!(err_out, "  - {u}")?;
        }
        if !skip_sha1 {
            bail!(
                "refusing to emit config without {} legacy SHA-1 user(s); reset them with `megarest config ... passwd` or pass --skip-sha1",
                report.sha1_users.len()
            );
        }
    }

    if let Some(out_path) = output {
        cfgtool::save_config_atomic(out_path, &report.config)?;
        writeln!(
            err_out,
            "migrated config written to {}",
            out_path.display()
        )?;
    } else {
        let mut rendered =
            toml::to_string_pretty(&report.config).context("serialize migrated config.toml")?;
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        out.write_all(rendered.as_bytes())?;
    }
    Ok(())
}

/// CLI entrypoint for `megarest migrate-config <old-toml> [-o <new-toml> | --stdout] [--skip-sha1]`.
pub fn run_migrate_config(
    input: &Path,
    output: Option<&Path>,
    to_stdout: bool,
    skip_sha1: bool,
) -> anyhow::Result<()> {
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    run_migrate_config_with_io(input, output, to_stdout, skip_sha1, &mut stdout, &mut stderr)
}

/// CLI entrypoint for `megarest reindex <repo-dir> [--verify]`.
pub fn run_reindex(repo_dir: &Path, verify: bool) -> anyhow::Result<()> {
    let (res, report_opt) = reindex_repo_dir(repo_dir, verify)
        .with_context(|| format!("reindex {}", repo_dir.display()))?;
    println!(
        "reindexed {}: packs={} max_vol_id={} logical_bytes={} apparent_bytes={} snapshot_count={} active_vol_id={} active_offset={}",
        repo_dir.display(),
        res.stats.pack_count,
        res.max_vol_id,
        res.stats.logical_bytes,
        res.stats.apparent_bytes,
        res.stats.snapshot_count,
        res.watermark.active_vol_id,
        res.watermark.active_vol_offset,
    );
    if let Some(report) = report_opt {
        println!(
            "verified: blobs={} locks={} bytes={} corrupt={}",
            report.blobs_verified,
            report.locks_verified,
            report.bytes_verified,
            report.corrupt_count()
        );
        if !report.corrupt_items.is_empty() {
            for item in &report.corrupt_items {
                eprintln!("CORRUPT: {item}");
            }
            bail!(
                "verification failed with {} corrupt item(s)",
                report.corrupt_items.len()
            );
        }
    }
    Ok(())
}

/// CLI entrypoint for `megarest verify <repo-dir> [--concurrency N]`.
pub fn run_verify(repo_dir: &Path, concurrency: usize) -> anyhow::Result<()> {
    if concurrency == 0 {
        bail!("--concurrency must be >= 1");
    }
    let report = verify_repo_dir_with_concurrency(repo_dir, concurrency)
        .with_context(|| format!("verify {}", repo_dir.display()))?;
    println!(
        "verified {}: blobs={} locks={} bytes={} corrupt={}",
        repo_dir.display(),
        report.blobs_verified,
        report.locks_verified,
        report.bytes_verified,
        report.corrupt_count()
    );
    if !report.corrupt_items.is_empty() {
        for item in &report.corrupt_items {
            eprintln!("CORRUPT: {item}");
        }
        bail!(
            "verification failed with {} corrupt item(s)",
            report.corrupt_items.len()
        );
    }
    Ok(())
}
