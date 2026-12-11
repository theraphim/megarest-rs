//! CLI management tool for `ui-users.toml` (`megarest ui-user ...`) across local files
//! and S3-backed `ConfigStore`.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use clap::{Args, Subcommand};

use crate::config::Config;
use crate::config_store::{ConfigStore, ConfigStoreError, ConfigTarget, ConfigValidator, atomic_write_file};
use crate::storage::unix_now_secs;
use crate::ui::users::{UiUserFileEntry, UiUsersFileDoc, UiUsersTable, normalize_username};

use super::cfgtool::write_table;
use super::hash::{
    DEFAULT_BCRYPT_COST, hash_password_stdio, hash_password_str, read_password_from_reader,
    validate_bcrypt_cost,
};

#[derive(Debug, Clone, Args)]
pub struct UiUserArgs {
    #[arg(
        long = "file",
        global = true,
        env = "MEGAREST_UI_USERS_FILE",
        default_value = "/etc/megarest/ui-users.toml",
        help = "Path to UI operator credential file (ui-users.toml)"
    )]
    pub file: PathBuf,

    #[arg(long = "json", global = true, help = "Output as JSON")]
    pub json: bool,

    #[command(subcommand)]
    pub command: UiUserSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum UiUserSubcommand {
    /// List configured UI operators
    List,
    /// Add a UI operator (reads password interactively or from stdin)
    Add {
        username: String,
        #[arg(long, default_value_t = DEFAULT_BCRYPT_COST, help = "bcrypt cost (4..=31)")]
        cost: u32,
    },
    /// Remove a UI operator
    Remove { username: String },
    /// Update a UI operator's password (reads password interactively or from stdin)
    Passwd {
        username: String,
        #[arg(long, default_value_t = DEFAULT_BCRYPT_COST, help = "bcrypt cost (4..=31)")]
        cost: u32,
    },
}

fn validate_ui_username(name: &str) -> anyhow::Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || name != trimmed {
        bail!("username must be non-empty without leading/trailing whitespace");
    }
    if trimmed.chars().any(|c| c.is_ascii_control()) || trimmed.contains(':') {
        bail!("username contains disallowed control characters or ':'");
    }
    Ok(trimmed.to_string())
}

fn sort_ui_users(doc: &mut UiUsersFileDoc) {
    doc.users.sort_by_key(|u| normalize_username(&u.username));
}

fn prepare_ui_password(
    cmd: &UiUserSubcommand,
    hash_prompt: &mut dyn FnMut(u32) -> anyhow::Result<String>,
) -> anyhow::Result<Option<String>> {
    match cmd {
        UiUserSubcommand::Add { cost, .. } | UiUserSubcommand::Passwd { cost, .. } => {
            Ok(Some(hash_prompt(*cost)?))
        }
        UiUserSubcommand::List | UiUserSubcommand::Remove { .. } => Ok(None),
    }
}

fn apply_ui_user_command(
    doc: &mut UiUsersFileDoc,
    cmd: &UiUserSubcommand,
    prepared_hash: Option<&str>,
    json_mode: bool,
    ansi_color: bool,
    out: &mut dyn Write,
) -> anyhow::Result<bool> {
    let dirty = match cmd {
        UiUserSubcommand::List => {
            sort_ui_users(doc);
            if json_mode {
                let items: Vec<serde_json::Value> = doc
                    .users
                    .iter()
                    .map(|u| {
                        serde_json::json!({
                            "username": u.username,
                            "canonical": normalize_username(&u.username),
                            "hash_type": if u.password_hash.starts_with("$2") { "bcrypt" } else { "unknown" },
                        })
                    })
                    .collect();
                serde_json::to_writer_pretty(&mut *out, &items)?;
                writeln!(out)?;
            } else {
                let rows: Vec<Vec<String>> = doc
                    .users
                    .iter()
                    .map(|u| {
                        vec![
                            u.username.clone(),
                            if u.password_hash.starts_with("$2") {
                                "bcrypt".to_string()
                            } else {
                                "unknown".to_string()
                            },
                        ]
                    })
                    .collect();
                write_table(&["Username", "Hash Type"], &rows, ansi_color, out)?;
            }
            false
        }
        UiUserSubcommand::Add { username, .. } => {
            let clean = validate_ui_username(username)?;
            let canon = normalize_username(&clean);
            if doc
                .users
                .iter()
                .any(|u| normalize_username(&u.username) == canon)
            {
                bail!("UI operator {clean:?} already exists");
            }
            let hash = prepared_hash
                .ok_or_else(|| anyhow::anyhow!("missing prepared password hash"))?
                .to_string();
            doc.users.push(UiUserFileEntry {
                username: clean.clone(),
                password_hash: hash,
            });
            writeln!(out, "Added UI operator {clean:?}")?;
            true
        }
        UiUserSubcommand::Remove { username } => {
            let canon = normalize_username(username);
            let before = doc.users.len();
            doc.users.retain(|u| normalize_username(&u.username) != canon);
            if doc.users.len() == before {
                bail!("UI operator {:?} not found", username.trim());
            }
            writeln!(out, "Removed UI operator {:?}", username.trim())?;
            true
        }
        UiUserSubcommand::Passwd { username, .. } => {
            let canon = normalize_username(username);
            let Some(entry) = doc
                .users
                .iter_mut()
                .find(|u| normalize_username(&u.username) == canon)
            else {
                bail!("UI operator {:?} not found", username.trim());
            };
            entry.password_hash = prepared_hash
                .ok_or_else(|| anyhow::anyhow!("missing prepared password hash"))?
                .to_string();
            writeln!(out, "Updated password for UI operator {:?}", entry.username)?;
            true
        }
    };

    if dirty {
        sort_ui_users(doc);
        UiUsersTable::from_doc(doc).map_err(anyhow::Error::msg)?;
    }
    Ok(dirty)
}

fn load_ui_users_local(path: &Path, create_if_missing: bool) -> anyhow::Result<UiUsersFileDoc> {
    match std::fs::read_to_string(path) {
        Ok(text) => UiUsersFileDoc::parse(&text).map_err(anyhow::Error::msg),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
            Ok(UiUsersFileDoc::default())
        }
        Err(e) => bail!("read {}: {e}", path.display()),
    }
}

/// Testable local-file runner for `megarest ui-user ...`.
pub fn run_ui_user_with_io<R: BufRead>(
    args: UiUserArgs,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut prompt_hash = |cost: u32| -> anyhow::Result<String> {
        let c = validate_bcrypt_cost(cost).map_err(anyhow::Error::msg)?;
        let pw =
            read_password_from_reader(stdin_is_tty, reader, err_out).map_err(anyhow::Error::msg)?;
        hash_password_str(&pw, c).map_err(anyhow::Error::msg)
    };
    run_ui_user_inner(args, stdout_is_tty, &mut prompt_hash, out)
}

fn run_ui_user_inner(
    args: UiUserArgs,
    stdout_is_tty: bool,
    hash_prompt: &mut dyn FnMut(u32) -> anyhow::Result<String>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let create_if_missing = matches!(args.command, UiUserSubcommand::Add { .. });
    let mut doc = load_ui_users_local(&args.file, create_if_missing)?;
    let prepared = prepare_ui_password(&args.command, hash_prompt)?;
    let ansi_color = stdout_is_tty && !args.json;
    let mut buf = Vec::new();
    let dirty = apply_ui_user_command(
        &mut doc,
        &args.command,
        prepared.as_deref(),
        args.json,
        ansi_color,
        &mut buf,
    )?;

    if dirty {
        if let Some(ref mut meta) = doc.meta {
            meta.version = meta.version.saturating_add(1);
            meta.updated_unix = unix_now_secs();
        }
        let mut rendered = doc.to_toml_pretty().map_err(anyhow::Error::msg)?;
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        atomic_write_file(&args.file, rendered.as_bytes(), 0o640).map_err(anyhow::Error::msg)?;
    }
    out.write_all(&buf)?;
    Ok(())
}

/// Async ConfigStore-backed runner for `megarest ui-user ...` (supports Local, QUIC, and S3).
pub async fn run_ui_user_with_store<R: BufRead>(
    args: UiUserArgs,
    store: &ConfigStore,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> anyhow::Result<()> {
    let mut prompt_hash = |cost: u32| -> anyhow::Result<String> {
        let c = validate_bcrypt_cost(cost).map_err(anyhow::Error::msg)?;
        let pw =
            read_password_from_reader(stdin_is_tty, reader, err_out).map_err(anyhow::Error::msg)?;
        hash_password_str(&pw, c).map_err(anyhow::Error::msg)
    };
    let prepared = prepare_ui_password(&args.command, &mut prompt_hash)?;
    let ansi_color = stdout_is_tty && !args.json;

    if matches!(args.command, UiUserSubcommand::List) {
        let mut doc = match store.load(ConfigTarget::UiUsers).await {
            Ok(snap) => UiUsersFileDoc::parse(&snap.raw_toml).map_err(anyhow::Error::msg)?,
            Err(ConfigStoreError::NotFound(_)) => UiUsersFileDoc::default(),
            Err(e) => bail!("{e}"),
        };
        let _ = apply_ui_user_command(
            &mut doc,
            &args.command,
            None,
            args.json,
            ansi_color,
            out,
        )?;
        return Ok(());
    }

    let cmd = args.command.clone();
    let json = args.json;
    let mut rendered_buf = Vec::new();
    store
        .update_ui_users(3, |doc| {
            rendered_buf.clear();
            apply_ui_user_command(
                doc,
                &cmd,
                prepared.as_deref(),
                json,
                ansi_color,
                &mut rendered_buf,
            )
            .map_err(|e| ConfigStoreError::Validation(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    out.write_all(&rendered_buf)?;
    Ok(())
}

/// CLI entrypoint for `megarest ui-user ...` (auto-routes to S3 ConfigStore when configured).
pub fn run_ui_user(args: UiUserArgs) -> anyhow::Result<()> {
    let stdout_is_tty = std::io::stdout().is_terminal();
    let app_cfg = Config::from_env().ok();
    if let Some(ref cfg) = app_cfg
        && let Some(ref s3_cfg) = cfg.config_s3
    {
        let validator = ConfigValidator::new(
            cfg.storage.base_path.clone(),
            cfg.storage.pack_target_size,
            Some(s3_cfg.clone()),
        );
        let store = ConfigStore::s3_from_config(s3_cfg, validator)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let stdin_tty = std::io::stdin().is_terminal();
        let mut stdin = std::io::stdin().lock();
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        return runtime.block_on(run_ui_user_with_store(
            args,
            &store,
            stdin_tty,
            stdout_is_tty,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        ));
    }

    let mut prompt_hash = |cost: u32| -> anyhow::Result<String> {
        hash_password_stdio(cost).map_err(anyhow::Error::msg)
    };
    let mut stdout = std::io::stdout().lock();
    run_ui_user_inner(args, stdout_is_tty, &mut prompt_hash, &mut stdout)
}
