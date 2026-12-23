//! CLI subcommands for peer setup, status, resync, break-glass standalone mode,
//! and peer rebootstrap (`megarest peer ...`).

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use crate::http::install_crypto_provider;
use crate::http::ranges::format_rfc3339_ns;
use crate::peer::{PeerKeyAlg, generate_self_signed_peer_cert, write_peer_cert_files};
use crate::storage::peer_state::PeerStateStore;

use super::cfgtool::write_table;
use super::hash::read_password_from_reader;

pub const CONFIRM_BREAK_GLASS: &str = "ENABLE STANDALONE MODE";
pub const CONFIRM_REBOOTSTRAP: &str = "REBOOTSTRAP FROM PEER";

#[derive(Debug, Clone, Args)]
pub struct PeerArgs {
    #[command(subcommand)]
    pub command: PeerCommand,
}

#[derive(Debug, Clone, Args, Default)]
pub struct PeerConnArgs {
    /// Mounted storage base path containing `.peer-state.redb`
    #[arg(long, env = "MEGAREST_BASE_PATH", default_value = "/var/lib/megarest")]
    pub base_path: PathBuf,
    /// Running Admin UI base URL (e.g., `http://127.0.0.1:9000` or `http://127.0.0.1:8080/admin`)
    #[arg(long, env = "MEGAREST_ADMIN_URL")]
    pub admin_url: Option<String>,
    /// Admin UI operator username when connecting to `--admin-url`
    #[arg(long, env = "MEGAREST_ADMIN_USER", default_value = "admin")]
    pub admin_user: String,
    /// Admin UI operator password when connecting to `--admin-url` (prompts/stdin if omitted)
    #[arg(long, env = "MEGAREST_ADMIN_PASSWORD")]
    pub admin_password: Option<String>,
    /// Output JSON instead of human-readable text
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PeerCommand {
    /// Generate a pinned self-signed ML-DSA-65/87 mTLS identity certificate and private key
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "ml-dsa-65")]
        alg: String,
        #[arg(long, default_value = "megarest-peer")]
        cn: String,
        #[arg(long, default_value_t = 7300)]
        days: u32,
        #[arg(long)]
        force: bool,
    },
    /// Initialize `$MEGAREST_BASE_PATH/.peer-state.redb` on a mounted storage pool
    Init {
        /// Mounted storage base path
        #[arg(
            long,
            env = "MEGAREST_BASE_PATH",
            default_value = "/var/lib/megarest"
        )]
        base_path: PathBuf,
    },
    /// Show peer replication status (live via `--admin-url`, or offline `.peer-state.redb`)
    Status {
        #[command(flatten)]
        conn: PeerConnArgs,
    },
    /// Trigger an immediate peer reconciliation/resync (optionally for one `GROUP/REPO`)
    Resync {
        /// Optional `GROUP/REPO` target; omit to resync all replicated repositories
        target: Option<String>,
        #[command(flatten)]
        conn: PeerConnArgs,
    },
    /// Fence replication and enter break-glass standalone mode (`cluster_epoch += 1`)
    BreakGlass {
        /// Must match `"ENABLE STANDALONE MODE"`
        #[arg(long, default_value = "")]
        confirm: String,
        #[command(flatten)]
        conn: PeerConnArgs,
    },
    /// Reset cursors (and optionally adopt a new epoch) to rebootstrap cleanly from the peer
    Rebootstrap {
        /// Must match `"REBOOTSTRAP FROM PEER"`
        #[arg(long, default_value = "")]
        confirm: String,
        /// Optional target `cluster_epoch` to adopt from the surviving peer
        #[arg(long)]
        epoch: Option<u64>,
        /// Perform offline reset directly against `$MEGAREST_BASE_PATH/.peer-state.redb`
        #[arg(long)]
        offline: bool,
        #[command(flatten)]
        conn: PeerConnArgs,
    },
}

fn fmt_unix(ts: u64) -> String {
    if ts == 0 {
        "-".to_string()
    } else {
        format_rfc3339_ns((ts as i64).saturating_mul(1_000_000_000))
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                utf8_percent_encode(k, NON_ALPHANUMERIC),
                utf8_percent_encode(v, NON_ALPHANUMERIC)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_origin(base_url: &str) -> anyhow::Result<String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let Some(scheme_end) = trimmed.find("://") else {
        bail!("invalid --admin-url {base_url:?}: expected http:// or https:// URL");
    };
    let rest_start = scheme_end + 3;
    let host_end = trimmed[rest_start..]
        .find('/')
        .map(|i| rest_start + i)
        .unwrap_or(trimmed.len());
    if host_end <= rest_start {
        bail!("invalid --admin-url {base_url:?}: missing host");
    }
    Ok(trimmed[..host_end].to_string())
}

struct AdminSession {
    client: reqwest::Client,
    base_url: String,
    origin: String,
    cookie: String,
}

impl AdminSession {
    async fn login<R: BufRead>(
        conn: &PeerConnArgs,
        admin_url: &str,
        stdin_is_tty: bool,
        reader: &mut R,
        err_out: &mut dyn Write,
    ) -> anyhow::Result<Self> {
        install_crypto_provider();
        let base_url = admin_url.trim().trim_end_matches('/').to_string();
        let origin = parse_origin(&base_url)?;
        let password = match &conn.admin_password {
            Some(pw) => pw.clone(),
            None => read_password_from_reader(stdin_is_tty, reader, err_out)
                .map_err(anyhow::Error::msg)?,
        };

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .use_rustls_tls()
            .build()
            .context("build HTTP client for admin UI")?;

        let body = form_encode(&[("username", &conn.admin_user), ("password", &password)]);
        let resp = client
            .post(format!("{base_url}/login"))
            .header(reqwest::header::ORIGIN, &origin)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .with_context(|| format!("logging into admin UI at {base_url}"))?;

        let status = resp.status();
        let mut session_cookie = None;
        let cookie_prefix = format!("{}=", crate::ui::auth::SESSION_COOKIE_NAME);
        for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
            if let Ok(s) = val.to_str()
                && let Some(kv) = s.split(';').next()
                && kv.trim_start().starts_with(&cookie_prefix)
            {
                session_cookie = Some(kv.trim().to_string());
            }
        }
        if !status.is_redirection() && !status.is_success() {
            let msg = resp.text().await.unwrap_or_default();
            bail!("admin UI login failed ({status}): {}", msg.trim());
        }
        let Some(cookie) = session_cookie else {
            bail!(
                "admin UI login succeeded ({status}) but returned no {} cookie",
                crate::ui::auth::SESSION_COOKIE_NAME
            );
        };

        Ok(Self {
            client,
            base_url,
            origin,
            cookie,
        })
    }

    async fn get_json(&self, path_and_query: &str) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!("{}{}", self.base_url, path_and_query))
            .header(reqwest::header::COOKIE, &self.cookie)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("GET {path_and_query}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            bail!(
                "admin UI request GET {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes).trim()
            );
        }
        serde_json::from_slice(&bytes).context("decode JSON response from admin UI")
    }

    async fn post_form_json(
        &self,
        path_and_query: &str,
        pairs: &[(&str, &str)],
    ) -> anyhow::Result<serde_json::Value> {
        let body = form_encode(pairs);
        let resp = self
            .client
            .post(format!("{}{}", self.base_url, path_and_query))
            .header(reqwest::header::COOKIE, &self.cookie)
            .header(reqwest::header::ORIGIN, &self.origin)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .with_context(|| format!("POST {path_and_query}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            bail!(
                "admin UI request POST {path_and_query} failed ({status}): {}",
                String::from_utf8_lossy(&bytes).trim()
            );
        }
        if bytes.is_empty() {
            return Ok(serde_json::json!({ "ok": true }));
        }
        serde_json::from_slice(&bytes).context("decode JSON response from admin UI")
    }
}

fn render_offline_status<W: Write>(
    store: &PeerStateStore,
    json_mode: bool,
    ansi_color: bool,
    out: &mut W,
) -> anyhow::Result<()> {
    let meta = store.meta();
    let mut cursors = store.list_cursors().map_err(|e| anyhow::anyhow!("{e}"))?;
    cursors.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    if json_mode {
        let cursor_json: Vec<serde_json::Value> = cursors
            .iter()
            .map(|(g, r, c)| {
                serde_json::json!({
                    "group": g,
                    "repo": r,
                    "peer_pulled_seq": c.peer_pulled_seq,
                    "peer_acked_seq": c.peer_acked_seq,
                    "last_full_reconcile_unix": c.last_full_reconcile_unix,
                    "last_sync_unix": c.last_sync_unix,
                    "state": format!("{:?}", c.state),
                })
            })
            .collect();
        let val = serde_json::json!({
            "mode": "offline",
            "path": store.path(),
            "node_id_hex": hex::encode(meta.node_id),
            "cluster_epoch": meta.cluster_epoch,
            "standalone_mode": meta.standalone_mode,
            "init_dev": meta.init_dev,
            "config_version": meta.config_version,
            "config_conflict": meta.config_conflict,
            "ui_users_version": meta.ui_users_version,
            "ui_users_conflict": meta.ui_users_conflict,
            "cursors": cursor_json,
        });
        serde_json::to_writer_pretty(&mut *out, &val)?;
        writeln!(out)?;
        return Ok(());
    }

    writeln!(out, "Peer State (offline: {})", store.path().display())?;
    writeln!(out, "  node_id:           {}", hex::encode(meta.node_id))?;
    writeln!(out, "  cluster_epoch:     {}", meta.cluster_epoch)?;
    writeln!(out, "  standalone_mode:   {}", meta.standalone_mode)?;
    writeln!(
        out,
        "  config_version:    {} (conflict={})",
        meta.config_version, meta.config_conflict
    )?;
    writeln!(
        out,
        "  ui_users_version:  {} (conflict={})",
        meta.ui_users_version, meta.ui_users_conflict
    )?;
    let rows: Vec<Vec<String>> = cursors
        .iter()
        .map(|(g, r, c)| {
            vec![
                format!("{g}/{r}"),
                format!("{:?}", c.state),
                c.peer_pulled_seq.to_string(),
                c.peer_acked_seq.to_string(),
                fmt_unix(c.last_sync_unix),
            ]
        })
        .collect();
    write_table(
        &["Repo", "State", "PulledSeq", "AckedSeq", "LastSync"],
        &rows,
        ansi_color,
        out,
    )?;
    Ok(())
}

fn render_live_status<W: Write>(
    val: &serde_json::Value,
    json_mode: bool,
    ansi_color: bool,
    out: &mut W,
) -> anyhow::Result<()> {
    if json_mode {
        serde_json::to_writer_pretty(&mut *out, val)?;
        writeln!(out)?;
        return Ok(());
    }

    let get_str = |k: &str| val.get(k).and_then(|v| v.as_str()).unwrap_or("-");
    let get_u64 = |k: &str| val.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
    let get_bool = |k: &str| val.get(k).and_then(|v| v.as_bool()).unwrap_or(false);

    writeln!(
        out,
        "Peer Status (enabled={}, role={}, state={})",
        get_bool("replication_enabled"),
        get_str("role"),
        get_str("connection_state"),
    )?;
    writeln!(
        out,
        "  node_id:           {} (epoch={}, standalone={})",
        get_str("node_id_hex"),
        get_u64("cluster_epoch"),
        get_bool("standalone_mode"),
    )?;
    if let Some(peer_id) = val.get("peer_node_id_hex").and_then(|v| v.as_str()) {
        writeln!(
            out,
            "  peer_node_id:      {} (epoch={:?}, url={:?})",
            peer_id,
            val.get("peer_epoch").and_then(|v| v.as_u64()),
            val.get("peer_url").and_then(|v| v.as_str()),
        )?;
    }
    writeln!(
        out,
        "  total_lag:         {} ops / {}",
        get_u64("total_lag_ops"),
        get_str("total_lag_human"),
    )?;
    writeln!(
        out,
        "  config_version:    {} (conflict={})  ui_users_version: {} (conflict={})",
        get_u64("config_epoch"),
        get_bool("config_conflict"),
        get_u64("ui_users_epoch"),
        get_bool("ui_users_conflict"),
    )?;
    if let Some(err) = val.get("last_error").and_then(|v| v.as_str())
        && !err.is_empty()
    {
        writeln!(out, "  last_error:        {err}")?;
    }

    let rows: Vec<Vec<String>> = val
        .get("repos")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    vec![
                        format!(
                            "{}/{}",
                            r.get("group").and_then(|v| v.as_str()).unwrap_or("-"),
                            r.get("repo").and_then(|v| v.as_str()).unwrap_or("-"),
                        ),
                        r.get("state")
                            .and_then(|v| v.as_str())
                            .unwrap_or("-")
                            .to_string(),
                        r.get("peer_pulled_seq")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .to_string(),
                        r.get("peer_acked_seq")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .to_string(),
                        r.get("replication_lag_ops")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .to_string(),
                        r.get("replication_lag_human")
                            .and_then(|v| v.as_str())
                            .unwrap_or("0 B")
                            .to_string(),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    write_table(
        &["Repo", "State", "PulledSeq", "AckedSeq", "LagOps", "LagBytes"],
        &rows,
        ansi_color,
        out,
    )?;
    Ok(())
}

/// Synchronous testable helper for `megarest peer keygen` and `megarest peer init`
/// as well as offline `status` / `break-glass` / `rebootstrap` without an admin URL.
pub fn run_peer_with_io<W: Write>(args: PeerArgs, out: &mut W) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut empty = std::io::Cursor::new(Vec::<u8>::new());
    let mut sink = std::io::sink();
    runtime.block_on(run_peer_async_with_io(
        args,
        false,
        false,
        &mut empty,
        out,
        &mut sink,
    ))
}

/// Full testable async implementation covering both local `.peer-state.redb` operations
/// and live Admin UI `--admin-url` RPC calls.
pub async fn run_peer_async_with_io<R: BufRead, W: Write>(
    args: PeerArgs,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    out: &mut W,
    err_out: &mut dyn Write,
) -> anyhow::Result<()> {
    match args.command {
        PeerCommand::Keygen {
            out_dir,
            alg,
            cn,
            days,
            force,
        } => {
            let parsed_alg: PeerKeyAlg = alg.parse().map_err(anyhow::Error::msg)?;
            let cert = generate_self_signed_peer_cert(parsed_alg, &cn, days)
                .map_err(anyhow::Error::msg)?;
            let (cert_p, key_p) =
                write_peer_cert_files(&out_dir, &cert, force).map_err(anyhow::Error::msg)?;
            writeln!(out, "Generated {} peer identity:", cert.alg.display_name())?;
            writeln!(out, "  certificate: {}", cert_p.display())?;
            writeln!(out, "  private_key: {}", key_p.display())?;
            writeln!(out, "  expires:     {}", cert.info.not_after_rfc3339)?;
            writeln!(out, "  cert_sha256: {}", cert.sha256_hex)?;
            writeln!(out, "\nAdd to peers.toml on remote peers:")?;
            writeln!(out, "  [[peers]]")?;
            writeln!(out, "  name = \"{cn}\"")?;
            writeln!(out, "  cert_sha256 = \"{}\"", cert.sha256_hex)?;
        }
        PeerCommand::Init { base_path } => {
            let store = PeerStateStore::init_on_base_path(&base_path).map_err(|e| {
                anyhow::anyhow!(
                    "initialize cluster peer state in {}: {e}",
                    base_path.display()
                )
            })?;
            let meta = store.meta();
            writeln!(out, "Initialized cluster peer state:")?;
            writeln!(out, "  path:          {}", store.path().display())?;
            writeln!(out, "  node_id:       {}", hex::encode(meta.node_id))?;
            writeln!(out, "  cluster_epoch: {}", meta.cluster_epoch)?;
            writeln!(out, "  init_dev:      {}", meta.init_dev)?;
        }
        PeerCommand::Status { conn } => {
            let ansi_color = stdout_is_tty && !conn.json;
            if let Some(ref url) = conn.admin_url {
                let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
                let val = sess.get_json("/peer?format=json").await?;
                render_live_status(&val, conn.json, ansi_color, out)?;
            } else {
                let store = PeerStateStore::open_existing(&conn.base_path)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                render_offline_status(&store, conn.json, ansi_color, out)?;
            }
        }
        PeerCommand::Resync { target, conn } => {
            if let Some(ref t) = target {
                let Some((g, r)) = t.split_once('/') else {
                    bail!("invalid target {t:?}: expected GROUP/REPO");
                };
                if g.is_empty() || r.is_empty() || r.contains('/') {
                    bail!("invalid target {t:?}: expected GROUP/REPO");
                }
            }
            let Some(ref url) = conn.admin_url else {
                bail!("`megarest peer resync` requires --admin-url (live daemon endpoint)");
            };
            let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
            let repo_val = target.as_deref().unwrap_or("");
            let val = sess
                .post_form_json("/peer/resync?format=json", &[("repo", repo_val)])
                .await?;
            if conn.json {
                serde_json::to_writer_pretty(&mut *out, &val)?;
                writeln!(out)?;
            } else {
                writeln!(
                    out,
                    "Resync complete: repos_checked={}, repos_bootstrapped={}, blobs_fetched={}, bytes_fetched={}",
                    val.get("repos_checked")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    val.get("repos_bootstrapped")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    val.get("blobs_fetched")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    val.get("bytes_fetched")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                )?;
            }
        }
        PeerCommand::BreakGlass { confirm, conn } => {
            if confirm != CONFIRM_BREAK_GLASS {
                bail!("confirmation mismatch: pass --confirm \"{CONFIRM_BREAK_GLASS}\"");
            }
            if let Some(ref url) = conn.admin_url {
                let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
                let val = sess
                    .post_form_json("/peer/break-glass?format=json", &[("confirm", &confirm)])
                    .await?;
                if conn.json {
                    serde_json::to_writer_pretty(&mut *out, &val)?;
                    writeln!(out)?;
                } else {
                    writeln!(
                        out,
                        "Break-glass standalone mode enabled: cluster_epoch={}, standalone_mode={}",
                        val.get("cluster_epoch")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("standalone_mode")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true),
                    )?;
                }
            } else {
                let store = PeerStateStore::open_existing(&conn.base_path)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let meta = store
                    .bump_epoch_standalone()
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if conn.json {
                    serde_json::to_writer_pretty(
                        &mut *out,
                        &serde_json::json!({
                            "mode": "offline",
                            "cluster_epoch": meta.cluster_epoch,
                            "standalone_mode": meta.standalone_mode,
                        }),
                    )?;
                    writeln!(out)?;
                } else {
                    writeln!(
                        out,
                        "Offline break-glass standalone enabled on {}: cluster_epoch={}, standalone_mode={}",
                        store.path().display(),
                        meta.cluster_epoch,
                        meta.standalone_mode
                    )?;
                }
            }
        }
        PeerCommand::Rebootstrap {
            confirm,
            epoch,
            offline,
            conn,
        } => {
            if confirm != CONFIRM_REBOOTSTRAP {
                bail!("confirmation mismatch: pass --confirm \"{CONFIRM_REBOOTSTRAP}\"");
            }
            if offline && conn.admin_url.is_some() {
                bail!("cannot combine --offline with --admin-url");
            }
            if offline {
                let store = PeerStateStore::open_existing(&conn.base_path)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                store
                    .reset_all_cursors_for_rebootstrap()
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let meta = store
                    .update_meta(|m| {
                        if let Some(ep) = epoch {
                            m.cluster_epoch = ep;
                        }
                        m.standalone_mode = false;
                        Ok(())
                    })
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if conn.json {
                    serde_json::to_writer_pretty(
                        &mut *out,
                        &serde_json::json!({
                            "mode": "offline",
                            "cluster_epoch": meta.cluster_epoch,
                            "standalone_mode": meta.standalone_mode,
                            "cursors_reset": true,
                        }),
                    )?;
                    writeln!(out)?;
                } else {
                    writeln!(
                        out,
                        "Offline rebootstrap prepared on {}: cluster_epoch={}, standalone_mode={} (cursors reset to Bootstrapping)",
                        store.path().display(),
                        meta.cluster_epoch,
                        meta.standalone_mode
                    )?;
                }
            } else {
                let Some(ref url) = conn.admin_url else {
                    bail!(
                        "`megarest peer rebootstrap` requires --admin-url for online rebootstrap, or --offline to reset local state on disk"
                    );
                };
                let sess = AdminSession::login(&conn, url, stdin_is_tty, reader, err_out).await?;
                let epoch_str = epoch.map(|e| e.to_string()).unwrap_or_default();
                let val = if epoch.is_some() {
                    sess.post_form_json(
                        "/peer/rebootstrap?format=json",
                        &[("confirm", &confirm), ("epoch", &epoch_str)],
                    )
                    .await?
                } else {
                    sess.post_form_json("/peer/rebootstrap?format=json", &[("confirm", &confirm)])
                        .await?
                };
                if conn.json {
                    serde_json::to_writer_pretty(&mut *out, &val)?;
                    writeln!(out)?;
                } else if let Some(groups) = val.get("groups").and_then(|v| v.as_array()) {
                    writeln!(
                        out,
                        "Rebootstrap complete: groups={}, cluster_epoch={}",
                        groups.len(),
                        val.get("cluster_epoch")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                    )?;
                } else {
                    writeln!(
                        out,
                        "Rebootstrap complete: repos_checked={}, repos_bootstrapped={}, blobs_fetched={}, bytes_fetched={}",
                        val.get("repos_checked")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("repos_bootstrapped")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("blobs_fetched")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        val.get("bytes_fetched")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub fn run_peer(args: PeerArgs) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let stdin_tty = std::io::stdin().is_terminal();
    let stdout_tty = std::io::stdout().is_terminal();
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    runtime.block_on(run_peer_async_with_io(
        args,
        stdin_tty,
        stdout_tty,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    ))
}
