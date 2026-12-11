use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "megarest",
    version,
    about = "Multi-group restic/rustic REST backend with disposable redb index and S3 support"
)]
struct Cli {
    /// Optional environment file loaded before starting `serve` (when no subcommand is given)
    #[arg(long = "env-file", alias = "config")]
    env_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the HTTP/HTTPS storage & Admin UI daemon (default when no subcommand is given)
    Serve {
        /// Optional environment file (MEGAREST_* key=value lines) loaded before env overrides
        #[arg(long = "env-file", alias = "config")]
        env_file: Option<PathBuf>,
    },
    /// Generate a bcrypt password hash for config.toml or ui-users.toml
    Hash {
        /// Bcrypt work factor (4..=31)
        #[arg(long, default_value_t = megarest::cli::hash::DEFAULT_BCRYPT_COST)]
        cost: u32,
        /// Password to hash (discouraged: prefer interactive TTY prompt or stdin)
        password: Option<String>,
    },
    /// Convert legacy Go megarest PascalCase config.toml to snake_case TOML
    MigrateConfig {
        /// Legacy Go config.toml path
        input: PathBuf,
        /// Destination config.toml path
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Print migrated TOML to stdout
        #[arg(long)]
        stdout: bool,
        /// Omit legacy SHA-1 users cleanly instead of failing until passwords are reset
        #[arg(long)]
        skip_sha1: bool,
    },
    /// Manage users and groups in config.toml
    Config(megarest::cli::cfgtool::ConfigArgs),
    /// Copy missing objects between two restic REST repositories
    Copy {
        /// Source repository URL (supports user[:pass]@host; or MEGAREST_COPY_SRC_PASS)
        source: String,
        /// Destination repository URL (supports user[:pass]@host; or MEGAREST_COPY_DST_PASS)
        dest: String,
        /// Maximum concurrent object transfers
        #[arg(long, short = 'j', default_value_t = 8)]
        concurrency: usize,
        /// Verify SHA-256 of each downloaded object before uploading
        #[arg(long)]
        verify: bool,
        /// Initialize destination repository via POST ?create=true if needed
        #[arg(long)]
        create: bool,
    },
    /// Rebuild <repo-dir>/index.redb offline from packs/*.mrpk and deletes.log
    Reindex {
        /// Path to local repository directory containing packs/
        repo_dir: PathBuf,
        /// Also verify SHA-256 of all live objects after rebuilding
        #[arg(long)]
        verify: bool,
    },
    /// Verify SHA-256 checksums of all live objects in a local repository offline
    Verify {
        /// Path to local repository directory containing packs/
        repo_dir: PathBuf,
        /// Number of parallel verification worker threads
        #[arg(long, short = 'j', default_value_t = 1)]
        concurrency: usize,
    },
    /// Manage PQC peer mTLS identities, status, resync, and recovery
    Peer(megarest::cli::peer::PeerArgs),
    /// Manage UI operator accounts (ui-users.toml or S3 ConfigStore)
    UiUser(megarest::cli::ui_user::UiUserArgs),
    /// Manage bcachefs group subvolumes and read-only snapshots
    Snapshot(megarest::cli::snapshot::SnapshotArgs),
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let root_env = cli.env_file;
    let cmd = cli
        .command
        .unwrap_or(Command::Serve { env_file: root_env.clone() });

    if root_env.is_some() && !matches!(cmd, Command::Serve { .. }) {
        return Err("--env-file applies only to `megarest [serve]`".into());
    }

    match cmd {
        Command::Serve { env_file } => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(megarest::server::serve(
                env_file.as_deref(),
                Some(megarest::ui::setup_ui),
            ))?;
        }
        Command::Hash { cost, password } => {
            megarest::cli::hash::run_hash(password, cost)?;
        }
        Command::MigrateConfig {
            input,
            output,
            stdout,
            skip_sha1,
        } => {
            megarest::cli::run_migrate_config(&input, output.as_deref(), stdout, skip_sha1)?;
        }
        Command::Config(args) => {
            megarest::cli::cfgtool::run_config(args)?;
        }
        Command::Copy {
            source,
            dest,
            concurrency,
            verify,
            create,
        } => {
            megarest::telemetry::init_tracing("info");
            let opts = megarest::cli::copy::CopyOptions {
                source,
                dest,
                concurrency,
                verify,
                create,
                src_pass_env: std::env::var("MEGAREST_COPY_SRC_PASS").ok(),
                dst_pass_env: std::env::var("MEGAREST_COPY_DST_PASS").ok(),
            };
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let summary = runtime.block_on(megarest::cli::copy::run_copy(opts))?;
            println!(
                "copy complete: config={} copied_objects={} skipped_objects={} bytes_transferred={}",
                if summary.copied_config {
                    "copied"
                } else if summary.skipped_config {
                    "skipped"
                } else {
                    "none"
                },
                summary.copied_objects,
                summary.skipped_objects,
                summary.bytes_transferred,
            );
        }
        Command::Reindex { repo_dir, verify } => {
            megarest::cli::run_reindex(&repo_dir, verify)?;
        }
        Command::Verify {
            repo_dir,
            concurrency,
        } => {
            megarest::cli::run_verify(&repo_dir, concurrency)?;
        }
        Command::Peer(args) => {
            megarest::cli::peer::run_peer(args)?;
        }
        Command::UiUser(args) => {
            megarest::cli::ui_user::run_ui_user(args)?;
        }
        Command::Snapshot(args) => {
            megarest::cli::snapshot::run_snapshot(args)?;
        }
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
