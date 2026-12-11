//! CLI subcommands for peer setup (`megarest peer keygen`, `megarest peer init`).

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::peer::{PeerKeyAlg, generate_self_signed_peer_cert, write_peer_cert_files};
use crate::storage::peer_state::PeerStateStore;

#[derive(Debug, Clone, Args)]
pub struct PeerArgs {
    #[command(subcommand)]
    pub command: PeerCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PeerCommand {
    /// Generate a pinned self-signed ML-DSA-65/87 mTLS identity certificate and private key
    Keygen {
        /// Directory where peer.crt and peer.key (0600) will be written
        #[arg(long)]
        out_dir: PathBuf,
        /// Signing algorithm (`ml-dsa-65` default, or `ml-dsa-87`)
        #[arg(long, default_value = "ml-dsa-65")]
        alg: String,
        /// X.509 Common Name
        #[arg(long, default_value = "megarest-peer")]
        cn: String,
        /// Certificate validity period in days
        #[arg(long, default_value_t = 7300)]
        days: u32,
        /// Overwrite existing peer.crt / peer.key if present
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
}

pub fn run_peer_with_io<W: Write>(args: PeerArgs, out: &mut W) -> anyhow::Result<()> {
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
            writeln!(out, "MEGAREST_PEER_CERT_SHA256={}", cert.sha256_hex)?;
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
    }
    Ok(())
}

pub fn run_peer(args: PeerArgs) -> anyhow::Result<()> {
    let mut stdout = std::io::stdout().lock();
    run_peer_with_io(args, &mut stdout)
}
