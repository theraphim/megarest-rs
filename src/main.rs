use megarest::config::Config;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cfg = Config::from_env_file_and_env(None).map_err(anyhow::Error::msg)?;
    tracing::info!(
        base_path = %cfg.storage.base_path.display(),
        pack_target_size = cfg.storage.pack_target_size,
        "megarest Phase 1 core initialized (server entrypoint arrives in Phase 4)"
    );
    Ok(())
}
