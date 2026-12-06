use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut config_file: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "serve" {
            continue;
        } else if arg == "--config" || arg == "-c" {
            let p = args.next().ok_or("missing path after --config")?;
            config_file = Some(PathBuf::from(p));
        } else {
            return Err(format!("unknown argument {arg:?} (Phase 6 adds full CLI subcommands)").into());
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(megarest::server::serve(
        config_file.as_deref(),
        Some(megarest::ui::setup_ui),
    ))
}
