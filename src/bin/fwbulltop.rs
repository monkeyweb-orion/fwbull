use clap::Parser;
use fwbull::config::FwConfig;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "fwbulltop",
    author = "fwbull team",
    version = "0.1.0",
    about = "Interactive real-time terminal monitor and dashboard for fwbull firewall"
)]
pub struct TopCli {
    /// Path to configuration file (default: /etc/fwbull/fwbull.toml or ./fwbull.toml)
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}

fn find_config_path(cli_override: Option<PathBuf>) -> PathBuf {
    if let Some(p) = cli_override {
        return p;
    }
    let local = PathBuf::from("fwbull.toml");
    if local.exists() {
        return local;
    }
    let system = PathBuf::from("/etc/fwbull/fwbull.toml");
    if system.exists() {
        return system;
    }
    local
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = TopCli::parse();
    let config_path = find_config_path(cli.config);

    let config = if config_path.exists() {
        match FwConfig::from_file(&config_path) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("[-] Error: Failed to parse config at {:?}: {}", config_path, e);
                std::process::exit(1);
            }
        }
    } else {
        FwConfig::default()
    };

    fwbull::cli::tui::run_tui(config).await?;
    Ok(())
}
