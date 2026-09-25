/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use clap::Parser;
use fwbull::config::FwConfig;
use std::path::PathBuf;

#[cfg(not(debug_assertions))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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

    /// Path to modular configuration directory (default: conf.d adjacent to config file or /etc/fwbull/conf.d)
    #[arg(short = 'D', long = "conf-dir", value_name = "DIR")]
    pub conf_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = TopCli::parse();

    let config = match FwConfig::load(cli.config.as_deref(), cli.conf_dir.as_deref()) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("[-] Error: Failed to parse configuration: {}", e);
            std::process::exit(1);
        }
    };

    fwbull::cli::tui::run_tui(config).await?;
    Ok(())
}
