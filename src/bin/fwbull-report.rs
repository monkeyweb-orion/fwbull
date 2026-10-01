/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use clap::Parser;
use fwbull::reports::{run_report_cli, ReportCli};

#[cfg(not(debug_assertions))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = ReportCli::parse();
    if let Err(e) = run_report_cli(cli).await {
        eprintln!("[-] Error: {:#}", e);
        std::process::exit(1);
    }

    Ok(())
}
