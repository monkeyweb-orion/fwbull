/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use clap::Parser;
use fwbull::cli::handlers::{
    display_status, handle_cloudflare_command, handle_cluster_command, restart_firewall,
    start_firewall, stop_firewall,
};
use fwbull::cli::{Cli, Commands};
use fwbull::config::FwConfig;
use fwbull::daemon::DaemonEngine;
use fwbull::firewall::backend::{FirewallBackend, NftablesBackend};
use fwbull::firewall::ipset::{IpSetManager, SetKind};
use fwbull::firewall::ruleset::RulesetBuilder;
use std::path::PathBuf;
use tracing::{error, info};

#[cfg(not(debug_assertions))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let is_daemon = matches!(cli.command, Some(Commands::Daemon));

    if is_daemon {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(1024 * 1024)
            .enable_all()
            .build()?;
        rt.block_on(run(cli))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(run(cli))
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let backend = NftablesBackend::new();

    // Load configuration (with conf.d support)
    let config = match FwConfig::load(cli.config.as_deref(), cli.conf_dir.as_deref()) {
        Ok(cfg) => {
            if !cfg.loaded_files.is_empty() {
                info!(
                    "Loaded configuration from {} file(s): {:?}",
                    cfg.loaded_files.len(),
                    cfg.loaded_files
                );
                if let Some(ref conf_d) = cfg.conf_d_dir {
                    info!("Active modular directory: {:?}", conf_d);
                }
            } else {
                info!("No configuration files found, using default settings");
            }
            cfg
        }
        Err(e) => {
            error!("Failed to parse configuration: {}", e);
            std::process::exit(1);
        }
    };
    let config_path = config
        .loaded_files
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("fwbull.toml"));

    let table_name = &config.network.table_name;

    // Handle quick flags
    if let Some(deny_args) = cli.deny {
        let ip = &deny_args[0];
        let comment = deny_args.get(1).map(|s| s.as_str());
        info!("Adding {} to permanent deny list...", ip);
        IpSetManager::add_ip(
            &backend,
            table_name,
            ip,
            SetKind::Deny,
            None,
            comment,
            config.lists.deny_file.as_deref(),
        )
        .await?;
        info!("Successfully denied {}", ip);
        return Ok(());
    }

    if let Some(allow_args) = cli.allow {
        let ip = &allow_args[0];
        let comment = allow_args.get(1).map(|s| s.as_str());
        info!("Adding {} to allow list...", ip);
        IpSetManager::add_ip(
            &backend,
            table_name,
            ip,
            SetKind::Allow,
            None,
            comment,
            config.lists.allow_file.as_deref(),
        )
        .await?;
        info!("Successfully allowed {}", ip);
        return Ok(());
    }

    if let Some(temp_args) = cli.temp_deny {
        let ip = &temp_args[0];
        let secs: u64 = temp_args[1].parse().unwrap_or(3600);
        let comment = temp_args.get(2).map(|s| s.as_str());
        info!("Adding {} to temporary deny list for {}s...", ip, secs);
        IpSetManager::add_ip(
            &backend,
            table_name,
            ip,
            SetKind::TempDeny,
            Some(secs),
            comment,
            None,
        )
        .await?;
        info!("Successfully temporarily denied {} for {}s", ip, secs);
        return Ok(());
    }

    if let Some(ip) = cli.remove {
        info!("Removing {} from sets...", ip);
        let _ = IpSetManager::remove_ip(
            &backend,
            table_name,
            &ip,
            SetKind::Deny,
            config.lists.deny_file.as_deref(),
        )
        .await;
        let _ = IpSetManager::remove_ip(
            &backend,
            table_name,
            &ip,
            SetKind::Allow,
            config.lists.allow_file.as_deref(),
        )
        .await;
        let _ = IpSetManager::remove_ip(&backend, table_name, &ip, SetKind::TempDeny, None).await;
        info!("Removed {} from sets", ip);
        return Ok(());
    }

    if cli.status {
        display_status(&backend, &config).await?;
        return Ok(());
    }

    // Handle subcommands
    match cli.command {
        Some(Commands::Start { force }) => {
            let mut active_config = config.clone();
            if force {
                active_config.general.testing_mode = false;
            }
            start_firewall(&backend, &active_config).await?;
        }
        Some(Commands::Stop) => {
            stop_firewall(&backend, table_name).await?;
        }
        Some(Commands::Restart) => {
            restart_firewall(&backend, &config).await?;
        }
        Some(Commands::Status) => {
            display_status(&backend, &config).await?;
        }
        Some(Commands::Ruleset {
            json,
            chain,
            no_counters,
            dry_run,
        }) => {
            if dry_run {
                let geoip_db = if config.geoip.enabled {
                    let mut db = fwbull::firewall::geoip::GeoIpDatabase::new();
                    let db_dir = config.geoip.db_path.clone().unwrap_or_else(|| {
                        let default_dir = PathBuf::from("/var/lib/fwbull/geoip");
                        if default_dir.exists() {
                            default_dir
                        } else {
                            PathBuf::from("/usr/share/fwbull/geoip")
                        }
                    });
                    if db_dir.exists() {
                        let _ = db.load_from_dir(&db_dir);
                    }
                    Some(db)
                } else {
                    None
                };
                let script = RulesetBuilder::build_with_geoip(&config, geoip_db.as_ref());
                println!("{}", script);
            } else {
                let exists = backend
                    .table_exists("inet", table_name)
                    .await
                    .unwrap_or(false);
                if !exists {
                    eprintln!(
                        "Firewall table inet {} is not loaded in kernel. Run 'fwbull start' to activate.",
                        table_name
                    );
                    std::process::exit(1);
                }
                let res = backend
                    .list_table("inet", table_name, json, chain.as_deref(), no_counters)
                    .await?;
                if res.success {
                    print!("{}", res.stdout);
                } else {
                    eprintln!("Failed to list nftables ruleset: {}", res.stderr);
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::List) => {
            info!("Listing active sets for table inet {}...", table_name);
            let allow_v4 = backend.list_set("inet", table_name, "allow_ipv4").await?;
            let deny_v4 = backend.list_set("inet", table_name, "deny_ipv4").await?;
            let temp_v4 = backend
                .list_set("inet", table_name, "temp_deny_ipv4")
                .await?;
            println!("--- ALLOW IPV4 ---\n{:?}", allow_v4);
            println!("--- DENY IPV4 ---\n{:?}", deny_v4);
            println!("--- TEMP DENY IPV4 ---\n{:?}", temp_v4);
        }
        Some(Commands::Audit) => {
            let sockets = fwbull::audit::proc::ProcNetCollector::collect_listening_sockets();
            let items = fwbull::audit::analyzer::AuditAnalyzer::analyze(&sockets, &config);
            let report = fwbull::audit::analyzer::AuditAnalyzer::render_report(&items);
            println!("{}", report);
        }
        Some(Commands::DryRun) => {
            let geoip_db = if config.geoip.enabled {
                let mut db = fwbull::firewall::geoip::GeoIpDatabase::new();
                let db_dir = config.geoip.db_path.clone().unwrap_or_else(|| {
                    let default_dir = PathBuf::from("/var/lib/fwbull/geoip");
                    if default_dir.exists() {
                        default_dir
                    } else {
                        PathBuf::from("/usr/share/fwbull/geoip")
                    }
                });
                if db_dir.exists() {
                    let _ = db.load_from_dir(&db_dir);
                }
                Some(db)
            } else {
                None
            };
            let script = RulesetBuilder::build_with_geoip(&config, geoip_db.as_ref());
            println!("--- Generated nftables ruleset preview ---\n{}", script);
        }
        Some(Commands::Daemon) => {
            DaemonEngine::run(backend, config).await?;
        }
        Some(Commands::Completions { shell }) => {
            fwbull::cli::completions::print_completion(shell);
        }
        Some(Commands::ImportCsf {
            path,
            dry_run,
            output,
            include_lists,
        }) => {
            info!("Importing CSF configuration from {:?}...", path);
            match fwbull::cli::csf_importer::CsfParser::import_from_file(&path, include_lists) {
                Ok(result) => {
                    println!("{}", result.generate_summary());
                    if dry_run {
                        println!("\n--- Generated fwbull.toml Preview (dry-run) ---\n");
                        let toml_str = toml::to_string_pretty(&result.config)?;
                        println!("{}", toml_str);
                        println!("\n[DRY RUN] No files were written to disk.");
                    } else {
                        let target_path =
                            output.unwrap_or_else(|| PathBuf::from("/etc/fwbull/fwbull.toml"));
                        info!("Writing imported configuration to {:?}...", target_path);
                        result.save(&target_path)?;
                        info!(
                            "✅ Successfully saved migrated configuration to {:?}",
                            target_path
                        );
                    }
                }
                Err(e) => {
                    error!("Failed to import CSF configuration from {:?}: {}", path, e);
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::Cluster { subcommand }) => {
            handle_cluster_command(&subcommand, &backend, &config, &config_path).await?;
        }
        Some(Commands::Geoip { subcommand }) => match subcommand {
            fwbull::cli::GeoipCommands::Update { countries, reload } => {
                fwbull::cli::geoip::handle_geoip_update(&backend, &config, countries, reload)
                    .await?;
            }
            fwbull::cli::GeoipCommands::Status => {
                fwbull::cli::geoip::handle_geoip_status(&config)?;
            }
        },
        Some(Commands::Threat { subcommand }) => match subcommand {
            fwbull::cli::ThreatCommands::Status => {
                fwbull::cli::threat::handle_threat_status(&config)?;
            }
            fwbull::cli::ThreatCommands::Sync => {
                fwbull::cli::threat::handle_threat_sync(&backend, &config).await?;
            }
        },
        Some(Commands::Cloudflare { subcommand }) => {
            handle_cloudflare_command(&subcommand, &backend, &config).await?;
        }
        Some(Commands::Report { subcommand }) => {
            let report_cli = fwbull::reports::ReportCli {
                config: cli.config,
                conf_dir: cli.conf_dir,
                command: subcommand,
            };
            fwbull::reports::run_report_cli(report_cli).await?;
        }
        None => {
            display_status(&backend, &config).await?;
        }
    }

    Ok(())
}
