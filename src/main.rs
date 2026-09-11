use clap::Parser;
use fwbull::cli::{Cli, Commands};
use fwbull::config::FwConfig;
use fwbull::firewall::backend::{FirewallBackend, NftablesBackend};
use fwbull::firewall::ipset::{IpSetManager, SetKind};
use fwbull::firewall::ruleset::RulesetBuilder;
use std::path::PathBuf;
use tracing::{error, info, warn};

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
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let config_path = find_config_path(cli.config);
    let backend = NftablesBackend::new();

    // Load configuration (or fallback to defaults if file doesn't exist yet)
    let config = if config_path.exists() {
        match FwConfig::from_file(&config_path) {
            Ok(cfg) => cfg,
            Err(e) => {
                error!("Failed to parse config at {:?}: {}", config_path, e);
                std::process::exit(1);
            }
        }
    } else {
        info!("No configuration file found at {:?}, using default settings", config_path);
        FwConfig::default()
    };

    let table_name = &config.network.table_name;

    // Handle quick flags
    if let Some(deny_args) = cli.deny {
        let ip = &deny_args[0];
        let comment = deny_args.get(1).map(|s| s.as_str());
        info!("Adding {} to permanent deny list...", ip);
        IpSetManager::add_ip(&backend, table_name, ip, SetKind::Deny, None, comment, config.lists.deny_file.as_deref()).await?;
        info!("Successfully denied {}", ip);
        return Ok(());
    }

    if let Some(allow_args) = cli.allow {
        let ip = &allow_args[0];
        let comment = allow_args.get(1).map(|s| s.as_str());
        info!("Adding {} to allow list...", ip);
        IpSetManager::add_ip(&backend, table_name, ip, SetKind::Allow, None, comment, config.lists.allow_file.as_deref()).await?;
        info!("Successfully allowed {}", ip);
        return Ok(());
    }

    if let Some(temp_args) = cli.temp_deny {
        let ip = &temp_args[0];
        let secs: u64 = temp_args[1].parse().unwrap_or(3600);
        let comment = temp_args.get(2).map(|s| s.as_str());
        info!("Adding {} to temporary deny list for {}s...", ip, secs);
        IpSetManager::add_ip(&backend, table_name, ip, SetKind::TempDeny, Some(secs), comment, None).await?;
        info!("Successfully temporarily denied {} for {}s", ip, secs);
        return Ok(());
    }

    if let Some(ip) = cli.remove {
        info!("Removing {} from sets...", ip);
        let _ = IpSetManager::remove_ip(&backend, table_name, &ip, SetKind::Deny, config.lists.deny_file.as_deref()).await;
        let _ = IpSetManager::remove_ip(&backend, table_name, &ip, SetKind::Allow, config.lists.allow_file.as_deref()).await;
        let _ = IpSetManager::remove_ip(&backend, table_name, &ip, SetKind::TempDeny, None).await;
        info!("Removed {} from sets", ip);
        return Ok(());
    }

    if cli.status {
        display_status(&backend, table_name).await?;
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
            stop_firewall(&backend, table_name).await?;
            start_firewall(&backend, &config).await?;
        }
        Some(Commands::Status) => {
            display_status(&backend, table_name).await?;
        }
        Some(Commands::List) => {
            info!("Listing active sets for table inet {}...", table_name);
            let allow_v4 = backend.list_set("inet", table_name, "allow_ipv4").await?;
            let deny_v4 = backend.list_set("inet", table_name, "deny_ipv4").await?;
            let temp_v4 = backend.list_set("inet", table_name, "temp_deny_ipv4").await?;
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
            let script = RulesetBuilder::build(&config);
            println!("--- Generated nftables ruleset preview ---\n{}", script);
        }
        Some(Commands::Daemon) => {
            info!("Running fwbull in daemon mode...");
            // Ensure firewall rules are applied first
            let mut active_config = config.clone();
            active_config.general.testing_mode = false; // permanent when running as daemon
            start_firewall(&backend, &active_config).await?;

            if config.lfd.enabled {
                if let Some(log_path) = config.lfd.resolved_log_path() {
                    info!("LFD enabled. Monitoring log at {:?}", log_path);
                    let watcher = fwbull::lfd::watcher::LogWatcher::new(log_path);
                    let detector = fwbull::lfd::detector::AuthLogDetector::new();
                    let mut tracker = fwbull::lfd::tracker::FailureTracker::new(
                        config.lfd.max_failures,
                        config.lfd.failure_window(),
                    );
                    let temp_ban_secs = config.lfd.temp_ban_secs;
                    let table_name_clone = table_name.to_string();

                    let portscan_enabled = config.portscan.enabled;
                    let portscan_detector = fwbull::portscan::PortscanDetector::new(&config.portscan.log_prefix);
                    let mut portscan_tracker = fwbull::lfd::tracker::FailureTracker::new(
                        config.portscan.max_scans,
                        config.portscan.scan_window(),
                    );
                    let portscan_ban_secs = config.portscan.temp_ban_secs;

                    let ignore_list = fwbull::lfd::ignore::IgnoreList::new(
                        &config.lists.ignore_ips,
                        config.lists.ignore_file.as_deref(),
                    );
                    let mut escalator = fwbull::lfd::escalation::BanEscalator::new(
                        config.lfd.perm_block_enabled,
                        config.lfd.perm_block_count,
                        std::time::Duration::from_secs(config.lfd.perm_block_window_secs),
                    );
                    let deny_file_path = config.lists.deny_file.clone();

                    tokio::spawn(async move {
                        let b = NftablesBackend::new();
                        let _ = watcher
                            .watch(|line| {
                                // 1. LFD Auth failures check
                                if let Some(event) = detector.detect(line) {
                                    if ignore_list.is_ignored(event.ip) {
                                        info!("LFD Notice: IP {} is in IGNORE list. Skipping ban.", event.ip);
                                        return;
                                    }

                                    info!(
                                        "LFD Event: Auth failure from {} on service {}",
                                        event.ip, event.service
                                    );
                                    let action = tracker.record_failure(event.ip);
                                    match action {
                                        fwbull::lfd::tracker::TrackAction::UnderThreshold(c, max) => {
                                            info!(
                                                "IP {} failed login (attempt {}/{})",
                                                event.ip, c, max
                                            );
                                        }
                                        fwbull::lfd::tracker::TrackAction::BanTriggered(c) => {
                                            let esc_action = escalator.record_temp_ban(event.ip);
                                            let ip_str = event.ip.to_string();
                                            let b_clone = b.clone();
                                            let t_name = table_name_clone.clone();
                                            let d_path = deny_file_path.clone();

                                            match esc_action {
                                                fwbull::lfd::escalation::EscalationAction::PermanentBan(count) => {
                                                    warn!(
                                                        "🚨 LFD PERMANENT BAN: IP {} reached {} temporary bans. Promoting to PERMANENT DENY!",
                                                        event.ip, count
                                                    );
                                                    let comment = format!("LFD permanent ban (repeated {} offender)", event.service);
                                                    tokio::spawn(async move {
                                                        let _ = IpSetManager::remove_ip(&b_clone, &t_name, &ip_str, SetKind::TempDeny, None).await;
                                                        let _ = IpSetManager::add_ip(
                                                            &b_clone,
                                                            &t_name,
                                                            &ip_str,
                                                            SetKind::Deny,
                                                            None,
                                                            Some(&comment),
                                                            d_path.as_deref(),
                                                        ).await;
                                                    });
                                                }
                                                fwbull::lfd::escalation::EscalationAction::TempBan(ban_count, max_bans) => {
                                                    warn!(
                                                        "🚨 LFD TRIGGER: IP {} exceeded failure limit ({} attempts, ban {}/{}). Applying temporary ban for {}s!",
                                                        event.ip, c, ban_count, max_bans, temp_ban_secs
                                                    );
                                                    let comment = format!("LFD brute force ({})", event.service);
                                                    tokio::spawn(async move {
                                                        if let Err(e) = IpSetManager::add_ip(
                                                            &b_clone,
                                                            &t_name,
                                                            &ip_str,
                                                            SetKind::TempDeny,
                                                            Some(temp_ban_secs),
                                                            Some(&comment),
                                                            None,
                                                        )
                                                        .await
                                                        {
                                                            error!("Failed to apply LFD ban on {}: {}", ip_str, e);
                                                        } else {
                                                            info!("✅ LFD successfully banned {} for {}s", ip_str, temp_ban_secs);
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }

                                // 2. Portscan detection check
                                if portscan_enabled {
                                    if let Some(scan_event) = portscan_detector.detect(line) {
                                        if ignore_list.is_ignored(scan_event.src_ip) {
                                            return;
                                        }

                                        info!(
                                            "Portscan Event: Blocked connection from {} to port {} ({})",
                                            scan_event.src_ip, scan_event.dst_port, scan_event.proto
                                        );
                                        let action = portscan_tracker.record_failure(scan_event.src_ip);
                                        if let fwbull::lfd::tracker::TrackAction::BanTriggered(c) = action {
                                            warn!(
                                                "🚨 PORTSCAN TRIGGER: IP {} touched {} closed ports. Applying temporary ban for {}s!",
                                                scan_event.src_ip, c, portscan_ban_secs
                                            );
                                            let ip_str = scan_event.src_ip.to_string();
                                            let comment = format!("Portscan detector (touched port {})", scan_event.dst_port);
                                            let b_clone = b.clone();
                                            let t_name = table_name_clone.clone();
                                            tokio::spawn(async move {
                                                let _ = IpSetManager::add_ip(
                                                    &b_clone,
                                                    &t_name,
                                                    &ip_str,
                                                    SetKind::TempDeny,
                                                    Some(portscan_ban_secs),
                                                    Some(&comment),
                                                    None,
                                                ).await;
                                            });
                                        }
                                    }
                                }
                            })
                            .await;
                    });
                } else {
                    warn!("LFD is enabled but no valid log file was found.");
                }
            }

            tokio::signal::ctrl_c().await?;
            info!("Received shutdown signal. Stopping fwbull daemon.");
        }
        None => {
            display_status(&backend, table_name).await?;
        }
    }

    Ok(())
}

async fn start_firewall<B: FirewallBackend>(backend: &B, config: &FwConfig) -> anyhow::Result<()> {
    info!("Compiling and applying ruleset for table inet {}...", config.network.table_name);
    let ruleset = RulesetBuilder::build(config);
    let res = backend.apply_ruleset(&ruleset).await?;

    if !res.success {
        error!("Failed to apply nftables ruleset:\n{}", res.stderr);
        anyhow::bail!("nftables apply error");
    }

    info!("Firewall rules applied successfully!");

    // Check testing mode safety rollback
    if config.general.testing_mode {
        let timeout = config.general.testing_timeout();
        warn!("⚠️  TESTING MODE ACTIVE: Rules will automatically be flushed in {} seconds to prevent SSH lockout!", timeout.as_secs());
        warn!("⚠️  To keep rules permanently, set testing_mode = false in fwbull.toml or run: fwbull start --force");

        let table_name = config.network.table_name.clone();
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            warn!("⏰ Testing timeout elapsed. Rolling back firewall rules for safety...");
            let b = NftablesBackend::new();
            let _ = b.delete_table("inet", &table_name).await;
            warn!("✅ Firewall rules reverted.");
        });
    }

    Ok(())
}

async fn stop_firewall<B: FirewallBackend>(backend: &B, table_name: &str) -> anyhow::Result<()> {
    info!("Flushing and removing table inet {}...", table_name);
    let res = backend.delete_table("inet", table_name).await?;
    if res.success || res.stderr.contains("No such file or directory") {
        info!("Firewall stopped. Table inet {} removed.", table_name);
    } else {
        warn!("Stop notice: {}", res.stderr.trim());
    }
    Ok(())
}

async fn display_status<B: FirewallBackend>(backend: &B, table_name: &str) -> anyhow::Result<()> {
    let exists = backend.table_exists("inet", table_name).await.unwrap_or(false);
    println!("========================================");
    println!("         fwbull Firewall Status         ");
    println!("========================================");
    if exists {
        println!("Status: ACTIVE [table inet {} is loaded]", table_name);
    } else {
        println!("Status: INACTIVE [table inet {} not found]", table_name);
    }
    println!("========================================");
    Ok(())
}
