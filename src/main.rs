use clap::Parser;
use fwbull::cli::{Cli, ClusterCommands, Commands};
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
            stop_firewall(&backend, table_name).await?;
            start_firewall(&backend, &config).await?;
        }
        Some(Commands::Status) => {
            display_status(&backend, &config).await?;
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
            info!("Running fwbull in daemon mode...");
            // Ensure firewall rules are applied first
            let mut active_config = config.clone();
            active_config.general.testing_mode = false; // permanent when running as daemon
            start_firewall(&backend, &active_config).await?;

            // Initialize Central Event Bus
            let event_bus = fwbull::events::bus::EventBus::default();

            // Initialize Prometheus Metrics Registry
            let metrics_registry = std::sync::Arc::new(fwbull::metrics::MetricsRegistry::new());
            metrics_registry.allow_ips_count.store(config.lists.allow_ips.len() as u64, std::sync::atomic::Ordering::Relaxed);
            metrics_registry.deny_ips_count.store(config.lists.deny_ips.len() as u64, std::sync::atomic::Ordering::Relaxed);
            if config.cluster.enabled {
                metrics_registry.cluster_peers_count.store(config.cluster.peers.len() as u64, std::sync::atomic::Ordering::Relaxed);
            }

            // Subscribe metrics registry to event bus
            {
                let reg = metrics_registry.clone();
                let mut rx = event_bus.subscribe();
                tokio::spawn(async move {
                    while let Ok(event) = rx.recv().await {
                        reg.record_security_event(&event).await;
                    }
                });
            }

            // Periodically sync live nftables set sizes into metrics
            {
                let reg = metrics_registry.clone();
                let b = backend.clone();
                let t_name = table_name.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
                    loop {
                        interval.tick().await;
                        if let Ok(temp) = b.list_set("inet", &t_name, "temp_deny_ipv4").await {
                            reg.temp_deny_ips_count.store(temp.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        }
                        if let Ok(allow) = b.list_set("inet", &t_name, "allow_ipv4").await {
                            reg.allow_ips_count.store(allow.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        }
                        if let Ok(deny) = b.list_set("inet", &t_name, "deny_ipv4").await {
                            reg.deny_ips_count.store(deny.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }

            // Initialize Prometheus Metrics HTTP Server if enabled
            if config.metrics.enabled {
                info!(
                    "Initializing Prometheus metrics exporter on http://{}{}",
                    config.metrics.bind_addr, config.metrics.path
                );
                let metrics_server = fwbull::metrics::MetricsServer::new(
                    config.metrics.bind_addr.clone(),
                    config.metrics.path.clone(),
                    metrics_registry.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    if let Err(e) = metrics_server.run(shutdown_rx).await {
                        error!("Metrics server error: {}", e);
                    }
                });
            }

            // Initialize Admin REST API Server if enabled
            if config.api.enabled {
                info!(
                    "Initializing Admin REST API server on http://{}",
                    config.api.bind_addr
                );
                let admin_server = fwbull::api::AdminServer::new(
                    config.api.clone(),
                    event_bus.clone(),
                    metrics_registry.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    if let Err(e) = admin_server.run(shutdown_rx).await {
                        error!("Admin REST API server error: {}", e);
                    }
                });
            }

            // Initialize Notifications (Webhooks & Script Hooks)
            if config.notifications.enabled {
                info!("Initializing notifications dispatcher...");
                if let Some(ref url) = config.notifications.webhook_url {
                    info!("Registered webhook notifications to {}", url);
                    let dispatcher = fwbull::events::webhook::WebhookDispatcher::new(
                        url.clone(),
                        config.notifications.webhook_events.clone(),
                        config.notifications.webhook_timeout_secs,
                    );
                    let mut rx = event_bus.subscribe();
                    tokio::spawn(async move {
                        while let Ok(event) = rx.recv().await {
                            dispatcher.dispatch(event).await;
                        }
                    });
                }

                if config.notifications.on_ban.is_some()
                    || config.notifications.on_unban.is_some()
                    || config.notifications.on_portscan.is_some()
                {
                    info!("Registered external script execution hooks");
                    let script_dispatcher = fwbull::events::script::ScriptDispatcher::new(
                        config.notifications.on_ban.clone(),
                        config.notifications.on_unban.clone(),
                        config.notifications.on_portscan.clone(),
                        config.notifications.max_concurrent_scripts,
                        config.notifications.script_timeout_secs,
                    );
                    let mut rx = event_bus.subscribe();
                    tokio::spawn(async move {
                        while let Ok(event) = rx.recv().await {
                            script_dispatcher.dispatch(event).await;
                        }
                    });
                }
            }

            // Initialize Unix Domain Socket IPC (Plugins & Control / Admin API)
            if config.plugins.enabled || config.api.enabled {
                info!("Initializing Unix Domain Socket IPC for plugins and fwbull-api...");
                let control_sock = config.plugins.control_socket.clone().or_else(|| Some(std::path::PathBuf::from("/run/fwbull/control.sock")));
                let events_sock = if config.plugins.enabled { config.plugins.events_socket.clone() } else { None };
                let ipc_server = std::sync::Arc::new(fwbull::events::ipc::IpcServer::new(
                    events_sock,
                    control_sock,
                    event_bus.clone(),
                    backend.clone(),
                    table_name.clone(),
                    config.lists.deny_file.clone(),
                    Some(metrics_registry.clone()),
                ));
                ipc_server.start().await;
            }

            // Initialize Dynamic DNS (DynDNS) Worker
            if config.dyndns.enabled && !config.dyndns.hosts.is_empty() {
                info!("Initializing Dynamic DNS (DynDNS) worker...");
                let dyndns_worker = fwbull::lfd::dyndns::DynDnsWorker::new(
                    config.dyndns.hosts.clone(),
                    config.dyndns.interval(),
                    backend.clone(),
                    table_name.clone(),
                    event_bus.clone(),
                );
                tokio::spawn(async move {
                    dyndns_worker.run().await;
                });
            }

            // Initialize Threat Intelligence Feed Synchronizer
            if config.threat_intel.enabled && !config.threat_intel.feeds.is_empty() {
                info!("Initializing Threat Intelligence feed synchronization worker...");
                let sync_worker = fwbull::threat_intel::FeedSyncWorker::new(
                    config.threat_intel.clone(),
                    backend.clone(),
                    table_name.clone(),
                    Some(metrics_registry.clone()),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    sync_worker.run(shutdown_rx).await;
                });
            }

            // Initialize AbuseIPDB Auto-Reporter
            if config.threat_intel.abuseipdb.enabled && config.threat_intel.abuseipdb.auto_report {
                info!("Initializing AbuseIPDB automatic threat reporter...");
                let abuse_client = std::sync::Arc::new(fwbull::threat_intel::AbuseIpDbClient::new(
                    config.threat_intel.abuseipdb.api_key.clone(),
                ));
                let reporter = fwbull::threat_intel::AbuseIpDbReporter::new(
                    abuse_client,
                    event_bus.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    reporter.run(shutdown_rx).await;
                });
            }

            // Initialize Cloudflare Edge Synchronizer
            if config.cloudflare.enabled {
                info!("Initializing Cloudflare Edge WAF synchronizer worker...");
                let cf_reporter = fwbull::edge::CloudflareReporter::new(
                    config.cloudflare.clone(),
                    event_bus.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    cf_reporter.run(shutdown_rx).await;
                });
            }

            // Initialize GeoIP Background Periodic Auto-Updater
            if config.geoip.enabled && config.geoip.auto_update {
                let update_days = config.geoip.update_interval_days.max(1);
                info!("Initializing GeoIP periodic auto-updater (interval: {} days)...", update_days);
                let b = backend.clone();
                let cfg = config.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(update_days * 86400));
                    // First tick fires immediately, so skip it to avoid re-syncing right after boot
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let countries = cfg.geoip.all_configured_countries();
                        if countries.is_empty() {
                            continue;
                        }
                        info!("Triggering scheduled GeoIP database update for {:?}...", countries);
                        let db_dir = cfg.geoip.db_path.clone().unwrap_or_else(|| {
                            let default_dir = PathBuf::from("/var/lib/fwbull/geoip");
                            if default_dir.exists() {
                                default_dir
                            } else {
                                PathBuf::from("/usr/share/fwbull/geoip")
                            }
                        });
                        let syncer = fwbull::firewall::geoip::GeoIpSyncer::new();
                        let v4_url = &cfg.geoip.source_url_v4;
                        let v6_url = if cfg.network.enable_ipv6 {
                            Some(cfg.geoip.source_url_v6.as_str())
                        } else {
                            None
                        };
                        let results = syncer.sync_all(&countries, v4_url, v6_url, &db_dir).await;
                        let success_count = results.iter().filter(|r| r.success).count();
                        info!("Scheduled GeoIP update finished: {}/{} countries updated.", success_count, results.len());

                        // Hot reload into running kernel sets
                        let mut db = fwbull::firewall::geoip::GeoIpDatabase::new();
                        if let Ok(count) = db.load_from_dir(&db_dir) {
                            if let Ok(res) = b.reload_geoip_sets(&cfg, &db).await {
                                if res.success {
                                    info!("nftables GeoIP sets successfully reloaded with {} subnets.", count);
                                } else {
                                    warn!("Failed to reload nftables GeoIP sets: {}", res.stderr);
                                }
                            }
                        }
                    }
                });
            }

            // Initialize Directory & Exploit Watcher (Dirwatch)
            if config.dirwatch.enabled && !config.dirwatch.paths.is_empty() {
                info!("Initializing Dirwatch exploit & webshell detector...");
                let dirwatcher = fwbull::audit::dirwatch::Dirwatcher::new(
                    config.dirwatch.clone(),
                    event_bus.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    if let Err(e) = dirwatcher.run(shutdown_rx).await {
                        error!("Dirwatch service error: {}", e);
                    }
                });
            }

            // Initialize Process Watchdog
            if config.process_watchdog.enabled {
                info!("Initializing Process Watchdog monitoring service...");
                let procwatch = fwbull::audit::procwatch::ProcessWatchdog::new(
                    config.process_watchdog.clone(),
                    event_bus.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    if let Err(e) = procwatch.run(shutdown_rx).await {
                        error!("Process Watchdog service error: {}", e);
                    }
                });
            }

            // Initialize Messenger Service
            if config.messenger.enabled {
                info!(
                    "Initializing embedded Messenger HTTP notification service on port {}...",
                    config.messenger.port
                );
                let messenger = fwbull::service::messenger::MessengerService::new(
                    config.messenger.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    if let Err(e) = messenger.run(shutdown_rx).await {
                        error!("Messenger service error: {}", e);
                    }
                });
            }

            // Initialize Cluster Mesh State Sync
            if config.cluster.enabled {
                info!(
                    "Initializing Cluster Mesh state sync worker (node_id: '{}', peers: {:?})...",
                    config.cluster.node_id, config.cluster.peers
                );
                let cluster_worker = fwbull::cluster::ClusterMeshWorker::new(
                    config.cluster.clone(),
                    event_bus.clone(),
                    backend.clone(),
                    table_name.clone(),
                    config.lists.deny_file.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    if let Err(e) = cluster_worker.run(shutdown_rx).await {
                        error!("Cluster Mesh worker error: {}", e);
                    }
                });
            }

            // Initialize Dynamic Port Knocking
            if config.portknocking.enabled && !config.portknocking.services.is_empty() {
                info!(
                    "Initializing Dynamic Port Knocking worker protecting {} services...",
                    config.portknocking.services.len()
                );
                let knock_worker = fwbull::auth::portknocking::PortKnockingWorker::new(
                    config.portknocking.clone(),
                    event_bus.clone(),
                    backend.clone(),
                    table_name.clone(),
                );
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    if let Err(e) = knock_worker.run(shutdown_rx).await {
                        error!("Port Knocking worker error: {}", e);
                    }
                });
            }

            if config.lfd.enabled {
                let ignore_list = std::sync::Arc::new(fwbull::lfd::ignore::IgnoreList::new(
                    &config.lists.ignore_ips,
                    config.lists.ignore_file.as_deref(),
                ));
                let escalator = std::sync::Arc::new(tokio::sync::Mutex::new(
                    fwbull::lfd::escalation::BanEscalator::new(
                        config.lfd.perm_block_enabled,
                        config.lfd.perm_block_count,
                        std::time::Duration::from_secs(config.lfd.perm_block_window_secs),
                    ),
                ));
                let deny_file_path = config.lists.deny_file.clone();
                let selective_ban = config.lfd.selective_ban;

                // 1. Primary system authentication log watcher
                let use_journald = config.lfd.should_use_journald();
                let log_path_opt = if !use_journald {
                    config.lfd.resolved_log_path()
                } else {
                    None
                };

                if use_journald || log_path_opt.is_some() {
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

                    let ignore_list_clone = ignore_list.clone();
                    let escalator_clone = escalator.clone();
                    let deny_file_clone = deny_file_path.clone();
                    let bus_clone = event_bus.clone();
                    let journal_units = config.lfd.journal_units.clone();

                    tokio::spawn(async move {
                        let b = NftablesBackend::new();
                        let mut handler = |line: &str| {
                            // 1. LFD Auth failures check
                            if let Some(event) = detector.detect(line) {
                                if ignore_list_clone.is_ignored(event.ip) {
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
                                        let ip_str = event.ip.to_string();
                                        let b_clone = b.clone();
                                        let t_name = table_name_clone.clone();
                                        let d_path = deny_file_clone.clone();
                                        let esc = escalator_clone.clone();
                                        let service = event.service.clone();
                                        let bus = bus_clone.clone();
                                        let ports = event.ports.clone();

                                        tokio::spawn(async move {
                                            let esc_action = {
                                                let mut esc_guard = esc.lock().await;
                                                esc_guard.record_temp_ban(event.ip)
                                            };

                                            match esc_action {
                                                fwbull::lfd::escalation::EscalationAction::PermanentBan(count) => {
                                                    warn!(
                                                         "🚨 LFD PERMANENT BAN: IP {} reached {} temporary bans. Promoting to PERMANENT DENY!",
                                                        event.ip, count
                                                    );
                                                    let comment = format!("LFD permanent ban (repeated {} offender)", service);
                                                    let _ = IpSetManager::remove_ip(&b_clone, &t_name, &ip_str, SetKind::TempDeny, None).await;
                                                    if selective_ban && !ports.is_empty() {
                                                        for &p in &ports {
                                                            let _ = IpSetManager::remove_port_ban(&b_clone, &t_name, event.ip, p, false).await;
                                                        }
                                                    }
                                                    let _ = IpSetManager::add_ip(
                                                        &b_clone,
                                                        &t_name,
                                                        &ip_str,
                                                        SetKind::Deny,
                                                        None,
                                                        Some(&comment),
                                                        d_path.as_deref(),
                                                    ).await;
                                                    bus.publish(fwbull::events::SecurityEvent::permanent_ban(
                                                        event.ip,
                                                        service,
                                                        count,
                                                        comment,
                                                    ));
                                                }
                                                fwbull::lfd::escalation::EscalationAction::TempBan(ban_count, max_bans) => {
                                                    warn!(
                                                        "🚨 LFD TRIGGER: IP {} exceeded failure limit ({} attempts, ban {}/{}). Applying temporary ban for {}s!",
                                                        event.ip, c, ban_count, max_bans, temp_ban_secs
                                                    );
                                                    let comment = format!("LFD brute force ({})", service);

                                                    if selective_ban && !ports.is_empty() {
                                                        for &p in &ports {
                                                            let _ = IpSetManager::add_port_ban(
                                                                &b_clone,
                                                                &t_name,
                                                                event.ip,
                                                                p,
                                                                false,
                                                                Some(temp_ban_secs),
                                                                Some(&comment),
                                                            )
                                                            .await;
                                                        }
                                                        info!("✅ LFD successfully banned {} on ports {:?} for {}s", ip_str, ports, temp_ban_secs);
                                                        bus.publish(fwbull::events::SecurityEvent::temp_ban_with_ports(
                                                            event.ip,
                                                            service,
                                                            ports,
                                                            temp_ban_secs,
                                                            comment,
                                                        ));
                                                    } else {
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
                                                            bus.publish(fwbull::events::SecurityEvent::temp_ban(
                                                                event.ip,
                                                                service,
                                                                temp_ban_secs,
                                                                comment,
                                                            ));
                                                        }
                                                    }
                                                }
                                            }
                                        });
                                    }
                                }
                            }

                            // 2. Portscan detection check
                            if portscan_enabled {
                                if let Some(scan_event) = portscan_detector.detect(line) {
                                    if ignore_list_clone.is_ignored(scan_event.src_ip) {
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
                                        let bus = bus_clone.clone();
                                        let dst_port = scan_event.dst_port;
                                        tokio::spawn(async move {
                                            let res = IpSetManager::add_ip(
                                                &b_clone,
                                                &t_name,
                                                &ip_str,
                                                SetKind::TempDeny,
                                                Some(portscan_ban_secs),
                                                Some(&comment),
                                                None,
                                            ).await;
                                            if res.is_ok() {
                                                bus.publish(fwbull::events::SecurityEvent::portscan(
                                                    scan_event.src_ip,
                                                    vec![dst_port],
                                                    portscan_ban_secs,
                                                    comment,
                                                ));
                                            }
                                        });
                                    }
                                }
                            }
                        };

                        if use_journald {
                            info!("LFD enabled. Monitoring authentication stream directly via systemd-journald (units: {:?})", journal_units);
                            let journal_watcher = fwbull::lfd::watcher::JournaldWatcher::new(&journal_units);
                            let _ = journal_watcher.watch(&mut handler).await;
                        } else if let Some(log_path) = log_path_opt {
                            info!("LFD enabled. Monitoring default auth log at {:?}", log_path);
                            let watcher = fwbull::lfd::watcher::LogWatcher::new(log_path);
                            let _ = watcher.watch(&mut handler).await;
                        }
                    });
                }

                // 2. Custom log watchers
                for custom_watcher in &config.lfd.watchers {
                    info!(
                        "Starting custom LFD watcher '{}' on log {:?}",
                        custom_watcher.name, custom_watcher.log_path
                    );
                    let watcher = fwbull::lfd::watcher::LogWatcher::new(&custom_watcher.log_path);
                    let detector = match fwbull::lfd::detector::AuthLogDetector::from_custom_rules(
                        &custom_watcher.name,
                        &custom_watcher.ports,
                        &custom_watcher.rules,
                    ) {
                        Ok(d) => d,
                        Err(e) => {
                            error!(
                                "Failed to compile custom regex rules for watcher '{}': {}",
                                custom_watcher.name, e
                            );
                            continue;
                        }
                    };

                    let mut tracker = fwbull::lfd::tracker::FailureTracker::new(
                        custom_watcher.max_failures,
                        custom_watcher.failure_window(),
                    );
                    let temp_ban_secs = custom_watcher.temp_ban_secs;
                    let table_name_clone = table_name.to_string();
                    let ignore_list_clone = ignore_list.clone();
                    let escalator_clone = escalator.clone();
                    let deny_file_clone = deny_file_path.clone();
                    let watcher_name = custom_watcher.name.clone();
                    let bus_clone = event_bus.clone();

                    tokio::spawn(async move {
                        let b = NftablesBackend::new();
                        let _ = watcher
                            .watch(|line| {
                                if let Some(event) = detector.detect(line) {
                                    if ignore_list_clone.is_ignored(event.ip) {
                                        info!(
                                            "Watcher '{}': IP {} is in IGNORE list. Skipping ban.",
                                            watcher_name, event.ip
                                        );
                                        return;
                                    }

                                    info!(
                                        "Watcher '{}' Event: Threat detected from {} on rule {}",
                                        watcher_name, event.ip, event.service
                                    );
                                    let action = tracker.record_failure(event.ip);
                                    match action {
                                        fwbull::lfd::tracker::TrackAction::UnderThreshold(c, max) => {
                                            info!(
                                                "Watcher '{}': IP {} triggered rule (count {}/{})",
                                                watcher_name, event.ip, c, max
                                            );
                                        }
                                        fwbull::lfd::tracker::TrackAction::BanTriggered(c) => {
                                            let ip_str = event.ip.to_string();
                                            let b_clone = b.clone();
                                            let t_name = table_name_clone.clone();
                                            let d_path = deny_file_clone.clone();
                                            let esc = escalator_clone.clone();
                                            let service = event.service.clone();
                                            let w_name = watcher_name.clone();
                                            let bus = bus_clone.clone();
                                            let ports = event.ports.clone();

                                            tokio::spawn(async move {
                                                let esc_action = {
                                                    let mut esc_guard = esc.lock().await;
                                                    esc_guard.record_temp_ban(event.ip)
                                                };

                                                match esc_action {
                                                    fwbull::lfd::escalation::EscalationAction::PermanentBan(count) => {
                                                        warn!(
                                                            "🚨 LFD PERMANENT BAN: IP {} reached {} temporary bans (via watcher '{}'). Promoting to PERMANENT DENY!",
                                                            event.ip, count, w_name
                                                        );
                                                        let comment = format!("LFD permanent ban (repeated {} offender)", service);
                                                        let _ = IpSetManager::remove_ip(&b_clone, &t_name, &ip_str, SetKind::TempDeny, None).await;
                                                        if selective_ban && !ports.is_empty() {
                                                            for &p in &ports {
                                                                let _ = IpSetManager::remove_port_ban(&b_clone, &t_name, event.ip, p, false).await;
                                                            }
                                                        }
                                                        let _ = IpSetManager::add_ip(
                                                            &b_clone,
                                                            &t_name,
                                                            &ip_str,
                                                            SetKind::Deny,
                                                            None,
                                                            Some(&comment),
                                                            d_path.as_deref(),
                                                        ).await;
                                                        bus.publish(fwbull::events::SecurityEvent::permanent_ban(
                                                            event.ip,
                                                            service,
                                                            count,
                                                            comment,
                                                        ));
                                                    }
                                                    fwbull::lfd::escalation::EscalationAction::TempBan(ban_count, max_bans) => {
                                                        warn!(
                                                            "🚨 LFD TRIGGER: IP {} exceeded failure limit ({} attempts, ban {}/{}) on watcher '{}'. Applying temporary ban for {}s!",
                                                            event.ip, c, ban_count, max_bans, w_name, temp_ban_secs
                                                        );
                                                        let comment = format!("LFD {} ({})", w_name, service);

                                                        if selective_ban && !ports.is_empty() {
                                                            for &p in &ports {
                                                                let _ = IpSetManager::add_port_ban(
                                                                    &b_clone,
                                                                    &t_name,
                                                                    event.ip,
                                                                    p,
                                                                    false,
                                                                    Some(temp_ban_secs),
                                                                    Some(&comment),
                                                                )
                                                                .await;
                                                            }
                                                            info!("✅ LFD successfully banned {} on ports {:?} for {}s", ip_str, ports, temp_ban_secs);
                                                            bus.publish(fwbull::events::SecurityEvent::temp_ban_with_ports(
                                                                event.ip,
                                                                service,
                                                                ports,
                                                                temp_ban_secs,
                                                                comment,
                                                            ));
                                                        } else {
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
                                                                bus.publish(fwbull::events::SecurityEvent::temp_ban(
                                                                    event.ip,
                                                                    service,
                                                                    temp_ban_secs,
                                                                    comment,
                                                                ));
                                                            }
                                                        }
                                                    }
                                                }
                                            });
                                        }
                                    }
                                }
                            })
                            .await;
                    });
                }
            }

            tokio::signal::ctrl_c().await?;
            info!("Received shutdown signal. Stopping fwbull daemon.");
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
                        let target_path = output.unwrap_or_else(|| PathBuf::from("/etc/fwbull/fwbull.toml"));
                        info!("Writing imported configuration to {:?}...", target_path);
                        result.save(&target_path)?;
                        info!("✅ Successfully saved migrated configuration to {:?}", target_path);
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
        Some(Commands::Geoip { subcommand }) => {
            match subcommand {
                fwbull::cli::GeoipCommands::Update { countries, reload } => {
                    fwbull::cli::geoip::handle_geoip_update(&backend, &config, countries, reload).await?;
                }
                fwbull::cli::GeoipCommands::Status => {
                    fwbull::cli::geoip::handle_geoip_status(&config)?;
                }
            }
        }
        None => {
            display_status(&backend, &config).await?;
        }
    }

    Ok(())
}

async fn handle_cluster_command<B: FirewallBackend>(
    subcommand: &ClusterCommands,
    backend: &B,
    config: &FwConfig,
    config_path: &std::path::Path,
) -> anyhow::Result<()> {
    match subcommand {
        ClusterCommands::Healthcheck { quiet } => {
            let table_name = &config.network.table_name;
            match backend.table_exists("inet", table_name).await {
                Ok(true) => {
                    if !*quiet {
                        println!("HEALTHCHECK OK: table inet {} is active and responding", table_name);
                    }
                    std::process::exit(0);
                }
                Ok(false) => {
                    if !*quiet {
                        eprintln!("HEALTHCHECK FAILED: table inet {} does not exist", table_name);
                    }
                    std::process::exit(1);
                }
                Err(e) => {
                    if !*quiet {
                        eprintln!("HEALTHCHECK ERROR: failed to inspect nftables: {}", e);
                    }
                    std::process::exit(1);
                }
            }
        }
        ClusterCommands::Notify { state } => {
            let state_norm = state.to_lowercase();
            info!("Cluster HA state transition triggered: state={}", state_norm);
            match state_norm.as_str() {
                "master" => {
                    info!("Assuming MASTER role for cluster node '{}'", config.cluster.node_id);
                    println!("Node '{}' transitioning to MASTER", config.cluster.node_id);
                    // Run conntrackd commit if conntrackd is installed
                    let output = tokio::process::Command::new("conntrackd")
                        .arg("-c")
                        .output()
                        .await;
                    match output {
                        Ok(res) if res.status.success() => {
                            info!("Successfully committed conntrack cache to kernel");
                            println!("✅ Conntrack cache committed to kernel");
                        }
                        Ok(res) => {
                            warn!("conntrackd -c returned status: {}", res.status);
                        }
                        Err(e) => {
                            warn!("conntrackd execution skipped or unavailable: {}", e);
                        }
                    }
                    // Validate backend table exists
                    let table_name = &config.network.table_name;
                    match backend.table_exists("inet", table_name).await {
                        Ok(true) => {
                            info!("Table inet {} is active and verified", table_name);
                        }
                        Ok(false) => {
                            warn!("Table inet {} not active yet, attempting to start firewall...", table_name);
                            if let Err(e) = start_firewall(backend, config).await {
                                warn!("Unable to apply firewall rules during notify transition: {}", e);
                            }
                        }
                        Err(e) => {
                            warn!("Failed to query nftables table status: {}", e);
                        }
                    }
                    println!("✅ Node '{}' is active MASTER", config.cluster.node_id);
                }
                "backup" => {
                    info!("Assuming BACKUP role for cluster node '{}'", config.cluster.node_id);
                    println!("Node '{}' transitioning to BACKUP (standby listener)", config.cluster.node_id);
                    println!("✅ Node '{}' is in BACKUP state", config.cluster.node_id);
                }
                "fault" => {
                    warn!("Assuming FAULT role for cluster node '{}'", config.cluster.node_id);
                    println!("⚠️ Node '{}' transitioned to FAULT state", config.cluster.node_id);
                }
                other => {
                    eprintln!("Unknown cluster state: '{}'. Expected 'master', 'backup', or 'fault'.", other);
                    std::process::exit(1);
                }
            }
        }
        ClusterCommands::VerifyParity => {
            use sha2::{Digest, Sha256};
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
            let script = RulesetBuilder::build_with_geoip(config, geoip_db.as_ref());
            let mut script_hasher = Sha256::new();
            script_hasher.update(script.as_bytes());
            let script_hash = format!("{:x}", script_hasher.finalize());

            let config_content = std::fs::read_to_string(config_path).unwrap_or_default();
            let mut config_hasher = Sha256::new();
            config_hasher.update(config_content.as_bytes());
            let config_hash = format!("{:x}", config_hasher.finalize());

            println!("=== fwbull Cluster Parity Verification ===");
            println!("Node ID:          {}", config.cluster.node_id);
            println!("Cluster Enabled:  {}", config.cluster.enabled);
            println!("Cluster Bind:     {}", config.cluster.bind_addr);
            println!("Configured Peers: {:?}", config.cluster.peers);
            println!("Table Name:       inet {}", config.network.table_name);
            println!("------------------------------------------");
            println!("Config SHA256:    {}", config_hash);
            println!("Ruleset SHA256:   {}", script_hash);
            println!("==========================================");
            println!("Compare the Ruleset SHA256 against peer nodes. Matching hashes ensure identical filtering rules.");
        }
    }
    Ok(())
}

async fn start_firewall<B: FirewallBackend>(backend: &B, config: &FwConfig) -> anyhow::Result<()> {
    info!("Compiling and applying ruleset for table inet {}...", config.network.table_name);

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

        let loaded_count = if db_dir.exists() {
            match db.load_from_dir(&db_dir) {
                Ok(count) => count,
                Err(e) => {
                    warn!("Failed to load GeoIP database from {:?}: {}", db_dir, e);
                    0
                }
            }
        } else {
            0
        };

        if loaded_count == 0 {
            let countries = config.geoip.all_configured_countries();
            if !countries.is_empty() {
                info!(
                    "GeoIP is enabled with countries {:?} but local database is empty. Performing initial auto-provisioning into {:?}...",
                    countries, db_dir
                );
                let syncer = fwbull::firewall::geoip::GeoIpSyncer::new();
                let v4_url = &config.geoip.source_url_v4;
                let v6_url = if config.network.enable_ipv6 {
                    Some(config.geoip.source_url_v6.as_str())
                } else {
                    None
                };
                let results = syncer.sync_all(&countries, v4_url, v6_url, &db_dir).await;
                let synced_count: usize = results
                    .iter()
                    .filter(|r| r.success)
                    .map(|r| r.cidrs_v4_count + r.cidrs_v6_count)
                    .sum();
                if synced_count > 0 {
                    info!("Successfully auto-provisioned {} GeoIP CIDR networks into {:?}", synced_count, db_dir);
                    let _ = db.load_from_dir(&db_dir);
                } else {
                    warn!("Auto-provisioning GeoIP databases failed or retrieved 0 subnets. Continuing firewall startup.");
                }
            }
        } else {
            info!("Loaded {} GeoIP CIDR networks from {:?}", loaded_count, db_dir);
        }

        Some(db)
    } else {
        None
    };

    let ruleset = RulesetBuilder::build_with_geoip(config, geoip_db.as_ref());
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

async fn display_status<B: FirewallBackend>(backend: &B, config: &FwConfig) -> anyhow::Result<()> {
    let table_name = &config.network.table_name;
    let exists = backend.table_exists("inet", table_name).await.unwrap_or(false);
    println!("========================================");
    println!("         fwbull Firewall Status         ");
    println!("========================================");
    if exists {
        println!("Firewall:         ACTIVE [table inet {} is loaded]", table_name);
    } else {
        println!("Firewall:         INACTIVE [table inet {} not found]", table_name);
    }
    println!("LFD Service:      {}", if config.lfd.enabled { "ENABLED" } else { "DISABLED" });
    println!("GeoIP Blocking:   {}", if config.geoip.enabled { "ENABLED" } else { "DISABLED" });
    println!("DynDNS Service:   {}", if config.dyndns.enabled { "ENABLED" } else { "DISABLED" });
    println!(
        "Dirwatch:         {}",
        if config.dirwatch.enabled {
            format!("ENABLED ({} paths watched)", config.dirwatch.paths.len())
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "Process Watchdog: {}",
        if config.process_watchdog.enabled {
            format!(
                "ENABLED (interval: {}s, check_temp_dirs: {}, kill_process: {})",
                config.process_watchdog.interval_secs,
                config.process_watchdog.check_temp_dirs,
                config.process_watchdog.kill_process
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "Messenger Server: {}",
        if config.messenger.enabled {
            format!("ENABLED (port: {})", config.messenger.port)
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "Cluster Mesh:     {}",
        if config.cluster.enabled {
            format!(
                "ENABLED (node: '{}', {} peers)",
                config.cluster.node_id,
                config.cluster.peers.len()
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "Port Knocking:    {}",
        if config.portknocking.enabled {
            format!(
                "ENABLED ({} protected services)",
                config.portknocking.services.len()
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!("========================================");
    Ok(())
}
