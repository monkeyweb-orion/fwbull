/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::FwConfig;
use crate::events::bus::EventBus;
use crate::firewall::backend::{FirewallBackend, NftablesBackend};
use crate::firewall::ipset::{IpSetManager, SetKind};
use crate::metrics::MetricsRegistry;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{error, info, warn};

pub fn spawn_metrics_poller<B: FirewallBackend + Clone + 'static>(
    backend: B,
    table_name: String,
    metrics_registry: Arc<MetricsRegistry>,
    shutdown_tx: &watch::Sender<bool>,
) {
    let mut shutdown_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        // Sync set counts every 120 seconds instead of continuous tight polling
        let mut interval = tokio::time::interval(Duration::from_secs(120));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if let Ok(temp) = backend.list_set("inet", &table_name, "temp_deny_ipv4").await {
                        metrics_registry.temp_deny_ips_count.store(temp.len() as u64, Ordering::Relaxed);
                    }
                    if let Ok(allow) = backend.list_set("inet", &table_name, "allow_ipv4").await {
                        metrics_registry.allow_ips_count.store(allow.len() as u64, Ordering::Relaxed);
                    }
                    if let Ok(deny) = backend.list_set("inet", &table_name, "deny_ipv4").await {
                        metrics_registry.deny_ips_count.store(deny.len() as u64, Ordering::Relaxed);
                    }
                }
            }
        }
    });
}

pub fn spawn_metrics_server(
    config: &FwConfig,
    metrics_registry: Arc<MetricsRegistry>,
    shutdown_tx: &watch::Sender<bool>,
) {
    if config.metrics.enabled {
        info!(
            "Initializing Prometheus metrics exporter on http://{}{}",
            config.metrics.bind_addr, config.metrics.path
        );
        let metrics_server = crate::metrics::MetricsServer::new(
            config.metrics.bind_addr.clone(),
            config.metrics.path.clone(),
            metrics_registry,
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = metrics_server.run(shutdown_rx).await {
                error!("Metrics server error: {}", e);
            }
        });
    }
}

pub fn spawn_admin_api(
    config: &FwConfig,
    event_bus: &EventBus,
    metrics_registry: Arc<MetricsRegistry>,
    shutdown_tx: &watch::Sender<bool>,
) {
    if config.api.enabled {
        info!(
            "Initializing Admin REST API server on http://{}",
            config.api.bind_addr
        );
        let admin_server =
            crate::api::AdminServer::new(config.api.clone(), event_bus.clone(), metrics_registry);
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = admin_server.run(shutdown_rx).await {
                error!("Admin REST API server error: {}", e);
            }
        });
    }
}

pub fn spawn_notifications(config: &FwConfig, event_bus: &EventBus) {
    if config.notifications.enabled {
        info!("Initializing notifications dispatcher...");
        if let Some(ref url) = config.notifications.webhook_url {
            info!("Registered webhook notifications to {}", url);
            let dispatcher = crate::events::webhook::WebhookDispatcher::new(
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
            || config.notifications.on_process.is_some()
        {
            info!("Registered external script execution hooks");
            let script_dispatcher = crate::events::script::ScriptDispatcher::new(
                config.notifications.on_ban.clone(),
                config.notifications.on_unban.clone(),
                config.notifications.on_portscan.clone(),
                config.notifications.on_process.clone(),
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
}

pub async fn spawn_ipc(
    config: &FwConfig,
    event_bus: &EventBus,
    backend: &NftablesBackend,
    table_name: &str,
    metrics_registry: Arc<MetricsRegistry>,
) {
    if config.plugins.enabled || config.api.enabled {
        info!("Initializing Unix Domain Socket IPC for plugins and fwbull-api...");
        let control_sock = config
            .plugins
            .control_socket
            .clone()
            .or_else(|| Some(PathBuf::from("/run/fwbull/control.sock")));
        let events_sock = if config.plugins.enabled {
            config.plugins.events_socket.clone()
        } else {
            None
        };
        let ipc_server = Arc::new(crate::events::ipc::IpcServer::new(
            events_sock,
            control_sock,
            event_bus.clone(),
            backend.clone(),
            table_name.to_string(),
            config.lists.deny_file.clone(),
            Some(metrics_registry),
        ));
        ipc_server.start().await;
    }
}

pub fn spawn_dyndns<B: FirewallBackend + Clone + 'static>(
    config: &FwConfig,
    backend: &B,
    table_name: &str,
    event_bus: &EventBus,
) {
    if config.dyndns.enabled && !config.dyndns.hosts.is_empty() {
        info!("Initializing Dynamic DNS (DynDNS) worker...");
        let dyndns_worker = crate::lfd::dyndns::DynDnsWorker::new(
            config.dyndns.hosts.clone(),
            config.dyndns.interval(),
            backend.clone(),
            table_name.to_string(),
            event_bus.clone(),
        );
        tokio::spawn(async move {
            dyndns_worker.run().await;
        });
    }
}

pub fn spawn_threat_intel<B: FirewallBackend + Clone + 'static>(
    config: &FwConfig,
    backend: &B,
    table_name: &str,
    metrics_registry: Arc<MetricsRegistry>,
    shutdown_tx: &watch::Sender<bool>,
) {
    if config.threat_intel.enabled && !config.threat_intel.feeds.is_empty() {
        info!("Initializing Threat Intelligence feed synchronization worker...");
        let sync_worker = crate::threat_intel::FeedSyncWorker::new(
            config.threat_intel.clone(),
            backend.clone(),
            table_name.to_string(),
            config.lists.allow_ips.clone(),
            Some(metrics_registry),
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            sync_worker.run(shutdown_rx).await;
        });
    }
}

pub fn spawn_abuseipdb(config: &FwConfig, event_bus: &EventBus, shutdown_tx: &watch::Sender<bool>) {
    if config.threat_intel.abuseipdb.enabled && config.threat_intel.abuseipdb.auto_report {
        info!("Initializing AbuseIPDB automatic threat reporter...");
        let abuse_client = Arc::new(crate::threat_intel::AbuseIpDbClient::new(
            config.threat_intel.abuseipdb.api_key.clone(),
        ));
        let reporter = crate::threat_intel::AbuseIpDbReporter::new(abuse_client, event_bus.clone());
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            reporter.run(shutdown_rx).await;
        });
    }
}

pub fn spawn_cloudflare<B: FirewallBackend + Clone + 'static>(
    config: &FwConfig,
    event_bus: &EventBus,
    backend: &B,
    shutdown_tx: &watch::Sender<bool>,
) {
    if config.cloudflare.enabled {
        info!("Initializing Cloudflare Edge WAF synchronizer worker...");
        let mut watcher_zones = std::collections::HashMap::new();
        for watcher in &config.lfd.watchers {
            if let Some(ref zone_id) = watcher.cloudflare_zone_id {
                watcher_zones.insert(watcher.name.clone(), zone_id.clone());
            }
        }
        let cf_reporter = crate::edge::CloudflareReporter::with_watcher_zones(
            config.cloudflare.clone(),
            event_bus.clone(),
            watcher_zones,
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            cf_reporter.run(shutdown_rx).await;
        });
    }

    if config.cloudflare.origin_protection.enabled {
        info!("Initializing Cloudflare Origin Protection syncer...");
        let syncer =
            crate::edge::CloudflareOriginSyncer::new(config.cloudflare.origin_protection.clone());
        let syncer_backend = backend.clone();
        let syncer_cfg = config.clone();
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            syncer
                .run_periodic_sync(syncer_cfg, syncer_backend, shutdown_rx)
                .await;
        });
    }
}

pub fn spawn_geoip_updater<B: FirewallBackend + Clone + 'static>(config: &FwConfig, backend: &B) {
    if config.geoip.enabled && config.geoip.auto_update {
        let update_days = config.geoip.update_interval_days.max(1);
        info!(
            "Initializing GeoIP periodic auto-updater (interval: {} days)...",
            update_days
        );
        let b = backend.clone();
        let cfg = config.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(update_days * 86400));
            // First tick fires immediately, so skip it to avoid re-syncing right after boot
            interval.tick().await;
            loop {
                interval.tick().await;
                let countries = cfg.geoip.all_configured_countries();
                if countries.is_empty() {
                    continue;
                }
                info!(
                    "Triggering scheduled GeoIP database update for {:?}...",
                    countries
                );
                let db_dir = cfg.geoip.db_path.clone().unwrap_or_else(|| {
                    let default_dir = PathBuf::from("/var/lib/fwbull/geoip");
                    if default_dir.exists() {
                        default_dir
                    } else {
                        PathBuf::from("/usr/share/fwbull/geoip")
                    }
                });
                let syncer = crate::firewall::geoip::GeoIpSyncer::new();
                let v4_url = &cfg.geoip.source_url_v4;
                let v6_url = if cfg.network.enable_ipv6 {
                    Some(cfg.geoip.source_url_v6.as_str())
                } else {
                    None
                };
                let results = syncer.sync_all(&countries, v4_url, v6_url, &db_dir).await;
                let success_count = results.iter().filter(|r| r.success).count();
                info!(
                    "Scheduled GeoIP update finished: {}/{} countries updated.",
                    success_count,
                    results.len()
                );

                // Hot reload into running kernel sets
                let mut db = crate::firewall::geoip::GeoIpDatabase::new();
                if let Ok(count) = db.load_from_dir(&db_dir) {
                    if let Ok(res) = b.reload_geoip_sets(&cfg, &db).await {
                        if res.success {
                            info!(
                                "nftables GeoIP sets successfully reloaded with {} subnets.",
                                count
                            );
                        } else {
                            warn!("Failed to reload nftables GeoIP sets: {}", res.stderr);
                        }
                    }
                }
            }
        });
    }
}

pub fn spawn_dirwatch(config: &FwConfig, event_bus: &EventBus, shutdown_tx: &watch::Sender<bool>) {
    if config.dirwatch.enabled && !config.dirwatch.paths.is_empty() {
        info!("Initializing Dirwatch exploit & webshell detector...");
        let dirwatcher =
            crate::audit::dirwatch::Dirwatcher::new(config.dirwatch.clone(), event_bus.clone());
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = dirwatcher.run(shutdown_rx).await {
                error!("Dirwatch service error: {}", e);
            }
        });
    }
}

pub fn spawn_procwatch(config: &FwConfig, event_bus: &EventBus, shutdown_tx: &watch::Sender<bool>) {
    if config.process_watchdog.enabled {
        info!("Initializing Process Watchdog monitoring service...");
        let procwatch = crate::audit::procwatch::ProcessWatchdog::new(
            config.process_watchdog.clone(),
            event_bus.clone(),
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = procwatch.run(shutdown_rx).await {
                error!("Process Watchdog service error: {}", e);
            }
        });
    }
}

pub fn spawn_process_monitor(
    config: &FwConfig,
    event_bus: &EventBus,
    shutdown_tx: &watch::Sender<bool>,
) {
    if config.process_monitor.enabled {
        info!("Initializing Real-time Process Monitor service (Netlink cn_proc)...");
        let proc_monitor = crate::process_monitor::ProcessMonitorService::new(
            config.process_monitor.clone(),
            Some(event_bus.clone()),
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = proc_monitor.run(shutdown_rx).await {
                error!("Process Monitor service error: {}", e);
            }
        });
    }
}

pub fn spawn_messenger(config: &FwConfig, shutdown_tx: &watch::Sender<bool>) {
    if config.messenger.enabled {
        info!(
            "Initializing embedded Messenger HTTP notification service on port {}...",
            config.messenger.port
        );
        let messenger = crate::service::messenger::MessengerService::new(config.messenger.clone());
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = messenger.run(shutdown_rx).await {
                error!("Messenger service error: {}", e);
            }
        });
    }
}

pub fn spawn_cluster_mesh(
    config: &FwConfig,
    backend: &NftablesBackend,
    table_name: &str,
    event_bus: &EventBus,
    shutdown_tx: &watch::Sender<bool>,
) {
    if config.cluster.enabled {
        info!(
            "Initializing Cluster Mesh state sync worker (node_id: '{}', peers: {:?})...",
            config.cluster.node_id, config.cluster.peers
        );
        let cluster_worker = crate::cluster::ClusterMeshWorker::new(
            config.cluster.clone(),
            event_bus.clone(),
            backend.clone(),
            table_name.to_string(),
            config.lists.deny_file.clone(),
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = cluster_worker.run(shutdown_rx).await {
                error!("Cluster Mesh worker error: {}", e);
            }
        });
    }
}

pub fn spawn_portknocking(
    config: &FwConfig,
    backend: &NftablesBackend,
    table_name: &str,
    event_bus: &EventBus,
    shutdown_tx: &watch::Sender<bool>,
) {
    if config.portknocking.enabled && !config.portknocking.services.is_empty() {
        info!(
            "Initializing Dynamic Port Knocking worker protecting {} services...",
            config.portknocking.services.len()
        );
        let knock_worker = crate::auth::portknocking::PortKnockingWorker::new(
            config.portknocking.clone(),
            event_bus.clone(),
            backend.clone(),
            table_name.to_string(),
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = knock_worker.run(shutdown_rx).await {
                error!("Port Knocking worker error: {}", e);
            }
        });
    }
}

pub fn spawn_lfd(config: &FwConfig, table_name: &str, event_bus: &EventBus) {
    if config.lfd.enabled {
        let ignore_list = Arc::new(crate::lfd::ignore::IgnoreList::new(
            &config.lists.ignore_ips,
            config.lists.ignore_file.as_deref(),
        ));
        let escalator = Arc::new(tokio::sync::Mutex::new(
            crate::lfd::escalation::BanEscalator::new(
                config.lfd.perm_block_enabled,
                config.lfd.perm_block_count,
                Duration::from_secs(config.lfd.perm_block_window_secs),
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
            let detector = crate::lfd::detector::AuthLogDetector::new();
            let mut tracker = crate::lfd::tracker::FailureTracker::new(
                config.lfd.max_failures,
                config.lfd.failure_window(),
            );
            let temp_ban_secs = config.lfd.temp_ban_secs;
            let table_name_clone = table_name.to_string();

            let portscan_enabled = config.portscan.enabled;
            let portscan_detector =
                crate::portscan::PortscanDetector::new(&config.portscan.log_prefix);
            let mut portscan_tracker = crate::lfd::tracker::FailureTracker::new(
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
                            info!(
                                "LFD Notice: IP {} is in IGNORE list. Skipping ban.",
                                event.ip
                            );
                            return;
                        }

                        info!(
                            "LFD Event: Auth failure from {} on service {}",
                            event.ip, event.service
                        );
                        let action = tracker.record_failure(event.ip);
                        match action {
                            crate::lfd::tracker::TrackAction::UnderThreshold(c, max) => {
                                info!("IP {} failed login (attempt {}/{})", event.ip, c, max);
                            }
                            crate::lfd::tracker::TrackAction::BanTriggered(c) => {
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
                                        crate::lfd::escalation::EscalationAction::PermanentBan(
                                            count,
                                        ) => {
                                            warn!(
                                                 "🚨 LFD PERMANENT BAN: IP {} reached {} temporary bans. Promoting to PERMANENT DENY!",
                                                event.ip, count
                                            );
                                            let comment = format!(
                                                "LFD permanent ban (repeated {} offender)",
                                                service
                                            );
                                            let _ = IpSetManager::remove_ip(
                                                &b_clone,
                                                &t_name,
                                                &ip_str,
                                                SetKind::TempDeny,
                                                None,
                                            )
                                            .await;
                                            if selective_ban && !ports.is_empty() {
                                                for &p in &ports {
                                                    let _ = IpSetManager::remove_port_ban(
                                                        &b_clone, &t_name, event.ip, p, false,
                                                    )
                                                    .await;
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
                                            )
                                            .await;
                                            bus.publish(
                                                crate::events::SecurityEvent::permanent_ban(
                                                    event.ip, service, count, comment,
                                                ),
                                            );
                                        }
                                        crate::lfd::escalation::EscalationAction::TempBan(
                                            ban_count,
                                            max_bans,
                                        ) => {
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
                                                bus.publish(crate::events::SecurityEvent::temp_ban_with_ports(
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
                                                    error!(
                                                        "Failed to apply LFD ban on {}: {}",
                                                        ip_str, e
                                                    );
                                                } else {
                                                    info!(
                                                        "✅ LFD successfully banned {} for {}s",
                                                        ip_str, temp_ban_secs
                                                    );
                                                    bus.publish(
                                                        crate::events::SecurityEvent::temp_ban(
                                                            event.ip,
                                                            service,
                                                            temp_ban_secs,
                                                            comment,
                                                        ),
                                                    );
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
                            if let crate::lfd::tracker::TrackAction::BanTriggered(c) = action {
                                warn!(
                                    "🚨 PORTSCAN TRIGGER: IP {} touched {} closed ports. Applying temporary ban for {}s!",
                                    scan_event.src_ip, c, portscan_ban_secs
                                );
                                let ip_str = scan_event.src_ip.to_string();
                                let comment = format!(
                                    "Portscan detector (touched port {})",
                                    scan_event.dst_port
                                );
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
                                    )
                                    .await;
                                    if res.is_ok() {
                                        bus.publish(crate::events::SecurityEvent::portscan(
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
                    let journal_watcher = crate::lfd::watcher::JournaldWatcher::new(&journal_units);
                    let _ = journal_watcher.watch(&mut handler).await;
                } else if let Some(log_path) = log_path_opt {
                    info!("LFD enabled. Monitoring default auth log at {:?}", log_path);
                    let watcher = crate::lfd::watcher::LogWatcher::new(log_path);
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
            let watcher = crate::lfd::watcher::LogWatcher::new(&custom_watcher.log_path);
            let detector = match crate::lfd::detector::AuthLogDetector::from_custom_rules(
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

            let mut tracker = crate::lfd::tracker::FailureTracker::new(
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
                                crate::lfd::tracker::TrackAction::UnderThreshold(c, max) => {
                                    info!(
                                        "Watcher '{}': IP {} triggered rule (count {}/{})",
                                        watcher_name, event.ip, c, max
                                    );
                                }
                                crate::lfd::tracker::TrackAction::BanTriggered(c) => {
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
                                            crate::lfd::escalation::EscalationAction::PermanentBan(count) => {
                                                warn!(
                                                    "🚨 LFD PERMANENT BAN: IP {} reached {} temporary bans on watcher '{}'. Promoting to PERMANENT DENY!",
                                                    event.ip, count, w_name
                                                );
                                                let comment = format!("LFD {} permanent ban ({})", w_name, service);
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
                                                bus.publish(crate::events::SecurityEvent::permanent_ban(
                                                    event.ip,
                                                    service,
                                                    count,
                                                    comment,
                                                ));
                                            }
                                            crate::lfd::escalation::EscalationAction::TempBan(ban_count, max_bans) => {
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
                                                    bus.publish(crate::events::SecurityEvent::temp_ban_with_ports(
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
                                                        bus.publish(crate::events::SecurityEvent::temp_ban(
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
}
