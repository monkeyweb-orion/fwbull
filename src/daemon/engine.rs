/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::FwConfig;
use crate::events::bus::EventBus;
use crate::firewall::backend::NftablesBackend;
use crate::metrics::MetricsRegistry;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

pub struct DaemonEngine;

impl DaemonEngine {
    pub async fn run(backend: NftablesBackend, config: FwConfig) -> anyhow::Result<()> {
        info!("Running fwbull in daemon mode...");
        // Ensure firewall rules are applied first
        let mut active_config = config.clone();
        active_config.general.testing_mode = false; // permanent when running as daemon
        crate::cli::handlers::lifecycle::start_firewall(&backend, &active_config).await?;

        let table_name = config.network.table_name.clone();

        // Initialize Master Shutdown Channel for Background Services
        let (shutdown_tx, _) = watch::channel(false);

        // Initialize Central Event Bus
        let event_bus = EventBus::default();

        // Initialize Prometheus Metrics Registry
        let metrics_registry = Arc::new(MetricsRegistry::new());
        metrics_registry
            .allow_ips_count
            .store(config.lists.allow_ips.len() as u64, Ordering::Relaxed);
        metrics_registry
            .deny_ips_count
            .store(config.lists.deny_ips.len() as u64, Ordering::Relaxed);
        if config.cluster.enabled {
            metrics_registry
                .cluster_peers_count
                .store(config.cluster.peers.len() as u64, Ordering::Relaxed);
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
        super::subsystems::spawn_metrics_poller(
            backend.clone(),
            table_name.clone(),
            metrics_registry.clone(),
            &shutdown_tx,
        );

        // Initialize Prometheus Metrics HTTP Server if enabled
        super::subsystems::spawn_metrics_server(&config, metrics_registry.clone(), &shutdown_tx);

        // Initialize Admin REST API Server if enabled
        super::subsystems::spawn_admin_api(
            &config,
            &event_bus,
            metrics_registry.clone(),
            &shutdown_tx,
        );

        // Initialize Notifications (Webhooks & Script Hooks)
        super::subsystems::spawn_notifications(&config, &event_bus);

        // Initialize Unix Domain Socket IPC (Plugins & Control / Admin API)
        super::subsystems::spawn_ipc(
            &config,
            &event_bus,
            &backend,
            &table_name,
            metrics_registry.clone(),
        )
        .await;

        // Initialize Dynamic DNS (DynDNS) Worker
        super::subsystems::spawn_dyndns(&config, &backend, &table_name, &event_bus);

        // Initialize Threat Intelligence Feed Synchronizer
        super::subsystems::spawn_threat_intel(
            &config,
            &backend,
            &table_name,
            metrics_registry.clone(),
            &shutdown_tx,
        );

        // Initialize AbuseIPDB Auto-Reporter
        super::subsystems::spawn_abuseipdb(&config, &event_bus, &shutdown_tx);

        // Initialize Cloudflare Edge Synchronizer & Origin Protection
        super::subsystems::spawn_cloudflare(&config, &event_bus, &backend, &shutdown_tx);

        // Initialize GeoIP Background Periodic Auto-Updater
        super::subsystems::spawn_geoip_updater(&config, &backend);

        // Initialize Directory Watcher (Integrity Monitoring)
        super::subsystems::spawn_dirwatch(&config, &event_bus, &shutdown_tx);

        // Initialize /proc Watcher (Suspicious Process Discovery)
        super::subsystems::spawn_procwatch(&config, &event_bus, &shutdown_tx);

        // Initialize Continuous Process & Resource Monitor (ProcMon)
        super::subsystems::spawn_process_monitor(&config, &event_bus, &shutdown_tx);

        // Initialize Messenger Alerts (Telegram, Discord, Slack)
        super::subsystems::spawn_messenger(&config, &shutdown_tx);

        // Initialize Distributed Cluster Mesh Sync
        super::subsystems::spawn_cluster_mesh(
            &config,
            &backend,
            &table_name,
            &event_bus,
            &shutdown_tx,
        );

        // Initialize Port Knocking Daemon
        super::subsystems::spawn_portknocking(
            &config,
            &backend,
            &table_name,
            &event_bus,
            &shutdown_tx,
        );

        // Initialize Log Failure Daemon (LFD)
        super::subsystems::spawn_lfd(&config, &table_name, &event_bus);

        info!("All background daemons initialized. Awaiting shutdown signal...");

        super::signals::wait_for_shutdown().await?;

        let _ = shutdown_tx.send(true);
        info!("Cleaning up and exiting fwbull daemon.");
        Ok(())
    }
}
