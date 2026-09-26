/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::FwConfig;
use crate::firewall::backend::FirewallBackend;

pub async fn display_status<B: FirewallBackend>(
    backend: &B,
    config: &FwConfig,
) -> anyhow::Result<()> {
    let table_name = &config.network.table_name;
    let exists = backend
        .table_exists("inet", table_name)
        .await
        .unwrap_or(false);

    println!("========================================================================");
    println!("                         fwbull Firewall Status                         ");
    println!("========================================================================");

    println!("[ Configuration & Layout ]");
    if config.loaded_files.is_empty() {
        println!("  Config Files:         DEFAULT (No configuration files loaded)");
    } else {
        println!(
            "  Loaded Files:         {} file(s) ({})",
            config.loaded_files.len(),
            config
                .loaded_files
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if let Some(ref d) = config.conf_d_dir {
        println!("  Modular Directory:    {}", d.display());
    }
    println!();

    println!("[ Core Engine & Kernel ]");
    if exists {
        println!(
            "  Firewall Engine:      ACTIVE [table inet {} is loaded]",
            table_name
        );
    } else {
        println!(
            "  Firewall Engine:      INACTIVE [table inet {} not found]",
            table_name
        );
    }
    println!(
        "  Testing Mode:         {}",
        if config.general.testing_mode {
            format!(
                "ENABLED (auto-reverts after {}s)",
                config.general.testing_timeout_secs
            )
        } else {
            "DISABLED (Permanent Enforcement)".to_string()
        }
    );
    println!(
        "  SYN Flood Defense:    {}",
        if config.synflood.enabled {
            format!(
                "ENABLED (rate: {}/s, burst: {})",
                config.synflood.rate, config.synflood.burst
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Connection Limits:    {}",
        if config.connlimit.enabled {
            format!(
                "ENABLED (max: {} conns, ports: {:?})",
                config.connlimit.max_connections, config.connlimit.ports
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Port Flood Defense:   {}",
        if config.portflood.enabled {
            format!(
                "ENABLED (max: {} hits/{}s, ports: {:?})",
                config.portflood.max_hits, config.portflood.window_secs, config.portflood.ports
            )
        } else {
            "DISABLED".to_string()
        }
    );

    println!("\n[ Threat Defense & Reputation ]");
    println!(
        "  LFD Service:          {}",
        if config.lfd.enabled {
            format!(
                "ENABLED (max_failures: {}, window: {}s, temp_ban: {}s)",
                config.lfd.max_failures, config.lfd.failure_window_secs, config.lfd.temp_ban_secs
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Portscan Detection:   {}",
        if config.portscan.enabled {
            format!(
                "ENABLED (max_scans: {}, window: {}s, temp_ban: {}s)",
                config.portscan.max_scans,
                config.portscan.scan_window_secs,
                config.portscan.temp_ban_secs
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Threat Intelligence:  {}",
        if config.threat_intel.enabled {
            format!(
                "ENABLED ({} feeds active, AbuseIPDB auto-report: {})",
                config
                    .threat_intel
                    .feeds
                    .iter()
                    .filter(|f| f.enabled)
                    .count(),
                if config.threat_intel.abuseipdb.enabled
                    && config.threat_intel.abuseipdb.auto_report
                {
                    "ON"
                } else {
                    "OFF"
                }
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  GeoIP Blocking:       {}",
        if config.geoip.enabled {
            format!(
                "ENABLED ({} countries configured)",
                config.geoip.all_configured_countries().len()
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  DynDNS Whitelist:     {}",
        if config.dyndns.enabled {
            format!(
                "ENABLED ({} dynamic hosts tracked)",
                config.dyndns.hosts.len()
            )
        } else {
            "DISABLED".to_string()
        }
    );

    println!("\n[ Host & Process Integrity ]");
    println!(
        "  Real-Time ProcMon:    {}",
        if config.process_monitor.enabled {
            format!(
                "ENABLED (Netlink cn_proc, action: '{}', detect_deleted: {})",
                config.process_monitor.action, config.process_monitor.detect_deleted_binaries
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Process Watchdog:     {}",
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
        "  Dirwatch (Exploits):  {}",
        if config.dirwatch.enabled {
            format!("ENABLED ({} paths watched)", config.dirwatch.paths.len())
        } else {
            "DISABLED".to_string()
        }
    );

    println!("\n[ Mesh, Access & Microservices ]");
    println!(
        "  Cluster Mesh:         {}",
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
        "  Cluster Profile:      {}",
        if config.cluster_profile.enabled {
            format!(
                "ENABLED (preset: '{:?}', {} authorized nodes)",
                config.cluster_profile.preset,
                config.cluster_profile.nodes.len()
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Port Knocking:        {}",
        if config.portknocking.enabled {
            format!(
                "ENABLED ({} protected services)",
                config.portknocking.services.len()
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Container Discovery:  {}",
        if config.containers.enabled {
            format!(
                "ENABLED (Docker: {}, K8s: {}, filter_forward: {})",
                if config.containers.docker_support {
                    "ON"
                } else {
                    "OFF"
                },
                if config.containers.k8s_support {
                    "ON"
                } else {
                    "OFF"
                },
                if config.containers.filter_forward {
                    "ON"
                } else {
                    "OFF"
                },
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Messenger Server:     {}",
        if config.messenger.enabled {
            format!("ENABLED (http://0.0.0.0:{})", config.messenger.port)
        } else {
            "DISABLED".to_string()
        }
    );

    println!("\n[ Management, APIs & Telemetry ]");
    println!(
        "  Admin REST API:       {}",
        if config.api.enabled {
            format!("ENABLED (http://{})", config.api.bind_addr)
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Prometheus Metrics:   {}",
        if config.metrics.enabled {
            format!(
                "ENABLED (http://{}{})",
                config.metrics.bind_addr, config.metrics.path
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Cloudflare Edge WAF:  {}",
        if config.cloudflare.enabled {
            format!(
                "ENABLED (mode: '{}', sync_temp: {}, sync_perm: {})",
                config.cloudflare.mode,
                config.cloudflare.sync_temp_bans,
                config.cloudflare.sync_perm_bans
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Notifications:        {}",
        if config.notifications.enabled {
            let webhook_status = if config.notifications.webhook_url.is_some() {
                "Webhook: ON"
            } else {
                "Webhook: OFF"
            };
            let scripts_count = [
                config.notifications.on_ban.is_some(),
                config.notifications.on_unban.is_some(),
                config.notifications.on_portscan.is_some(),
                config.notifications.on_process.is_some(),
            ]
            .iter()
            .filter(|&&active| active)
            .count();
            format!(
                "ENABLED ({}, {} script hooks)",
                webhook_status, scripts_count
            )
        } else {
            "DISABLED".to_string()
        }
    );
    println!(
        "  Plugin IPC Sockets:   {}",
        if config.plugins.enabled {
            format!(
                "ENABLED (events: {:?}, control: {:?})",
                config
                    .plugins
                    .events_socket
                    .as_deref()
                    .map(|p| p.to_string_lossy())
                    .unwrap_or_default(),
                config
                    .plugins
                    .control_socket
                    .as_deref()
                    .map(|p| p.to_string_lossy())
                    .unwrap_or_default()
            )
        } else {
            "DISABLED".to_string()
        }
    );

    println!("========================================================================");
    Ok(())
}
