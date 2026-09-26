/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::FwConfig;
use crate::firewall::backend::FirewallBackend;
use crate::threat_intel::FeedSyncWorker;
use anyhow::Result;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

/// Formats a SystemTime into a human-readable relative time (e.g. "5m ago", "2d ago").
fn format_system_time(st: Option<SystemTime>) -> String {
    if let Some(time) = st {
        if let Ok(elapsed) = time.elapsed() {
            let secs = elapsed.as_secs();
            if secs < 60 {
                format!("{}s ago", secs)
            } else if secs < 3600 {
                format!("{}m ago", secs / 60)
            } else if secs < 86400 {
                format!("{}h ago", secs / 3600)
            } else {
                format!("{}d ago", secs / 86400)
            }
        } else {
            "just now".to_string()
        }
    } else {
        "-".to_string()
    }
}

/// Formats file size into KB or MB.
fn format_file_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

/// Executes the `fwbull threat status` subcommand.
pub fn handle_threat_status(config: &FwConfig) -> Result<()> {
    println!("=== fwbull Threat Intelligence Status ===");
    let status_str = if config.threat_intel.enabled {
        "ENABLED"
    } else {
        "DISABLED (threat intelligence is disabled in configuration)"
    };
    println!("Status:             {}", status_str);
    println!(
        "Sync Interval:      {}s ({}h)",
        config.threat_intel.sync_interval_secs,
        config.threat_intel.sync_interval_secs / 3600
    );
    println!(
        "Download Timeout:   {}s",
        config.threat_intel.download_timeout_secs
    );

    let cache_path = Path::new(config.threat_intel.cache_path());
    println!("Cache Path:         {}", cache_path.display());

    if cache_path.exists() {
        let meta = fs::metadata(cache_path).ok();
        let modified = meta.as_ref().and_then(|m| m.modified().ok());
        let file_size = meta.as_ref().map(|m| m.len()).unwrap_or(0);

        match crate::threat_intel::ThreatCache::load_from_cache(cache_path) {
            Ok((v4_list, v6_list, _ts)) => {
                println!(
                    "Cache State:        VALID ({}, modified {})",
                    format_file_size(file_size),
                    format_system_time(modified)
                );
                println!(
                    "Cached Subnets:     {} IPv4, {} IPv6",
                    v4_list.len(),
                    v6_list.len()
                );
            }
            Err(e) => {
                println!("Cache State:        CORRUPTED ({})", e);
            }
        }
    } else {
        println!("Cache State:        NOT FOUND (run 'fwbull threat sync' to initialize)");
    }

    let enabled_feeds = config
        .threat_intel
        .feeds
        .iter()
        .filter(|f| f.enabled)
        .count();
    let total_feeds = config.threat_intel.feeds.len();

    println!("--------------------------------------------------");
    println!(
        "Configured Feeds:   {}/{} enabled",
        enabled_feeds, total_feeds
    );
    for feed in &config.threat_intel.feeds {
        let mark = if feed.enabled {
            "✓ [ENABLED] "
        } else {
            "✗ [DISABLED]"
        };
        println!("  {} {:<16} -> {}", mark, feed.name, feed.url);
    }

    println!("--------------------------------------------------");
    println!(
        "AbuseIPDB Sync:     {}",
        if config.threat_intel.abuseipdb.enabled {
            format!(
                "ENABLED (auto_report: {}, confidence threshold: {}%)",
                config.threat_intel.abuseipdb.auto_report,
                config.threat_intel.abuseipdb.confidence_threshold
            )
        } else {
            "DISABLED".to_string()
        }
    );

    Ok(())
}

/// Executes the `fwbull threat sync` subcommand.
pub async fn handle_threat_sync<B: FirewallBackend + Clone>(
    backend: &B,
    config: &FwConfig,
) -> Result<()> {
    println!("=== fwbull Threat Intelligence Synchronization ===");
    println!(
        "Sync Interval:   {}s",
        config.threat_intel.sync_interval_secs
    );
    println!("Cache Path:      {}", config.threat_intel.cache_path());
    println!("--------------------------------------------------");

    let enabled_feeds = config
        .threat_intel
        .feeds
        .iter()
        .filter(|f| f.enabled)
        .collect::<Vec<_>>();

    if enabled_feeds.is_empty() {
        println!("No threat intelligence feeds are enabled in fwbull.toml.");
        return Ok(());
    }

    println!("Synchronizing {} active feeds...", enabled_feeds.len());
    for feed in &enabled_feeds {
        println!("  • Fetching '{}' ({})", feed.name, feed.url);
    }

    let worker = FeedSyncWorker::new(
        config.threat_intel.clone(),
        backend.clone(),
        config.network.table_name.clone(),
        config.lists.allow_ips.clone(),
        None,
    );

    match worker.sync_feeds().await {
        Ok((v4_count, v6_count)) => {
            println!("--------------------------------------------------");
            println!("✓ Synchronization completed successfully!");
            println!("  Active IPv4 Subnets in Kernel: {:>6}", v4_count);
            println!("  Active IPv6 Subnets in Kernel: {:>6}", v6_count);
            println!(
                "  Total Protected Subnets:       {:>6}",
                v4_count + v6_count
            );
            println!(
                "  Disk Cache Saved to:           {}",
                config.threat_intel.cache_path()
            );
        }
        Err(e) => {
            eprintln!("--------------------------------------------------");
            eprintln!("✗ Synchronization failed: {}", e);
            anyhow::bail!("Threat intel sync failed: {}", e);
        }
    }

    Ok(())
}
