/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::FwConfig;
use crate::firewall::backend::FirewallBackend;
use crate::firewall::geoip::{GeoIpDatabase, GeoIpSyncer};
use anyhow::Result;
use std::collections::HashSet;
use std::path::PathBuf;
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

/// Executes the `fwbull geoip update` subcomando.
pub async fn handle_geoip_update<B: FirewallBackend>(
    backend: &B,
    config: &FwConfig,
    countries_arg: Option<Vec<String>>,
    reload: bool,
) -> Result<()> {
    let target_countries = if let Some(c) = countries_arg {
        c.into_iter()
            .map(|s| s.trim().to_uppercase())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        config.geoip.all_configured_countries()
    };

    if target_countries.is_empty() {
        println!("No countries specified or configured in fwbull.toml ([geoip.cc_deny], [geoip.cc_allow], [geoip.cc_allow_ports]).");
        println!("Specify countries explicitly via '--countries US,CN' or configure them in fwbull.toml.");
        return Ok(());
    }

    let db_dir = config.geoip.db_path.clone().unwrap_or_else(|| {
        let default_dir = PathBuf::from("/var/lib/fwbull/geoip");
        if default_dir.exists() {
            default_dir
        } else {
            PathBuf::from("/usr/share/fwbull/geoip")
        }
    });

    println!("=== fwbull GeoIP Database Synchronization ===");
    println!("Target Directory:  {:?}", db_dir);
    println!("Selected Countries: {:?}", target_countries);
    println!("IPv4 Source:       {}", config.geoip.source_url_v4);
    if config.network.enable_ipv6 {
        println!("IPv6 Source:       {}", config.geoip.source_url_v6);
    }
    println!("--------------------------------------------------");

    let syncer = GeoIpSyncer::new();
    let v4_url = &config.geoip.source_url_v4;
    let v6_url = if config.network.enable_ipv6 {
        Some(config.geoip.source_url_v6.as_str())
    } else {
        None
    };

    let results = syncer
        .sync_all(&target_countries, v4_url, v6_url, &db_dir)
        .await;

    let mut success_count = 0;
    let mut total_cidrs = 0;

    for r in &results {
        if r.success {
            success_count += 1;
            let subnets = r.cidrs_v4_count + r.cidrs_v6_count;
            total_cidrs += subnets;
            println!(
                "  ✓ [{}] {:>5} IPv4, {:>5} IPv6 subnets saved",
                r.country, r.cidrs_v4_count, r.cidrs_v6_count
            );
        } else {
            eprintln!(
                "  ✗ [{}] Sync failed: {}",
                r.country,
                r.error.as_deref().unwrap_or("unknown error")
            );
        }
    }

    println!("--------------------------------------------------");
    println!(
        "Summary: {}/{} countries updated (total {} CIDR subnets).",
        success_count,
        results.len(),
        total_cidrs
    );

    if reload {
        if !config.geoip.enabled {
            println!(
                "Notice: [geoip.enabled] is false in fwbull.toml. Skipping nftables set reload."
            );
        } else {
            println!("Applying atomic reload to nftables GeoIP sets...");
            let mut db = GeoIpDatabase::new();
            match db.load_from_dir(&db_dir) {
                Ok(count) => {
                    let res = backend.reload_geoip_sets(config, &db).await?;
                    if res.success {
                        println!("  ✓ nftables GeoIP sets atomically reloaded in kernel ({} subnets active).", count);
                    } else {
                        eprintln!("  ✗ Failed to reload nftables sets:\n{}", res.stderr);
                    }
                }
                Err(e) => {
                    eprintln!(
                        "  ✗ Failed to load updated GeoIP files from {:?}: {}",
                        db_dir, e
                    );
                }
            }
        }
    }

    Ok(())
}

/// Executes the `fwbull geoip status` subcomando.
pub fn handle_geoip_status(config: &FwConfig) -> Result<()> {
    let db_dir = config.geoip.db_path.clone().unwrap_or_else(|| {
        let default_dir = PathBuf::from("/var/lib/fwbull/geoip");
        if default_dir.exists() {
            default_dir
        } else {
            PathBuf::from("/usr/share/fwbull/geoip")
        }
    });

    println!("=== fwbull GeoIP Database Status ===");
    println!("Enabled in Config:  {}", config.geoip.enabled);
    println!("Database Directory: {:?}", db_dir);
    println!(
        "Auto-Update:        {} (every {} days)",
        config.geoip.auto_update, config.geoip.update_interval_days
    );
    let configured = config.geoip.all_configured_countries();
    println!("Configured Countries: {:?}", configured);
    println!("--------------------------------------------------");

    let items = GeoIpDatabase::inspect_dir(&db_dir)?;
    if items.is_empty() {
        println!("No localized country zone files found in {:?}.", db_dir);
        if !configured.is_empty() {
            println!(
                "\nAction Required: Run 'sudo fwbull geoip update' to download zones for {:?}.",
                configured
            );
        }
        return Ok(());
    }

    println!(
        "{:<8} {:<12} {:<12} {:<14} {:<10}",
        "COUNTRY", "IPV4 CIDRS", "IPV6 CIDRS", "LAST MODIFIED", "STATUS"
    );

    let available_codes: HashSet<String> = items.iter().map(|i| i.country.clone()).collect();
    let configured_set: HashSet<String> = configured.into_iter().collect();

    for item in &items {
        let mod_str = format_system_time(item.modified);
        let status = if configured_set.contains(&item.country) {
            "ACTIVE"
        } else {
            "CACHED"
        };

        println!(
            "{:<8} {:<12} {:<12} {:<14} {:<10}",
            item.country, item.v4_cidrs, item.v6_cidrs, mod_str, status
        );
    }

    // Check for missing configured countries
    let mut missing = Vec::new();
    for cc in &configured_set {
        if !available_codes.contains(cc) {
            missing.push(cc.as_str());
        }
    }

    if !missing.is_empty() {
        println!("--------------------------------------------------");
        println!(
            "WARNING: The following configured countries are missing local zone files: {:?}",
            missing
        );
        println!("Run 'sudo fwbull geoip update' to download missing zones.");
    }

    Ok(())
}
