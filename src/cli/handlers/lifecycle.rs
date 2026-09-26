/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::FwConfig;
use crate::firewall::backend::{FirewallBackend, NftablesBackend};
use crate::firewall::ruleset::RulesetBuilder;
use std::path::PathBuf;
use tracing::{error, info, warn};

pub async fn start_firewall<B: FirewallBackend + Clone>(
    backend: &B,
    config: &FwConfig,
) -> anyhow::Result<()> {
    info!(
        "Compiling and applying ruleset for table inet {}...",
        config.network.table_name
    );

    let geoip_db = if config.geoip.enabled {
        let mut db = crate::firewall::geoip::GeoIpDatabase::new();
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
                let syncer = crate::firewall::geoip::GeoIpSyncer::new();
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
                    info!(
                        "Successfully auto-provisioned {} GeoIP CIDR networks into {:?}",
                        synced_count, db_dir
                    );
                    let _ = db.load_from_dir(&db_dir);
                } else {
                    warn!("Auto-provisioning GeoIP databases failed or retrieved 0 subnets. Continuing firewall startup.");
                }
            }
        } else {
            info!(
                "Loaded {} GeoIP CIDR networks from {:?}",
                loaded_count, db_dir
            );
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

    // Populate Threat Intelligence sets from cache or auto-sync if enabled
    if config.threat_intel.enabled && !config.threat_intel.feeds.is_empty() {
        let sync_worker = crate::threat_intel::FeedSyncWorker::new(
            config.threat_intel.clone(),
            backend.clone(),
            config.network.table_name.clone(),
            config.lists.allow_ips.clone(),
            None,
        );

        let (loaded_v4, loaded_v6) = sync_worker.load_cache_and_apply().await.unwrap_or((0, 0));
        if loaded_v4 == 0 && loaded_v6 == 0 {
            info!("Threat Intelligence is enabled but cache is empty. Performing initial feed synchronization...");
            let _ = sync_worker.sync_feeds().await;
        }
    }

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

pub async fn stop_firewall<B: FirewallBackend>(
    backend: &B,
    table_name: &str,
) -> anyhow::Result<()> {
    info!("Flushing and removing table inet {}...", table_name);
    let res = backend.delete_table("inet", table_name).await?;
    if res.success || res.stderr.contains("No such file or directory") {
        info!("Firewall stopped. Table inet {} removed.", table_name);
    } else {
        warn!("Stop notice: {}", res.stderr.trim());
    }
    Ok(())
}

pub async fn restart_firewall<B: FirewallBackend + Clone>(
    backend: &B,
    config: &FwConfig,
) -> anyhow::Result<()> {
    stop_firewall(backend, &config.network.table_name).await?;
    start_firewall(backend, config).await
}
