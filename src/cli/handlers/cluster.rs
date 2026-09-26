/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::lifecycle::start_firewall;
use crate::cli::ClusterCommands;
use crate::config::FwConfig;
use crate::firewall::backend::FirewallBackend;
use crate::firewall::ruleset::RulesetBuilder;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

pub async fn handle_cluster_command<B: FirewallBackend + Clone>(
    subcommand: &ClusterCommands,
    backend: &B,
    config: &FwConfig,
    config_path: &Path,
) -> anyhow::Result<()> {
    match subcommand {
        ClusterCommands::Healthcheck { quiet } => {
            let table_name = &config.network.table_name;
            match backend.table_exists("inet", table_name).await {
                Ok(true) => {
                    if !*quiet {
                        println!(
                            "HEALTHCHECK OK: table inet {} is active and responding",
                            table_name
                        );
                    }
                    std::process::exit(0);
                }
                Ok(false) => {
                    if !*quiet {
                        eprintln!(
                            "HEALTHCHECK FAILED: table inet {} does not exist",
                            table_name
                        );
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
            info!(
                "Cluster HA state transition triggered: state={}",
                state_norm
            );
            match state_norm.as_str() {
                "master" => {
                    info!(
                        "Assuming MASTER role for cluster node '{}'",
                        config.cluster.node_id
                    );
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
                            warn!(
                                "Table inet {} not active yet, attempting to start firewall...",
                                table_name
                            );
                            if let Err(e) = start_firewall(backend, config).await {
                                warn!(
                                    "Unable to apply firewall rules during notify transition: {}",
                                    e
                                );
                            }
                        }
                        Err(e) => {
                            warn!("Failed to query nftables table status: {}", e);
                        }
                    }
                    println!("✅ Node '{}' is active MASTER", config.cluster.node_id);
                }
                "backup" => {
                    info!(
                        "Assuming BACKUP role for cluster node '{}'",
                        config.cluster.node_id
                    );
                    println!(
                        "Node '{}' transitioning to BACKUP (standby listener)",
                        config.cluster.node_id
                    );
                    println!("✅ Node '{}' is in BACKUP state", config.cluster.node_id);
                }
                "fault" => {
                    warn!(
                        "Assuming FAULT role for cluster node '{}'",
                        config.cluster.node_id
                    );
                    println!(
                        "⚠️ Node '{}' transitioned to FAULT state",
                        config.cluster.node_id
                    );
                }
                other => {
                    eprintln!(
                        "Unknown cluster state: '{}'. Expected 'master', 'backup', or 'fault'.",
                        other
                    );
                    std::process::exit(1);
                }
            }
        }
        ClusterCommands::VerifyParity => {
            use sha2::{Digest, Sha256};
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
