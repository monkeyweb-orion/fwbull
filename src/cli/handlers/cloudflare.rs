/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use anyhow::Result;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cli::CloudflareCommands;
use crate::config::FwConfig;
use crate::edge::{CloudflareClient, CloudflareEdgeState, CloudflareOriginSyncer};
use crate::firewall::backend::FirewallBackend;

pub async fn handle_cloudflare_command<B: FirewallBackend>(
    command: &CloudflareCommands,
    backend: &B,
    config: &FwConfig,
) -> Result<()> {
    match command {
        CloudflareCommands::Status => {
            show_status(config);
        }
        CloudflareCommands::Test => {
            test_connection(config).await?;
        }
        CloudflareCommands::ListRules => {
            list_rules(config);
        }
        CloudflareCommands::Purge { yes } => {
            purge_rules(config, *yes).await?;
        }
        CloudflareCommands::UpdateOrigin => {
            update_origin(config, backend).await?;
        }
    }
    Ok(())
}

fn show_status(config: &FwConfig) {
    println!("========================================================");
    println!("       Cloudflare Edge WAF & Origin Protection          ");
    println!("========================================================");

    let cf = &config.cloudflare;
    let enabled_str = if cf.enabled { "ENABLED" } else { "DISABLED" };
    println!("  {:<24}: {}", "Edge Sync Status", enabled_str);
    println!("  {:<24}: {}", "Firewall Action Mode", cf.mode);
    println!("  {:<24}: {}s", "API Timeout", cf.timeout_secs);

    let auth_str = if !cf.api_token.is_empty() {
        let masked = if cf.api_token.len() > 8 {
            format!(
                "{}...{}",
                &cf.api_token[..4],
                &cf.api_token[cf.api_token.len() - 4..]
            )
        } else {
            "****".to_string()
        };
        format!("API Token ({})", masked)
    } else if !cf.api_key.is_empty() && !cf.email.is_empty() {
        format!("API Key ({})", cf.email)
    } else {
        "NOT CONFIGURED".to_string()
    };
    println!("  {:<24}: {}", "Authentication", auth_str);

    if !cf.account_id.is_empty() {
        println!(
            "  {:<24}: {} (Account-Level rules)",
            "Account ID", cf.account_id
        );
    }

    let zones = cf.resolved_zone_ids();
    if !zones.is_empty() {
        println!(
            "  {:<24}: {} zone(s) [{}]",
            "Target Zones",
            zones.len(),
            zones.join(", ")
        );
    } else if cf.account_id.is_empty() {
        println!(
            "  {:<24}: {}",
            "Target Scope", "Default User level (No account/zone specified)"
        );
    }

    println!("  {:<24}: {:?}", "State File", cf.state_file);
    let state = CloudflareEdgeState::load_from_file(&cf.state_file);
    println!(
        "  {:<24}: {} unique IP(s) ({} active edge rule IDs)",
        "Active Edge State",
        state.rules.len(),
        state.total_rules_count()
    );

    println!("\n--- Inbound Origin Protection (Origin Cloaking) ---");
    let origin = &cf.origin_protection;
    let origin_str = if origin.enabled {
        "ENABLED"
    } else {
        "DISABLED"
    };
    println!("  {:<24}: {}", "Origin Protection", origin_str);
    println!("  {:<24}: {:?}", "Protected Web Ports", origin.web_ports);
    println!("  {:<24}: {}", "Auto-update IPs", origin.auto_update_ips);
    println!(
        "  {:<24}: {} hours",
        "Update Interval", origin.update_interval_hours
    );
    println!("  {:<24}: {:?}", "Subnets Cache Path", origin.cache_path);
    println!("========================================================\n");
}

async fn test_connection(config: &FwConfig) -> Result<()> {
    println!("Testing connection to Cloudflare API...");
    let client = CloudflareClient::new(config.cloudflare.clone());
    match client.test_connection().await {
        Ok(msg) => {
            println!("✓ {}", msg);
            if !config.cloudflare.account_id.is_empty() {
                println!(
                    "  Target account configured: {}",
                    config.cloudflare.account_id
                );
            }
            let zones = config.cloudflare.resolved_zone_ids();
            if !zones.is_empty() {
                println!(
                    "  Target zones configured ({}): {}",
                    zones.len(),
                    zones.join(", ")
                );
            }
        }
        Err(e) => {
            println!("✗ Cloudflare connection check failed: {}", e);
        }
    }
    Ok(())
}

fn list_rules(config: &FwConfig) {
    let state = CloudflareEdgeState::load_from_file(&config.cloudflare.state_file);
    if state.rules.is_empty() {
        println!(
            "No active Cloudflare edge rules recorded in state file: {:?}",
            config.cloudflare.state_file
        );
        return;
    }

    println!(
        "======================================================================================="
    );
    println!(
        "                              Active Cloudflare Edge Rules                             "
    );
    println!(
        "======================================================================================="
    );
    println!(
        "  {:<18} | {:<8} | {:<24} | {:<32} | {}",
        "IP Address", "Type", "Target ID", "Rule ID", "Expires In"
    );
    println!(
        "---------------------------------------------------------------------------------------"
    );

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    for (ip, entries) in &state.rules {
        for entry in entries {
            let exp_str = if let Some(exp) = entry.expires_at {
                if exp > now_secs {
                    format!("{}s", exp - now_secs)
                } else {
                    "EXPIRED".to_string()
                }
            } else {
                "PERMANENT".to_string()
            };

            println!(
                "  {:<18} | {:<8} | {:<24} | {:<32} | {}",
                ip,
                entry.target_type,
                if entry.target_id.is_empty() {
                    "default"
                } else {
                    &entry.target_id
                },
                entry.rule_id,
                exp_str
            );
        }
    }
    println!(
        "=======================================================================================\n"
    );
}

async fn purge_rules(config: &FwConfig, yes: bool) -> Result<()> {
    let mut state = CloudflareEdgeState::load_from_file(&config.cloudflare.state_file);
    let total = state.total_rules_count();

    if total == 0 {
        println!("No active Cloudflare edge rules to purge.");
        return Ok(());
    }

    if !yes {
        println!(
            "WARNING: Are you sure you want to delete {} active edge rules across Cloudflare? Re-run with --yes / -y to confirm.",
            total
        );
        return Ok(());
    }

    println!("Purging {} edge rules from Cloudflare...", total);
    let client = CloudflareClient::new(config.cloudflare.clone());
    let removed_map = state.purge();

    let mut deleted_count = 0;
    let mut error_count = 0;

    for (ip, entries) in removed_map {
        for entry in entries {
            match client
                .delete_rule_by_target(&entry.target_type, &entry.target_id, &entry.rule_id)
                .await
            {
                Ok(_) => deleted_count += 1,
                Err(e) => {
                    error_count += 1;
                    eprintln!(
                        "  Failed to delete rule {} for IP {}: {}",
                        entry.rule_id, ip, e
                    );
                }
            }
        }
    }

    let _ = state.save_to_file(&config.cloudflare.state_file);
    println!(
        "✓ Purge complete: {} deleted, {} errors. State file reset.",
        deleted_count, error_count
    );
    Ok(())
}

async fn update_origin<B: FirewallBackend>(config: &FwConfig, backend: &B) -> Result<()> {
    println!("Synchronizing Cloudflare Origin Protection subnets...");
    let syncer = CloudflareOriginSyncer::new(config.cloudflare.origin_protection.clone());
    syncer.sync_to_firewall(config, backend).await?;
    println!("✓ Cloudflare Origin Protection subnets successfully reloaded.");
    Ok(())
}
