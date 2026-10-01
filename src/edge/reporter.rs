/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::cloudflare::CloudflareClient;
use super::state::{CloudflareEdgeState, EdgeRuleEntry};
use crate::config::CloudflareConfig;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Mutex};
use tracing::{debug, info, warn};

pub struct CloudflareReporter {
    config: CloudflareConfig,
    client: CloudflareClient,
    event_bus: EventBus,
    state: Arc<Mutex<CloudflareEdgeState>>,
    watcher_zones: HashMap<String, String>,
    state_file: PathBuf,
}

impl CloudflareReporter {
    pub fn new(config: CloudflareConfig, event_bus: EventBus) -> Self {
        Self::with_watcher_zones(config, event_bus, HashMap::new())
    }

    pub fn with_watcher_zones(
        config: CloudflareConfig,
        event_bus: EventBus,
        watcher_zones: HashMap<String, String>,
    ) -> Self {
        let client = CloudflareClient::new(config.clone());
        let state_file = config.state_file.clone();
        let loaded_state = CloudflareEdgeState::load_from_file(&state_file);

        Self {
            config,
            client,
            event_bus,
            state: Arc::new(Mutex::new(loaded_state)),
            watcher_zones,
            state_file,
        }
    }

    pub fn state(&self) -> Arc<Mutex<CloudflareEdgeState>> {
        self.state.clone()
    }

    pub fn client(&self) -> &CloudflareClient {
        &self.client
    }

    pub fn config(&self) -> &CloudflareConfig {
        &self.config
    }

    /// Spawn background subscriber worker
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) {
        if !self.config.enabled {
            debug!("Cloudflare edge sync is disabled.");
            return;
        }

        info!("Starting Cloudflare edge WAF synchronizer worker.");
        let mut rx = self.event_bus.subscribe();
        let mut cleanup_interval = tokio::time::interval(std::time::Duration::from_secs(60));

        loop {
            tokio::select! {
                event = rx.recv() => {
                    match event {
                        Ok(event) => {
                            self.handle_event(event).await;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!("CloudflareReporter lagged by {} events", n);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            break;
                        }
                    }
                }
                _ = cleanup_interval.tick() => {
                    self.cleanup_expired().await;
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down CloudflareReporter worker.");
                        break;
                    }
                }
            }
        }
    }

    async fn cleanup_expired(&self) {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let expired = {
            let mut state = self.state.lock().await;
            let exp = state.drain_expired(now_secs);
            if !exp.is_empty() {
                let _ = state.save_to_file(&self.state_file);
            }
            exp
        };

        for (ip, entry) in expired {
            let client = self.client.clone();
            tokio::spawn(async move {
                debug!(
                    "Cleaning up expired Cloudflare rule {} for IP {}",
                    entry.rule_id, ip
                );
                let _ = client
                    .delete_rule_by_target(&entry.target_type, &entry.target_id, &entry.rule_id)
                    .await;
            });
        }
    }

    async fn handle_event(&self, event: SecurityEvent) {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        match event {
            SecurityEvent::TempBan {
                ip,
                service,
                duration_secs,
                reason,
                ..
            } => {
                if self.config.sync_temp_bans {
                    let expires_at = Some(now_secs + duration_secs);
                    self.dispatch_ban(&ip.to_string(), &service, &reason, expires_at)
                        .await;
                }
            }
            SecurityEvent::PermanentBan {
                ip,
                service,
                reason,
                ..
            } => {
                if self.config.sync_perm_bans {
                    self.dispatch_ban(&ip.to_string(), &service, &reason, None)
                        .await;
                }
            }
            SecurityEvent::Unban { ip, .. } => {
                self.dispatch_unban(&ip.to_string()).await;
            }
            _ => {}
        }
    }

    async fn dispatch_ban(
        &self,
        ip_str: &str,
        service: &str,
        reason: &str,
        expires_at: Option<u64>,
    ) {
        let client = self.client.clone();
        let state = self.state.clone();
        let state_file = self.state_file.clone();
        let ip_str = ip_str.to_string();
        let reason = reason.to_string();
        let config = self.config.clone();

        // Check 3-Tier Hierarchy:
        // Priority 1: Per-Watcher Zone Override
        let watcher_zone = self.watcher_zones.get(service).cloned();

        tokio::spawn(async move {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            if let Some(zone_id) = watcher_zone {
                debug!(
                    "Dispatching Cloudflare rule for {} to watcher zone {}",
                    ip_str, zone_id
                );
                match client.add_ip_rule_zone(&zone_id, &ip_str, &reason).await {
                    Ok(rule_id) => {
                        let mut state_guard = state.lock().await;
                        state_guard.add_rule(
                            &ip_str,
                            EdgeRuleEntry {
                                target_type: "zone".to_string(),
                                target_id: zone_id,
                                rule_id,
                                created_at: now,
                                expires_at,
                            },
                        );
                        let _ = state_guard.save_to_file(&state_file);
                    }
                    Err(e) => warn!("Failed to add Cloudflare edge rule to watcher zone: {}", e),
                }
            } else if !config.account_id.is_empty() {
                // Priority 2: Account-Level Rule
                debug!(
                    "Dispatching Cloudflare rule for {} to account {}",
                    ip_str, config.account_id
                );
                match client
                    .add_ip_rule_account(&config.account_id, &ip_str, &reason)
                    .await
                {
                    Ok(rule_id) => {
                        let mut state_guard = state.lock().await;
                        state_guard.add_rule(
                            &ip_str,
                            EdgeRuleEntry {
                                target_type: "account".to_string(),
                                target_id: config.account_id.clone(),
                                rule_id,
                                created_at: now,
                                expires_at,
                            },
                        );
                        let _ = state_guard.save_to_file(&state_file);
                    }
                    Err(e) => warn!(
                        "Failed to add Cloudflare edge rule to account {}: {}",
                        config.account_id, e
                    ),
                }
            } else {
                // Priority 3: Multi-Zone List
                let zones = config.resolved_zone_ids();
                if zones.is_empty() {
                    // Fallback to default user/legacy target
                    match client.add_ip_rule(&ip_str, &reason).await {
                        Ok(rule_id) => {
                            let mut state_guard = state.lock().await;
                            state_guard.add_rule(
                                &ip_str,
                                EdgeRuleEntry {
                                    target_type: "default".to_string(),
                                    target_id: String::new(),
                                    rule_id,
                                    created_at: now,
                                    expires_at,
                                },
                            );
                            let _ = state_guard.save_to_file(&state_file);
                        }
                        Err(e) => warn!("Failed to sync ban to Cloudflare edge: {}", e),
                    }
                } else {
                    debug!(
                        "Dispatching Cloudflare rule for {} to {} zones in parallel",
                        ip_str,
                        zones.len()
                    );
                    let mut set = tokio::task::JoinSet::new();
                    for zone_id in zones {
                        let client = client.clone();
                        let ip_str = ip_str.clone();
                        let reason = reason.clone();
                        set.spawn(async move {
                            let res = client.add_ip_rule_zone(&zone_id, &ip_str, &reason).await;
                            (zone_id, res)
                        });
                    }

                    let mut state_guard = state.lock().await;
                    while let Some(join_res) = set.join_next().await {
                        if let Ok((zone_id, api_res)) = join_res {
                            match api_res {
                                Ok(rule_id) => {
                                    state_guard.add_rule(
                                        &ip_str,
                                        EdgeRuleEntry {
                                            target_type: "zone".to_string(),
                                            target_id: zone_id,
                                            rule_id,
                                            created_at: now,
                                            expires_at,
                                        },
                                    );
                                }
                                Err(e) => warn!(
                                    "Failed to sync ban for IP {} to Cloudflare zone {}: {}",
                                    ip_str, zone_id, e
                                ),
                            }
                        }
                    }
                    let _ = state_guard.save_to_file(&state_file);
                }
            }
        });
    }

    async fn dispatch_unban(&self, ip_str: &str) {
        let rules_to_delete = {
            let mut state_guard = self.state.lock().await;
            let removed = state_guard.remove_rules_for_ip(ip_str);
            if removed.is_some() {
                let _ = state_guard.save_to_file(&self.state_file);
            }
            removed
        };

        if let Some(rules) = rules_to_delete {
            let client = self.client.clone();
            let ip_str = ip_str.to_string();

            tokio::spawn(async move {
                for entry in rules {
                    if let Err(e) = client
                        .delete_rule_by_target(&entry.target_type, &entry.target_id, &entry.rule_id)
                        .await
                    {
                        warn!(
                            "Failed to delete Cloudflare edge rule {} ({}) for unbanned IP {}: {}",
                            entry.rule_id, entry.target_type, ip_str, e
                        );
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_reporter_initialization_loads_existing_state() {
        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir =
            std::env::temp_dir().join(format!("cf_reporter_test_{}_{}", std::process::id(), unique_id));
        let state_file = temp_dir.join("test_state.json");

        let mut initial_state = CloudflareEdgeState::new();
        initial_state.add_rule(
            "198.51.100.99",
            EdgeRuleEntry {
                target_type: "zone".to_string(),
                target_id: "z123".to_string(),
                rule_id: "r123".to_string(),
                created_at: 100,
                expires_at: None,
            },
        );
        initial_state.save_to_file(&state_file).unwrap();

        let config = CloudflareConfig {
            state_file: state_file.clone(),
            ..Default::default()
        };

        let event_bus = EventBus::new(10);
        let reporter = CloudflareReporter::new(config, event_bus);

        let state_arc = reporter.state();
        let state_guard = state_arc.lock().await;
        assert_eq!(state_guard.total_rules_count(), 1);
        assert!(state_guard.rules.contains_key("198.51.100.99"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_reporter_with_watcher_zones() {
        let config = CloudflareConfig {
            account_id: "acc_global".to_string(),
            zone_ids: vec!["zone_1".to_string(), "zone_2".to_string()],
            ..Default::default()
        };

        let mut watcher_zones = HashMap::new();
        watcher_zones.insert("nginx-app".to_string(), "zone_custom".to_string());

        let event_bus = EventBus::new(10);
        let reporter = CloudflareReporter::with_watcher_zones(config, event_bus, watcher_zones);

        assert_eq!(
            reporter.watcher_zones.get("nginx-app").map(|s| s.as_str()),
            Some("zone_custom")
        );
        assert_eq!(reporter.config.account_id, "acc_global");
    }
}
