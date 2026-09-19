use super::cloudflare::CloudflareClient;
use crate::config::CloudflareConfig;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{watch, Mutex};
use tracing::{debug, info, warn};

pub type ActiveRulesMap = Arc<Mutex<HashMap<String, (String, Option<Instant>)>>>;

pub struct CloudflareReporter {
    config: CloudflareConfig,
    client: CloudflareClient,
    event_bus: EventBus,
    active_rules: ActiveRulesMap,
}

impl CloudflareReporter {
    pub fn new(config: CloudflareConfig, event_bus: EventBus) -> Self {
        let client = CloudflareClient::new(config.clone());
        Self {
            config,
            client,
            event_bus,
            active_rules: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Spawn background subscriber worker
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) {
        if !self.config.enabled {
            debug!("Cloudflare edge sync is disabled.");
            return;
        }

        info!("Starting Cloudflare edge WAF synchronizer worker.");
        let mut rx = self.event_bus.subscribe();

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
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down CloudflareReporter worker.");
                        break;
                    }
                }
            }
        }
    }

    async fn handle_event(&self, event: SecurityEvent) {
        match event {
            SecurityEvent::TempBan { ip, duration_secs, reason, .. } => {
                if self.config.sync_temp_bans {
                    let ip_str = ip.to_string();
                    let client = self.client.clone();
                    let active_rules = self.active_rules.clone();
                    let expires_at = Instant::now() + std::time::Duration::from_secs(duration_secs);

                    tokio::spawn(async move {
                        match client.add_ip_rule(&ip_str, &reason).await {
                            Ok(rule_id) => {
                                let mut map = active_rules.lock().await;
                                map.insert(ip_str, (rule_id, Some(expires_at)));
                            }
                            Err(e) => {
                                warn!("Failed to sync temp ban to Cloudflare edge: {}", e);
                            }
                        }
                    });
                }
            }
            SecurityEvent::PermanentBan { ip, reason, .. } => {
                if self.config.sync_perm_bans {
                    let ip_str = ip.to_string();
                    let client = self.client.clone();
                    let active_rules = self.active_rules.clone();

                    tokio::spawn(async move {
                        match client.add_ip_rule(&ip_str, &reason).await {
                            Ok(rule_id) => {
                                let mut map = active_rules.lock().await;
                                map.insert(ip_str, (rule_id, None));
                            }
                            Err(e) => {
                                warn!("Failed to sync permanent ban to Cloudflare edge: {}", e);
                            }
                        }
                    });
                }
            }
            SecurityEvent::Unban { ip, .. } => {
                let ip_str = ip.to_string();
                let client = self.client.clone();
                let active_rules = self.active_rules.clone();

                tokio::spawn(async move {
                    let rule_id_opt = {
                        let mut map = active_rules.lock().await;
                        map.remove(&ip_str).map(|(id, _)| id)
                    };

                    if let Some(rule_id) = rule_id_opt {
                        if let Err(e) = client.delete_ip_rule(&rule_id).await {
                            warn!("Failed to delete Cloudflare edge rule {} for unbanned IP {}: {}", rule_id, ip_str, e);
                        }
                    }
                });
            }
            _ => {}
        }
    }
}
