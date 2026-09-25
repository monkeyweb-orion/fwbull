/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::abuseipdb::AbuseIpDbClient;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info};

pub struct AbuseIpDbReporter {
    client: Arc<AbuseIpDbClient>,
    event_bus: EventBus,
}

impl AbuseIpDbReporter {
    pub fn new(client: Arc<AbuseIpDbClient>, event_bus: EventBus) -> Self {
        Self { client, event_bus }
    }

    /// Background event consumer that posts auto-reports to AbuseIPDB.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut rx = self.event_bus.subscribe();
        info!("AbuseIPDB automatic threat reporter worker started.");

        loop {
            tokio::select! {
                event_res = rx.recv() => {
                    match event_res {
                        Ok(event) => {
                            let (ip, cats, comment) = match event {
                                SecurityEvent::PermanentBan { ip, ref service, ref reason, .. } => {
                                    let categories = match service.as_str() {
                                        "sshd" => "18,22", // Brute-Force, SSH
                                        "postfix" | "dovecot" => "18,4,9", // Brute-force, Email spam, POP3/IMAP
                                        _ => "18", // Brute-Force
                                    };
                                    (ip, categories, format!("fwbull Permanent Ban: {}", reason))
                                }
                                SecurityEvent::Portscan { ip, ref reason, .. } => {
                                    (ip, "14", format!("fwbull Port Scan Detected: {}", reason))
                                }
                                _ => continue,
                            };

                            let client = self.client.clone();
                            tokio::spawn(async move {
                                if let Err(e) = client.report_ip(ip, cats, &comment).await {
                                    error!("Failed to auto-report {} to AbuseIPDB: {}", ip, e);
                                }
                            });
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            info!("AbuseIPDB reporter lagged by {} events", n);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            break;
                        }
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down AbuseIPDB reporter.");
                        break;
                    }
                }
            }
        }
    }
}
