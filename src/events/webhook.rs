/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::events::SecurityEvent;
use reqwest::Client;
use std::time::Duration;
use tracing::{debug, error, info, warn};

#[derive(Clone)]
pub struct WebhookDispatcher {
    client: Client,
    url: String,
    events_filter: Vec<String>,
}

impl WebhookDispatcher {
    pub fn new(url: String, events_filter: Vec<String>, timeout_secs: u64) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("fwbull-firewall/0.1.0")
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            client,
            url,
            events_filter,
        }
    }

    pub fn should_dispatch(&self, event: &SecurityEvent) -> bool {
        if self.events_filter.is_empty() {
            return true;
        }
        let action = event.action_name();
        self.events_filter.iter().any(|f| f == action || f == "all")
    }

    pub async fn dispatch(&self, event: SecurityEvent) {
        if !self.should_dispatch(&event) {
            debug!(
                "Event {} filtered out for webhook {}",
                event.action_name(),
                self.url
            );
            return;
        }

        let client = self.client.clone();
        let url = self.url.clone();

        tokio::spawn(async move {
            debug!("Sending webhook POST to {}", url);
            match client.post(&url).json(&event).send().await {
                Ok(response) => {
                    if response.status().is_success() {
                        info!(
                            "Webhook delivered successfully to {} (HTTP {})",
                            url,
                            response.status()
                        );
                    } else {
                        warn!(
                            "Webhook to {} returned non-success status: HTTP {}",
                            url,
                            response.status()
                        );
                    }
                }
                Err(e) => {
                    error!("Failed to send webhook to {}: {}", url, e);
                }
            }
        });
    }
}
