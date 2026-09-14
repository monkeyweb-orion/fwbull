use super::parser::FeedParser;
use crate::config::ThreatIntelConfig;
use crate::firewall::backend::FirewallBackend;
use crate::metrics::MetricsRegistry;
use ipnet::IpNet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info, warn};

pub struct FeedSyncWorker<B: FirewallBackend> {
    config: ThreatIntelConfig,
    backend: B,
    table_name: String,
    metrics: Option<Arc<MetricsRegistry>>,
    client: reqwest::Client,
}

impl<B: FirewallBackend> FeedSyncWorker<B> {
    pub fn new(
        config: ThreatIntelConfig,
        backend: B,
        table_name: String,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(config.download_timeout())
            .user_agent("fwbull-threat-intel/0.1.0")
            .build()
            .unwrap_or_default();

        Self {
            config,
            backend,
            table_name,
            metrics,
            client,
        }
    }

    /// Perform a full download and atomic synchronization of all enabled feeds into nftables.
    pub async fn sync_feeds(&self) -> anyhow::Result<(usize, usize)> {
        let mut total_v4: Vec<IpNet> = Vec::new();
        let mut total_v6: Vec<IpNet> = Vec::new();

        for feed in &self.config.feeds {
            if !feed.enabled {
                continue;
            }

            info!("Downloading threat intelligence feed '{}' from {}...", feed.name, feed.url);
            match self.client.get(&feed.url).send().await {
                Ok(resp) => {
                    if resp.status().is_success() {
                        if let Ok(body) = resp.text().await {
                            let (v4, v6, warns) = FeedParser::parse_feed_content(&body);
                            info!(
                                "Feed '{}': Loaded {} IPv4 and {} IPv6 subnets",
                                feed.name,
                                v4.len(),
                                v6.len()
                            );
                            if !warns.is_empty() {
                                warn!("Feed '{}' had {} unparseable lines", feed.name, warns.len());
                            }
                            total_v4.extend(v4);
                            total_v6.extend(v6);
                        }
                    } else {
                        warn!(
                            "Feed '{}' returned non-success HTTP status: {}",
                            feed.name,
                            resp.status()
                        );
                    }
                }
                Err(e) => {
                    warn!("Failed to fetch feed '{}' ({}): {}", feed.name, feed.url, e);
                }
            }
        }

        // Deduplicate subnets
        total_v4.sort();
        total_v4.dedup();
        total_v6.sort();
        total_v6.dedup();

        let v4_count = total_v4.len();
        let v6_count = total_v6.len();

        // Apply to nftables atomically via script
        if v4_count > 0 || v6_count > 0 {
            self.apply_to_nftables(&total_v4, &total_v6).await?;
        }

        if let Some(ref m) = self.metrics {
            m.threat_feed_ips_count.store((v4_count + v6_count) as u64, Ordering::Relaxed);
        }

        info!(
            "Threat intelligence sync complete: {} total IPv4 subnets, {} IPv6 subnets active",
            v4_count, v6_count
        );

        Ok((v4_count, v6_count))
    }

    async fn apply_to_nftables(&self, v4_list: &[IpNet], v6_list: &[IpNet]) -> anyhow::Result<()> {
        let mut script = String::with_capacity(16384);
        script.push_str(&format!("flush set inet {} threat_feed_ipv4\n", self.table_name));

        if !v4_list.is_empty() {
            // Batch into chunks to avoid excessively long lines
            for chunk in v4_list.chunks(500) {
                let elements: Vec<String> = chunk.iter().map(|n| n.to_string()).collect();
                script.push_str(&format!(
                    "add element inet {} threat_feed_ipv4 {{ {} }}\n",
                    self.table_name,
                    elements.join(", ")
                ));
            }
        }

        script.push_str(&format!("flush set inet {} threat_feed_ipv6\n", self.table_name));
        if !v6_list.is_empty() {
            for chunk in v6_list.chunks(500) {
                let elements: Vec<String> = chunk.iter().map(|n| n.to_string()).collect();
                script.push_str(&format!(
                    "add element inet {} threat_feed_ipv6 {{ {} }}\n",
                    self.table_name,
                    elements.join(", ")
                ));
            }
        }

        self.backend.apply_ruleset(&script).await?;
        Ok(())
    }

    /// Background runner loop.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) {
        info!(
            "Starting Threat Intelligence feed sync worker (sync interval: {}s)...",
            self.config.sync_interval_secs
        );

        // Run initial sync on startup
        if let Err(e) = self.sync_feeds().await {
            warn!("Initial threat intelligence feed sync error: {}", e);
        }

        let mut interval = tokio::time::interval(self.config.sync_interval());

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    info!("Running scheduled threat intelligence feed synchronization...");
                    if let Err(e) = self.sync_feeds().await {
                        error!("Scheduled threat intelligence feed sync failed: {}", e);
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("Shutting down Threat Intelligence sync worker.");
                        break;
                    }
                }
            }
        }
    }
}
