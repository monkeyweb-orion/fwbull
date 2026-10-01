/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use anyhow::{Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::config::{CloudflareOriginConfig, FwConfig};
use crate::firewall::backend::FirewallBackend;

/// Cloudflare published official IPv4 proxy CIDRs fallback
pub const EMBEDDED_CF_IPS_V4: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

/// Cloudflare published official IPv6 proxy CIDRs fallback
pub const EMBEDDED_CF_IPS_V6: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

#[derive(Clone)]
pub struct CloudflareOriginSyncer {
    config: CloudflareOriginConfig,
    http_client: reqwest::Client,
}

impl CloudflareOriginSyncer {
    pub fn new(config: CloudflareOriginConfig) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            config,
            http_client,
        }
    }

    /// Fetch official IPv4 and IPv6 subnets from cloudflare.com endpoints
    pub async fn fetch_remote_subnets(&self) -> Result<(Vec<Ipv4Net>, Vec<Ipv6Net>)> {
        debug!("Fetching Cloudflare IPv4 ranges from https://www.cloudflare.com/ips-v4");
        let v4_resp = self
            .http_client
            .get("https://www.cloudflare.com/ips-v4")
            .send()
            .await
            .context("Failed to connect to Cloudflare ips-v4 endpoint")?
            .error_for_status()
            .context("Cloudflare ips-v4 returned non-success HTTP status")?
            .text()
            .await
            .context("Failed to read Cloudflare ips-v4 response body")?;

        let mut v4_nets = Vec::new();
        for line in v4_resp.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                if let Ok(net) = Ipv4Net::from_str(line) {
                    v4_nets.push(net);
                }
            }
        }

        debug!("Fetching Cloudflare IPv6 ranges from https://www.cloudflare.com/ips-v6");
        let v6_resp = self
            .http_client
            .get("https://www.cloudflare.com/ips-v6")
            .send()
            .await
            .context("Failed to connect to Cloudflare ips-v6 endpoint")?
            .error_for_status()
            .context("Cloudflare ips-v6 returned non-success HTTP status")?
            .text()
            .await
            .context("Failed to read Cloudflare ips-v6 response body")?;

        let mut v6_nets = Vec::new();
        for line in v6_resp.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                if let Ok(net) = Ipv6Net::from_str(line) {
                    v6_nets.push(net);
                }
            }
        }

        if v4_nets.is_empty() {
            anyhow::bail!("Fetched Cloudflare IPv4 list is unexpectedly empty");
        }

        info!(
            "Successfully fetched {} IPv4 and {} IPv6 subnets from Cloudflare",
            v4_nets.len(),
            v6_nets.len()
        );
        Ok((v4_nets, v6_nets))
    }

    /// Load subnets from disk cache file
    pub fn load_cached_subnets(&self) -> Result<(Vec<Ipv4Net>, Vec<Ipv6Net>)> {
        let path = &self.config.cache_path;
        if !path.exists() {
            anyhow::bail!("Cache file {:?} does not exist", path);
        }

        let mut file = File::open(path)?;
        let mut content = String::new();
        file.read_to_string(&mut content)?;

        let mut v4_nets = Vec::new();
        let mut v6_nets = Vec::new();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Ok(net) = Ipv4Net::from_str(line) {
                v4_nets.push(net);
            } else if let Ok(net) = Ipv6Net::from_str(line) {
                v6_nets.push(net);
            }
        }

        if v4_nets.is_empty() {
            anyhow::bail!("Cached Cloudflare subnets file contains no valid IPv4 networks");
        }

        debug!(
            "Loaded {} IPv4 and {} IPv6 subnets from cache {:?}",
            v4_nets.len(),
            v6_nets.len(),
            path
        );
        Ok((v4_nets, v6_nets))
    }

    /// Save subnets to disk cache file
    pub fn save_cached_subnets(&self, v4: &[Ipv4Net], v6: &[Ipv6Net]) -> Result<()> {
        let path = &self.config.cache_path;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut content = String::new();
        content.push_str("# Cloudflare Official IP Ranges Cache\n");
        for net in v4 {
            content.push_str(&format!("{}\n", net));
        }
        for net in v6 {
            content.push_str(&format!("{}\n", net));
        }

        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let file_name = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("cf_ips.cache");
        let temp_path = path.with_file_name(format!(".{}.{}_{}.tmp", file_name, pid, nanos));
        {
            let mut file = File::create(&temp_path)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&temp_path, path)?;
        debug!("Saved Cloudflare subnets to cache {:?}", path);
        Ok(())
    }

    /// Retrieve embedded fallback subnets
    pub fn get_embedded_fallback_subnets() -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
        let v4 = EMBEDDED_CF_IPS_V4
            .iter()
            .filter_map(|s| Ipv4Net::from_str(s).ok())
            .collect();
        let v6 = EMBEDDED_CF_IPS_V6
            .iter()
            .filter_map(|s| Ipv6Net::from_str(s).ok())
            .collect();
        (v4, v6)
    }

    /// Retrieve subnets trying remote first, then cache, then embedded fallback
    pub async fn get_subnets(&self) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
        if self.config.auto_update_ips {
            match self.fetch_remote_subnets().await {
                Ok((v4, v6)) => {
                    let _ = self.save_cached_subnets(&v4, &v6);
                    return (v4, v6);
                }
                Err(e) => {
                    warn!(
                        "Failed to fetch live Cloudflare subnets: {}. Falling back to cache.",
                        e
                    );
                }
            }
        }

        match self.load_cached_subnets() {
            Ok((v4, v6)) => (v4, v6),
            Err(e) => {
                warn!(
                    "Failed to load cached Cloudflare subnets: {}. Using embedded fallback CIDRs.",
                    e
                );
                Self::get_embedded_fallback_subnets()
            }
        }
    }

    /// Synchronize Cloudflare proxy subnets directly to the firewall sets
    pub async fn sync_to_firewall<B: FirewallBackend>(
        &self,
        fw_config: &FwConfig,
        backend: &B,
    ) -> Result<()> {
        let (v4, v6) = self.get_subnets().await;
        info!(
            "Reloading Cloudflare origin protection sets with {} IPv4 and {} IPv6 subnets...",
            v4.len(),
            v6.len()
        );
        let res = backend
            .reload_cloudflare_origin_sets(fw_config, &v4, &v6)
            .await?;
        if !res.success {
            anyhow::bail!(
                "Firewall returned error updating cf_proxies sets: {}",
                res.stderr
            );
        }
        info!("Cloudflare origin protection sets updated successfully.");
        Ok(())
    }

    /// Run background periodic sync worker
    pub async fn run_periodic_sync<B: FirewallBackend + Clone + 'static>(
        &self,
        fw_config: FwConfig,
        backend: B,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        if !self.config.enabled {
            return;
        }

        // Initial sync on startup
        if let Err(e) = self.sync_to_firewall(&fw_config, &backend).await {
            error!("Initial Cloudflare origin proxy sync failed: {}", e);
        }

        if !self.config.auto_update_ips {
            return;
        }

        let interval_hours = self.config.update_interval_hours.max(1);
        let mut interval = tokio::time::interval(Duration::from_secs(interval_hours * 3600));
        // First tick completes immediately, skip it since we already synced
        interval.tick().await;

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    info!("Running scheduled Cloudflare proxy subnets update...");
                    if let Err(e) = self.sync_to_firewall(&fw_config, &backend).await {
                        warn!("Periodic Cloudflare proxy subnets update failed: {}", e);
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down CloudflareOriginSyncer worker.");
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_fallbacks_are_valid() {
        let (v4, v6) = CloudflareOriginSyncer::get_embedded_fallback_subnets();
        assert!(!v4.is_empty());
        assert!(!v6.is_empty());
        assert_eq!(v4.len(), EMBEDDED_CF_IPS_V4.len());
        assert_eq!(v6.len(), EMBEDDED_CF_IPS_V6.len());
    }

    #[test]
    fn test_cache_save_and_load() {
        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("cf_origin_test_{}_{}", std::process::id(), unique_id));
        let cache_file = temp_dir.join("cf_ips.cache");

        let config = CloudflareOriginConfig {
            cache_path: cache_file.clone(),
            ..Default::default()
        };

        let syncer = CloudflareOriginSyncer::new(config);
        let (v4_orig, v6_orig) = CloudflareOriginSyncer::get_embedded_fallback_subnets();

        syncer
            .save_cached_subnets(&v4_orig, &v6_orig)
            .expect("failed to save cache");
        assert!(cache_file.exists());

        let (v4_loaded, v6_loaded) = syncer.load_cached_subnets().expect("failed to load cache");
        assert_eq!(v4_orig, v4_loaded);
        assert_eq!(v6_orig, v6_loaded);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
