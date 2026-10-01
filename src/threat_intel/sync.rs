/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::parser::FeedParser;
use crate::config::ThreatIntelConfig;
use crate::firewall::backend::FirewallBackend;
use crate::metrics::MetricsRegistry;
use ipnet::IpNet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::{error, info, warn};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ThreatIntelStatus {
    pub enabled: bool,
    pub sync_interval_secs: u64,
    pub cache_path: String,
    pub cache_exists: bool,
    pub cache_size_bytes: u64,
    pub cache_updated_at: Option<u64>,
    pub cached_v4_count: usize,
    pub cached_v6_count: usize,
    pub active_feeds_count: usize,
    pub total_feeds_count: usize,
}

#[derive(Debug, Clone)]
pub struct ThreatCache;

impl ThreatCache {
    /// Load subnets from local disk cache if available.
    pub fn load_from_cache(path: &Path) -> anyhow::Result<(Vec<IpNet>, Vec<IpNet>, u64)> {
        if !path.exists() {
            anyhow::bail!("Cache file does not exist: {}", path.display());
        }

        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut v4_list = Vec::new();
        let mut v6_list = Vec::new();
        let mut timestamp = 0u64;

        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if trimmed.starts_with("#") {
                // Parse header: # fwbull-threat-cache-v1 | <timestamp>
                if let Some(rest) = trimmed.strip_prefix("# fwbull-threat-cache-v1 | ") {
                    let parts: Vec<&str> = rest.split('|').map(|s| s.trim()).collect();
                    if let Some(ts_str) = parts.first() {
                        if let Ok(ts) = ts_str.parse::<u64>() {
                            timestamp = ts;
                        }
                    }
                }
                continue;
            }

            if let Ok(net) = trimmed.parse::<IpNet>() {
                match net {
                    IpNet::V4(_) => v4_list.push(net),
                    IpNet::V6(_) => v6_list.push(net),
                }
            }
        }

        Ok((v4_list, v6_list, timestamp))
    }

    /// Persist consolidated subnets to disk cache atomically.
    pub fn save_to_cache(path: &Path, v4_list: &[IpNet], v6_list: &[IpNet]) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let file_name = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("threat.cache");
        let temp_path = path.with_file_name(format!(".{}.{}_{}.tmp", file_name, pid, nanos));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut file = File::create(&temp_path)?;
        writeln!(
            file,
            "# fwbull-threat-cache-v1 | {} | v4:{} | v6:{}",
            now,
            v4_list.len(),
            v6_list.len()
        )?;

        for net in v4_list {
            writeln!(file, "{}", net)?;
        }
        for net in v6_list {
            writeln!(file, "{}", net)?;
        }

        file.flush()?;
        fs::rename(temp_path, path)?;
        Ok(())
    }
}

pub const MAX_FEED_BODY_BYTES: usize = 20 * 1024 * 1024; // 20 MB

/// Returns true if parent subnet contains child subnet.
pub fn ipnet_contains(parent: &IpNet, child: &IpNet) -> bool {
    match (parent, child) {
        (IpNet::V4(p), IpNet::V4(c)) => {
            p.prefix_len() <= c.prefix_len() && p.contains(&c.network())
        }
        (IpNet::V6(p), IpNet::V6(c)) => {
            p.prefix_len() <= c.prefix_len() && p.contains(&c.network())
        }
        _ => false,
    }
}

/// Returns true if two subnets overlap (i.e. either contains the other).
pub fn ipnet_overlaps(a: &IpNet, b: &IpNet) -> bool {
    ipnet_contains(a, b) || ipnet_contains(b, a)
}

/// Check if a subnet is a bogon, default route, link-local, loopback, or overlaps with configured allowlist.
pub fn is_bogon_or_dangerous_subnet(net: &IpNet, allow_ips: &[IpNet]) -> bool {
    // Default routes (0.0.0.0/0 or ::/0)
    if net.prefix_len() == 0 {
        return true;
    }

    match net {
        IpNet::V4(v4) => {
            let addr = v4.addr();
            let octets = addr.octets();
            // Loopback 127.0.0.0/8
            if octets[0] == 127 || addr.is_loopback() {
                return true;
            }
            // "This host on this network" 0.0.0.0/8
            if octets[0] == 0 {
                return true;
            }
            // Link-local 169.254.0.0/16
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
            // Broadcast 255.255.255.255/32
            if addr.is_broadcast() {
                return true;
            }
        }
        IpNet::V6(v6) => {
            let addr = v6.addr();
            // Loopback ::1/128
            if addr.is_loopback() {
                return true;
            }
            // Unspecified ::/128
            if addr.is_unspecified() {
                return true;
            }
            // Link-local fe80::/10
            let segments = addr.segments();
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
        }
    }

    // Static well-known bogon CIDRs to ensure containment in either direction
    const BOGON_CIDRS: &[&str] = &[
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fe80::/10",
    ];
    for bogon_str in BOGON_CIDRS {
        if let Ok(bogon_net) = bogon_str.parse::<IpNet>() {
            if ipnet_overlaps(net, &bogon_net) {
                return true;
            }
        }
    }

    // Check overlap with allowlisted subnets
    for allowed in allow_ips {
        if ipnet_overlaps(net, allowed) {
            return true;
        }
    }

    false
}

pub struct FeedSyncWorker<B: FirewallBackend> {
    config: ThreatIntelConfig,
    backend: B,
    table_name: String,
    allow_ips: Vec<IpNet>,
    metrics: Option<Arc<MetricsRegistry>>,
    client: reqwest::Client,
}

impl<B: FirewallBackend> FeedSyncWorker<B> {
    pub fn new(
        config: ThreatIntelConfig,
        backend: B,
        table_name: String,
        allow_ips: Vec<IpNet>,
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
            allow_ips,
            metrics,
            client,
        }
    }

    pub fn with_allow_ips(mut self, allow_ips: Vec<IpNet>) -> Self {
        self.allow_ips = allow_ips;
        self
    }

    pub fn cache_path(&self) -> PathBuf {
        PathBuf::from(self.config.cache_path())
    }

    /// Perform instant cold-boot load from local cache into nftables in < 10ms.
    pub async fn load_cache_and_apply(&self) -> anyhow::Result<(usize, usize)> {
        let cache_path = self.cache_path();
        if !cache_path.exists() {
            return Ok((0, 0));
        }

        info!(
            "Loading Threat Intelligence subnets from local cache: {}...",
            cache_path.display()
        );
        let (v4_list, v6_list, ts) = ThreatCache::load_from_cache(&cache_path)?;
        let v4_list: Vec<IpNet> = v4_list
            .into_iter()
            .filter(|net| !is_bogon_or_dangerous_subnet(net, &self.allow_ips))
            .collect();
        let v6_list: Vec<IpNet> = v6_list
            .into_iter()
            .filter(|net| !is_bogon_or_dangerous_subnet(net, &self.allow_ips))
            .collect();
        let v4_count = v4_list.len();
        let v6_count = v6_list.len();

        if v4_count > 0 || v6_count > 0 {
            self.apply_to_nftables(&v4_list, &v6_list).await?;
            if let Some(ref m) = self.metrics {
                m.threat_feed_ips_count
                    .store((v4_count + v6_count) as u64, Ordering::Relaxed);
            }
            info!(
                "Threat Intelligence cold boot loaded {} IPv4 and {} IPv6 subnets from cache (cached timestamp: {})",
                v4_count, v6_count, ts
            );
        }

        Ok((v4_count, v6_count))
    }

    /// Perform a full download and atomic synchronization of all enabled feeds into nftables.
    pub async fn sync_feeds(&self) -> anyhow::Result<(usize, usize)> {
        let mut total_v4: Vec<IpNet> = Vec::new();
        let mut total_v6: Vec<IpNet> = Vec::new();
        let mut successful_downloads = 0;

        for feed in &self.config.feeds {
            if !feed.enabled {
                continue;
            }

            info!(
                "Downloading threat intelligence feed '{}' from {}...",
                feed.name, feed.url
            );
            match self.client.get(&feed.url).send().await {
                Ok(resp) => {
                    if resp.status().is_success() {
                        if let Some(cl) = resp.content_length() {
                            if cl > MAX_FEED_BODY_BYTES as u64 {
                                warn!(
                                    "Feed '{}' Content-Length ({} bytes) exceeds maximum allowed limit of {} bytes; skipping",
                                    feed.name, cl, MAX_FEED_BODY_BYTES
                                );
                                continue;
                            }
                        }

                        let mut body_bytes = Vec::new();
                        let mut total_bytes = 0usize;
                        let mut exceeded = false;
                        let mut resp = resp;

                        while let Ok(Some(chunk)) = resp.chunk().await {
                            total_bytes += chunk.len();
                            if total_bytes > MAX_FEED_BODY_BYTES {
                                warn!(
                                    "Feed '{}' body exceeded maximum allowed limit of {} bytes; aborting download",
                                    feed.name, MAX_FEED_BODY_BYTES
                                );
                                exceeded = true;
                                break;
                            }
                            body_bytes.extend_from_slice(&chunk);
                        }

                        if exceeded {
                            continue;
                        }

                        let body = match String::from_utf8(body_bytes) {
                            Ok(s) => s,
                            Err(e) => {
                                warn!("Feed '{}' returned non-UTF8 data: {}", feed.name, e);
                                continue;
                            }
                        };

                        let (v4, v6, warns) = FeedParser::parse_feed_content(&body);
                        let v4_initial = v4.len();
                        let v6_initial = v6.len();

                        // Filter out bogons and allowlisted subnets
                        let (safe_v4, discarded_v4): (Vec<IpNet>, Vec<IpNet>) = v4
                            .into_iter()
                            .partition(|net| !is_bogon_or_dangerous_subnet(net, &self.allow_ips));
                        let (safe_v6, discarded_v6): (Vec<IpNet>, Vec<IpNet>) = v6
                            .into_iter()
                            .partition(|net| !is_bogon_or_dangerous_subnet(net, &self.allow_ips));

                        if !discarded_v4.is_empty() || !discarded_v6.is_empty() {
                            warn!(
                                "Feed '{}': discarded {} dangerous/bogon IPv4 and {} IPv6 subnets",
                                feed.name,
                                discarded_v4.len(),
                                discarded_v6.len()
                            );
                        }

                        info!(
                            "Feed '{}': Loaded {} IPv4 and {} IPv6 subnets (filtered from {}/{} entries)",
                            feed.name,
                            safe_v4.len(),
                            safe_v6.len(),
                            v4_initial,
                            v6_initial
                        );
                        if !warns.is_empty() {
                            warn!("Feed '{}' had {} unparseable lines", feed.name, warns.len());
                        }
                        total_v4.extend(safe_v4);
                        total_v6.extend(safe_v6);
                        successful_downloads += 1;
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

        // Deduplicate and aggregate overlapping subnets
        let total_v4 = IpNet::aggregate(&total_v4);
        let total_v6 = IpNet::aggregate(&total_v6);

        let v4_count = total_v4.len();
        let v6_count = total_v6.len();

        // Circuit Breaker: If no subnets were parsed from any feeds
        if v4_count == 0 && v6_count == 0 {
            let cache_path = self.cache_path();
            if cache_path.exists() {
                warn!(
                    "Circuit breaker triggered: No subnets downloaded from feeds, but local cache exists. Preserving active firewall sets."
                );
                anyhow::bail!("Circuit breaker active: feeds returned 0 subnets");
            }
            if successful_downloads == 0 {
                warn!("Circuit breaker triggered: All feed downloads failed. Preserving active firewall sets.");
                anyhow::bail!("All feed downloads failed");
            }
        }

        // Apply to nftables atomically via script
        if v4_count > 0 || v6_count > 0 {
            self.apply_to_nftables(&total_v4, &total_v6).await?;

            // Persist to local disk cache for instant cold boot on reboot
            let cache_path = self.cache_path();
            if let Err(e) = ThreatCache::save_to_cache(&cache_path, &total_v4, &total_v6) {
                warn!(
                    "Failed to save threat intelligence cache to {}: {}",
                    cache_path.display(),
                    e
                );
            } else {
                info!(
                    "Saved threat intelligence cache to {}",
                    cache_path.display()
                );
            }
        }

        if let Some(ref m) = self.metrics {
            m.threat_feed_ips_count
                .store((v4_count + v6_count) as u64, Ordering::Relaxed);
        }

        info!(
            "Threat intelligence sync complete: {} total IPv4 subnets, {} IPv6 subnets active",
            v4_count, v6_count
        );

        Ok((v4_count, v6_count))
    }

    async fn apply_to_nftables(&self, v4_list: &[IpNet], v6_list: &[IpNet]) -> anyhow::Result<()> {
        let mut script = String::with_capacity(16384);
        script.push_str(&format!(
            "flush set inet {} threat_feed_ipv4\n",
            self.table_name
        ));

        if !v4_list.is_empty() {
            // Batch into chunks to avoid excessively long lines
            for chunk in v4_list.chunks(500) {
                if let Some((first, rest)) = chunk.split_first() {
                    use std::fmt::Write;
                    let _ = write!(
                        script,
                        "add element inet {} threat_feed_ipv4 {{ {}",
                        self.table_name, first
                    );
                    for net in rest {
                        script.push_str(", ");
                        let _ = write!(script, "{}", net);
                    }
                    script.push_str(" }\n");
                }
            }
        }

        script.push_str(&format!(
            "flush set inet {} threat_feed_ipv6\n",
            self.table_name
        ));
        if !v6_list.is_empty() {
            for chunk in v6_list.chunks(500) {
                if let Some((first, rest)) = chunk.split_first() {
                    use std::fmt::Write;
                    let _ = write!(
                        script,
                        "add element inet {} threat_feed_ipv6 {{ {}",
                        self.table_name, first
                    );
                    for net in rest {
                        script.push_str(", ");
                        let _ = write!(script, "{}", net);
                    }
                    script.push_str(" }\n");
                }
            }
        }

        let res = self.backend.apply_ruleset(&script).await?;
        if !res.success {
            error!(
                "Failed to apply threat intelligence ruleset to nftables:\n{}",
                res.stderr
            );
            anyhow::bail!("nftables error applying threat feed: {}", res.stderr);
        }
        Ok(())
    }

    /// Background runner loop.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) {
        info!(
            "Starting Threat Intelligence feed sync worker (sync interval: {}s)...",
            self.config.sync_interval_secs
        );

        // Cold boot: immediately load from disk cache first
        if let Err(e) = self.load_cache_and_apply().await {
            warn!("Threat intelligence cache cold-boot load warning: {}", e);
        }

        // Run initial live sync on startup
        if let Err(e) = self.sync_feeds().await {
            warn!("Initial threat intelligence feed sync error: {}", e);
        }

        let mut interval = tokio::time::interval(self.config.sync_interval());
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip first tick because initial sync just ran above
        interval.tick().await;

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    info!("Running scheduled threat intelligence feed synchronization...");
                    if let Err(e) = self.sync_feeds().await {
                        error!("Scheduled threat intelligence feed sync failed: {}", e);
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down Threat Intelligence sync worker.");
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
    fn test_save_and_load_cache() {
        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("fwbull_test_threat_cache_{}.cache", unique_id));

        let v4: Vec<IpNet> = vec![
            "198.51.100.0/24".parse().unwrap(),
            "203.0.113.0/24".parse().unwrap(),
            "192.0.2.1/32".parse().unwrap(),
        ];
        let v6: Vec<IpNet> = vec!["2001:db8::/32".parse().unwrap()];

        ThreatCache::save_to_cache(&path, &v4, &v6).unwrap();

        let (loaded_v4, loaded_v6, ts) = ThreatCache::load_from_cache(&path).unwrap();

        assert_eq!(loaded_v4.len(), 3);
        assert_eq!(loaded_v6.len(), 1);
        assert_eq!(loaded_v4[0], v4[0]);
        assert_eq!(loaded_v4[1], v4[1]);
        assert_eq!(loaded_v4[2], v4[2]);
        assert_eq!(loaded_v6[0], v6[0]);
        assert!(ts > 0);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_load_nonexistent_cache() {
        let path = Path::new("/tmp/nonexistent_fwbull_threat_cache_12345.cache");
        let res = ThreatCache::load_from_cache(path);
        assert!(res.is_err());
    }

    #[test]
    fn test_bogon_and_allowlist_filtering() {
        let allow_ips = vec![
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            "2001:db8:1::/48".parse::<IpNet>().unwrap(),
        ];

        // Default routes
        assert!(is_bogon_or_dangerous_subnet(
            &"0.0.0.0/0".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"::/0".parse().unwrap(),
            &allow_ips
        ));

        // Loopback
        assert!(is_bogon_or_dangerous_subnet(
            &"127.0.0.1/32".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"127.0.0.0/8".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"::1/128".parse().unwrap(),
            &allow_ips
        ));

        // Link-local
        assert!(is_bogon_or_dangerous_subnet(
            &"169.254.1.1/32".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"169.254.0.0/16".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"fe80::1/64".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"fe80::/10".parse().unwrap(),
            &allow_ips
        ));

        // Broadcast / unspecified
        assert!(is_bogon_or_dangerous_subnet(
            &"255.255.255.255/32".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"::/128".parse().unwrap(),
            &allow_ips
        ));

        // Allowlisted overlap
        assert!(is_bogon_or_dangerous_subnet(
            &"192.168.1.50/32".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"192.168.0.0/16".parse().unwrap(),
            &allow_ips
        ));
        assert!(is_bogon_or_dangerous_subnet(
            &"2001:db8:1::1/128".parse().unwrap(),
            &allow_ips
        ));

        // Legitimate malicious public IPs and CIDRs
        assert!(!is_bogon_or_dangerous_subnet(
            &"198.51.100.22/32".parse().unwrap(),
            &allow_ips
        ));
        assert!(!is_bogon_or_dangerous_subnet(
            &"203.0.113.0/24".parse().unwrap(),
            &allow_ips
        ));
        assert!(!is_bogon_or_dangerous_subnet(
            &"2001:db8:2::/48".parse().unwrap(),
            &allow_ips
        ));
    }
}
