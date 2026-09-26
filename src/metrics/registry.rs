/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::events::SecurityEvent;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;

/// Central thread-safe metrics registry for fwbull.
#[derive(Debug)]
pub struct MetricsRegistry {
    start_time: Instant,
    pub rules_count: AtomicU64,
    pub allow_ips_count: AtomicU64,
    pub deny_ips_count: AtomicU64,
    pub temp_deny_ips_count: AtomicU64,
    pub threat_feed_ips_count: AtomicU64,
    pub dropped_packets_total: AtomicU64,
    pub dropped_bytes_total: AtomicU64,
    pub lfd_bans_total: AtomicU64,
    pub lfd_escalations_total: AtomicU64,
    pub portscan_events_total: AtomicU64,
    pub cluster_peers_count: AtomicU64,
    pub cluster_packets_rx_total: AtomicU64,
    pub cluster_packets_tx_total: AtomicU64,
    pub process_alerts_total: AtomicU64,
    pub process_killed_total: AtomicU64,
    pub lfd_service_detections: Arc<RwLock<HashMap<String, u64>>>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            rules_count: AtomicU64::new(0),
            allow_ips_count: AtomicU64::new(0),
            deny_ips_count: AtomicU64::new(0),
            temp_deny_ips_count: AtomicU64::new(0),
            threat_feed_ips_count: AtomicU64::new(0),
            dropped_packets_total: AtomicU64::new(0),
            dropped_bytes_total: AtomicU64::new(0),
            lfd_bans_total: AtomicU64::new(0),
            lfd_escalations_total: AtomicU64::new(0),
            portscan_events_total: AtomicU64::new(0),
            cluster_peers_count: AtomicU64::new(0),
            cluster_packets_rx_total: AtomicU64::new(0),
            cluster_packets_tx_total: AtomicU64::new(0),
            process_alerts_total: AtomicU64::new(0),
            process_killed_total: AtomicU64::new(0),
            lfd_service_detections: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Record incoming security event into metrics counters.
    pub async fn record_security_event(&self, event: &SecurityEvent) {
        match event {
            SecurityEvent::TempBan { service, .. } => {
                self.lfd_bans_total.fetch_add(1, Ordering::Relaxed);
                if !service.is_empty() {
                    let mut map = self.lfd_service_detections.write().await;
                    *map.entry(service.clone()).or_insert(0) += 1;
                }
            }
            SecurityEvent::PermanentBan { service, .. } => {
                self.lfd_escalations_total.fetch_add(1, Ordering::Relaxed);
                if !service.is_empty() {
                    let mut map = self.lfd_service_detections.write().await;
                    *map.entry(service.clone()).or_insert(0) += 1;
                }
            }
            SecurityEvent::Portscan { .. } => {
                self.portscan_events_total.fetch_add(1, Ordering::Relaxed);
            }
            SecurityEvent::ProcessAlert { killed, .. } => {
                self.process_alerts_total.fetch_add(1, Ordering::Relaxed);
                if *killed {
                    self.process_killed_total.fetch_add(1, Ordering::Relaxed);
                }
            }
            SecurityEvent::ExploitDetected { .. } => {
                self.process_alerts_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Get current RSS memory in bytes.
    pub fn get_resident_memory_bytes() -> u64 {
        #[cfg(target_os = "linux")]
        {
            if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
                if let Some(resident_pages) = statm.split_whitespace().nth(1) {
                    if let Ok(pages) = resident_pages.parse::<u64>() {
                        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                        let page_size = if page_size > 0 {
                            page_size as u64
                        } else {
                            4096
                        };
                        return pages * page_size;
                    }
                }
            }
        }
        0
    }

    /// Render all metrics in Prometheus / OpenMetrics plain-text format.
    pub async fn render_prometheus(&self) -> String {
        let mut out = String::new();
        let uptime = self.start_time.elapsed().as_secs();
        let rss_bytes = Self::get_resident_memory_bytes();

        // 1. Process & Daemon info
        out.push_str("# HELP fwbull_uptime_seconds Total seconds since fwbull daemon started.\n");
        out.push_str("# TYPE fwbull_uptime_seconds gauge\n");
        out.push_str(&format!("fwbull_uptime_seconds {}\n\n", uptime));

        out.push_str("# HELP fwbull_process_resident_memory_bytes Resident set size (RSS) memory in bytes.\n");
        out.push_str("# TYPE fwbull_process_resident_memory_bytes gauge\n");
        out.push_str(&format!(
            "fwbull_process_resident_memory_bytes {}\n\n",
            rss_bytes
        ));

        // 2. Rules & Sets
        out.push_str("# HELP fwbull_rules_count Total number of active nftables rules compiled.\n");
        out.push_str("# TYPE fwbull_rules_count gauge\n");
        out.push_str(&format!(
            "fwbull_rules_count {}\n\n",
            self.rules_count.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP fwbull_allow_ips_total Total number of IPs or subnets in the allow set.\n",
        );
        out.push_str("# TYPE fwbull_allow_ips_total gauge\n");
        out.push_str(&format!(
            "fwbull_allow_ips_total {}\n\n",
            self.allow_ips_count.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP fwbull_deny_ips_total Total number of IPs or subnets in permanent deny set.\n",
        );
        out.push_str("# TYPE fwbull_deny_ips_total gauge\n");
        out.push_str(&format!(
            "fwbull_deny_ips_total {}\n\n",
            self.deny_ips_count.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP fwbull_temp_deny_ips_active Number of active temporary bans in nftables set.\n",
        );
        out.push_str("# TYPE fwbull_temp_deny_ips_active gauge\n");
        out.push_str(&format!(
            "fwbull_temp_deny_ips_active {}\n\n",
            self.temp_deny_ips_count.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP fwbull_threat_feed_ips_total Number of active subnets/IPs in threat feed blocklists.\n");
        out.push_str("# TYPE fwbull_threat_feed_ips_total gauge\n");
        out.push_str(&format!(
            "fwbull_threat_feed_ips_total {}\n\n",
            self.threat_feed_ips_count.load(Ordering::Relaxed)
        ));

        // 3. LFD & Detection Counters
        out.push_str(
            "# HELP fwbull_lfd_bans_total Total number of temporary bans issued by LFD.\n",
        );
        out.push_str("# TYPE fwbull_lfd_bans_total counter\n");
        out.push_str(&format!(
            "fwbull_lfd_bans_total {}\n\n",
            self.lfd_bans_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP fwbull_lfd_escalations_total Total number of bans escalated to permanent deny.\n");
        out.push_str("# TYPE fwbull_lfd_escalations_total counter\n");
        out.push_str(&format!(
            "fwbull_lfd_escalations_total {}\n\n",
            self.lfd_escalations_total.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP fwbull_lfd_detections_total Total detections per monitored service/rule.\n",
        );
        out.push_str("# TYPE fwbull_lfd_detections_total counter\n");
        {
            let map = self.lfd_service_detections.read().await;
            if map.is_empty() {
                out.push_str("fwbull_lfd_detections_total{service=\"none\"} 0\n");
            } else {
                for (service, count) in map.iter() {
                    out.push_str(&format!(
                        "fwbull_lfd_detections_total{{service=\"{}\"}} {}\n",
                        service, count
                    ));
                }
            }
        }
        out.push('\n');

        // 4. Portscan & Watchdog
        out.push_str("# HELP fwbull_portscan_events_total Total port scan events detected.\n");
        out.push_str("# TYPE fwbull_portscan_events_total counter\n");
        out.push_str(&format!(
            "fwbull_portscan_events_total {}\n\n",
            self.portscan_events_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP fwbull_process_alerts_total Total process watchdog security alerts triggered.\n");
        out.push_str("# TYPE fwbull_process_alerts_total counter\n");
        out.push_str(&format!(
            "fwbull_process_alerts_total {}\n\n",
            self.process_alerts_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP fwbull_process_killed_total Total malicious processes automatically terminated.\n");
        out.push_str("# TYPE fwbull_process_killed_total counter\n");
        out.push_str(&format!(
            "fwbull_process_killed_total {}\n\n",
            self.process_killed_total.load(Ordering::Relaxed)
        ));

        // 5. Cluster Mesh
        out.push_str(
            "# HELP fwbull_cluster_peers_total Number of configured cluster mesh peers.\n",
        );
        out.push_str("# TYPE fwbull_cluster_peers_total gauge\n");
        out.push_str(&format!(
            "fwbull_cluster_peers_total {}\n\n",
            self.cluster_peers_count.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP fwbull_cluster_packets_rx_total Total cluster synchronization packets received.\n");
        out.push_str("# TYPE fwbull_cluster_packets_rx_total counter\n");
        out.push_str(&format!(
            "fwbull_cluster_packets_rx_total {}\n\n",
            self.cluster_packets_rx_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP fwbull_cluster_packets_tx_total Total cluster synchronization packets transmitted.\n");
        out.push_str("# TYPE fwbull_cluster_packets_tx_total counter\n");
        out.push_str(&format!(
            "fwbull_cluster_packets_tx_total {}\n",
            self.cluster_packets_tx_total.load(Ordering::Relaxed)
        ));

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[tokio::test]
    async fn test_metrics_registry_render() {
        let registry = MetricsRegistry::new();
        registry.rules_count.store(42, Ordering::Relaxed);
        registry.allow_ips_count.store(5, Ordering::Relaxed);
        registry.deny_ips_count.store(10, Ordering::Relaxed);
        registry.temp_deny_ips_count.store(3, Ordering::Relaxed);
        registry.cluster_peers_count.store(2, Ordering::Relaxed);

        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        registry
            .record_security_event(&SecurityEvent::temp_ban(
                ip,
                "sshd".to_string(),
                3600,
                "Brute force".to_string(),
            ))
            .await;

        let output = registry.render_prometheus().await;
        assert!(output.contains("fwbull_rules_count 42"));
        assert!(output.contains("fwbull_allow_ips_total 5"));
        assert!(output.contains("fwbull_deny_ips_total 10"));
        assert!(output.contains("fwbull_temp_deny_ips_active 3"));
        assert!(output.contains("fwbull_lfd_bans_total 1"));
        assert!(output.contains("fwbull_lfd_detections_total{service=\"sshd\"} 1"));
        assert!(output.contains("fwbull_cluster_peers_total 2"));
    }
}
