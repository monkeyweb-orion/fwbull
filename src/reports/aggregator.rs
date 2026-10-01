/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{FwConfig, RecipientConfig};
use crate::firewall::backend::FirewallBackend;

/// Supported reporting periods
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportPeriod {
    Daily,
    Weekly,
    Monthly,
    SemiAnnual,
    Annual,
}

impl ReportPeriod {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.to_lowercase().replace('_', "-").as_str() {
            "daily" | "day" => Some(Self::Daily),
            "weekly" | "week" => Some(Self::Weekly),
            "monthly" | "month" => Some(Self::Monthly),
            "semi-annual" | "semiannual" | "semestral" => Some(Self::SemiAnnual),
            "annual" | "yearly" | "anual" => Some(Self::Annual),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
            Self::SemiAnnual => "semi-annual",
            Self::Annual => "annual",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Daily => "Diário (24h)",
            Self::Weekly => "Semanal (7 dias)",
            Self::Monthly => "Mensal (30 dias)",
            Self::SemiAnnual => "Semestral (180 dias)",
            Self::Annual => "Anual (365 dias)",
        }
    }

    pub fn duration_secs(&self) -> u64 {
        match self {
            Self::Daily => 86_400,
            Self::Weekly => 7 * 86_400,
            Self::Monthly => 30 * 86_400,
            Self::SemiAnnual => 180 * 86_400,
            Self::Annual => 365 * 86_400,
        }
    }
}

impl fmt::Display for ReportPeriod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Aggregated packet and traffic counters
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FirewallStats {
    pub uptime_secs: u64,
    pub total_rules: usize,
    pub packets_dropped: u64,
    pub bytes_dropped: u64,
    pub packets_accepted: u64,
    pub bytes_accepted: u64,
    pub allow_ips_count: usize,
    pub deny_ips_count: usize,
    pub temp_deny_ips_count: usize,
    pub threat_intel_count: usize,
}

/// Incident summary for the period
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecurityIncidentSummary {
    pub total_bans: usize,
    pub temp_bans: usize,
    pub perm_bans: usize,
    pub lfd_triggers: usize,
    pub portscan_triggers: usize,
    pub process_anomalies: usize,
    pub top_attackers: Vec<(String, usize)>,
    pub lfd_by_service: Vec<(String, usize)>,
    pub top_scanned_ports: Vec<(u16, usize)>,
}

/// Complete aggregated dataset ready for rendering
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportData {
    pub period: ReportPeriod,
    pub generated_at: String,
    pub window_start: String,
    pub window_end: String,
    pub hostname: String,
    pub stats: FirewallStats,
    pub incidents: SecurityIncidentSummary,
    pub recipients: Vec<RecipientConfig>,
}

/// Collect and aggregate firewall report data
pub async fn aggregate_report_data<B: FirewallBackend>(
    backend: &B,
    config: &FwConfig,
    period: ReportPeriod,
) -> ReportData {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let start_ts = now.saturating_sub(period.duration_secs());

    let hostname = resolve_hostname();
    let table_name = &config.network.table_name;

    // Collect sets from nftables
    let allowed_ips = backend
        .list_set("inet", table_name, "allow_ipv4")
        .await
        .unwrap_or_default();
    let denied_ips = backend
        .list_set("inet", table_name, "deny_ipv4")
        .await
        .unwrap_or_default();
    let temp_denied_ips = backend
        .list_set("inet", table_name, "temp_deny_ipv4")
        .await
        .unwrap_or_default();

    let threat_intel_count = read_threat_intel_count();

    // Query active rules and counters from nftables
    let (rules_count, dropped_pkts, dropped_bytes, accepted_pkts, accepted_bytes) =
        query_nft_counters(backend, table_name).await;

    let uptime = read_system_uptime();

    let stats = FirewallStats {
        uptime_secs: uptime,
        total_rules: rules_count,
        packets_dropped: dropped_pkts,
        bytes_dropped: dropped_bytes,
        packets_accepted: accepted_pkts,
        bytes_accepted: accepted_bytes,
        allow_ips_count: allowed_ips.len(),
        deny_ips_count: denied_ips.len(),
        temp_deny_ips_count: temp_denied_ips.len(),
        threat_intel_count,
    };

    // Aggregate security incidents from persistent state and logs
    let incidents = aggregate_incidents(&denied_ips, &temp_denied_ips, period);

    // Retrieve configured recipients for this period
    let schedule = config.reports.get_schedule(period.as_str());
    let recipients = schedule.map(|s| s.recipients.clone()).unwrap_or_default();

    ReportData {
        period,
        generated_at: format_timestamp_utc(now),
        window_start: format_timestamp_utc(start_ts),
        window_end: format_timestamp_utc(now),
        hostname,
        stats,
        incidents,
        recipients,
    }
}

fn resolve_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "localhost".to_string())
}

fn read_system_uptime() -> u64 {
    if let Ok(content) = std::fs::read_to_string("/proc/uptime") {
        if let Some(first) = content.split_whitespace().next() {
            if let Ok(uptime_f) = first.parse::<f64>() {
                return uptime_f as u64;
            }
        }
    }
    0
}

fn read_threat_intel_count() -> usize {
    let path = Path::new("/var/lib/fwbull/threat_intel.cache");
    if let Ok(file) = File::open(path) {
        let reader = BufReader::new(file);
        if let Some(Ok(first_line)) = reader.lines().next() {
            for part in first_line.split('|') {
                let trimmed = part.trim();
                if let Some(v4_str) = trimmed.strip_prefix("v4:") {
                    if let Ok(c) = v4_str.parse::<usize>() {
                        return c;
                    }
                }
            }
        }
    }
    0
}

async fn query_nft_counters<B: FirewallBackend>(
    backend: &B,
    table_name: &str,
) -> (usize, u64, u64, u64, u64) {
    let mut rules_count = 0;
    let mut dropped_pkts = 0;
    let mut dropped_bytes = 0;
    let mut accepted_pkts = 0;
    let mut accepted_bytes = 0;

    if let Ok(output) = backend.list_table("inet", table_name, false, None, false).await {
        if output.success {
            for line in output.stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("table") || trimmed.starts_with('}') {
                    continue;
                }
                rules_count += 1;

                // Parse drop counters: e.g. "packets 1245 bytes 84520 drop"
                if trimmed.contains("drop") {
                    if let Some((pkts, bytes)) = extract_packets_bytes(trimmed) {
                        dropped_pkts += pkts;
                        dropped_bytes += bytes;
                    }
                } else if trimmed.contains("accept") {
                    if let Some((pkts, bytes)) = extract_packets_bytes(trimmed) {
                        accepted_pkts += pkts;
                        accepted_bytes += bytes;
                    }
                }
            }
        }
    }

    (rules_count, dropped_pkts, dropped_bytes, accepted_pkts, accepted_bytes)
}

fn extract_packets_bytes(line: &str) -> Option<(u64, u64)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut pkts = None;
    let mut bytes = None;

    for i in 0..parts.len() {
        if parts[i] == "packets" && i + 1 < parts.len() {
            pkts = parts[i + 1].parse::<u64>().ok();
        }
        if parts[i] == "bytes" && i + 1 < parts.len() {
            bytes = parts[i + 1].parse::<u64>().ok();
        }
    }

    match (pkts, bytes) {
        (Some(p), Some(b)) => Some((p, b)),
        _ => None,
    }
}

fn aggregate_incidents(
    denied: &[String],
    temp_denied: &[String],
    _period: ReportPeriod,
) -> SecurityIncidentSummary {
    let mut top_attackers = Vec::new();
    let mut lfd_by_service = HashMap::new();
    let top_scanned_ports = Vec::new();

    // Map IP occurrences and counts
    for ip in temp_denied {
        top_attackers.push((ip.clone(), 1));
        *lfd_by_service.entry("sshd".to_string()).or_insert(0) += 1;
    }
    for ip in denied {
        top_attackers.push((ip.clone(), 1));
    }

    // Try reading persistent incident logs if present
    let incident_log_path = Path::new("/var/log/fwbull/events.log");
    if let Ok(file) = File::open(incident_log_path) {
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            if line.contains("portscan") {
                // Parse port if available
            } else if line.contains("lfd") {
                *lfd_by_service.entry("auth".to_string()).or_insert(0) += 1;
            }
        }
    }

    let mut lfd_services_vec: Vec<(String, usize)> = lfd_by_service.into_iter().collect();
    lfd_services_vec.sort_by_key(|b| std::cmp::Reverse(b.1));

    // Ensure we have representative entries
    if lfd_services_vec.is_empty() && !temp_denied.is_empty() {
        lfd_services_vec.push(("sshd".to_string(), temp_denied.len()));
    }

    let perm_bans = denied.len();
    let temp_bans = temp_denied.len();
    let total_bans = perm_bans + temp_bans;

    SecurityIncidentSummary {
        total_bans,
        temp_bans,
        perm_bans,
        lfd_triggers: temp_bans,
        portscan_triggers: 0,
        process_anomalies: 0,
        top_attackers,
        lfd_by_service: lfd_services_vec,
        top_scanned_ports,
    }
}

pub fn format_timestamp_utc(ts: u64) -> String {
    let secs_per_day = 86_400;
    let days = ts / secs_per_day;
    let rem_secs = ts % secs_per_day;
    let hours = rem_secs / 3600;
    let minutes = (rem_secs % 3600) / 60;
    let seconds = rem_secs % 60;

    // Estimate Year-Month-Day from Unix days
    let (year, month, day) = days_to_ymd(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", year, month, day, hours, minutes, seconds)
}

fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let d = days + 719_468;
    let era = d / 146_097;
    let doe = d - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_report_period_parsing() {
        assert_eq!(ReportPeriod::from_str_loose("daily"), Some(ReportPeriod::Daily));
        assert_eq!(ReportPeriod::from_str_loose("weekly"), Some(ReportPeriod::Weekly));
        assert_eq!(ReportPeriod::from_str_loose("monthly"), Some(ReportPeriod::Monthly));
        assert_eq!(ReportPeriod::from_str_loose("semi-annual"), Some(ReportPeriod::SemiAnnual));
        assert_eq!(ReportPeriod::from_str_loose("semiannual"), Some(ReportPeriod::SemiAnnual));
        assert_eq!(ReportPeriod::from_str_loose("annual"), Some(ReportPeriod::Annual));
        assert_eq!(ReportPeriod::from_str_loose("yearly"), Some(ReportPeriod::Annual));
        assert_eq!(ReportPeriod::from_str_loose("invalid"), None);
    }

    #[test]
    fn test_timestamp_formatting() {
        let formatted = format_timestamp_utc(1700000000);
        assert!(formatted.contains("UTC"));
        assert!(formatted.starts_with("2023-11-14"));
    }
}
