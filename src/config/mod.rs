pub mod port;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

pub use port::PortRange;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read configuration file at {0}: {1}")]
    Io(PathBuf, #[source] std::io::Error),
    #[error("Failed to parse TOML configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("Configuration validation error: {0}")]
    Validation(String),
}

/// Global Firewall Configuration (`fwbull.toml`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FwConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub ports: PortsConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub lists: ListsConfig,
    #[serde(default)]
    pub lfd: LfdConfig,
    #[serde(default)]
    pub portscan: PortscanConfig,
    #[serde(default)]
    pub synflood: SynfloodConfig,
    #[serde(default)]
    pub connlimit: ConnlimitConfig,
    #[serde(default)]
    pub portflood: PortfloodConfig,
}

impl Default for FwConfig {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            ports: PortsConfig::default(),
            network: NetworkConfig::default(),
            lists: ListsConfig::default(),
            lfd: LfdConfig::default(),
            portscan: PortscanConfig::default(),
            synflood: SynfloodConfig::default(),
            connlimit: ConnlimitConfig::default(),
            portflood: PortfloodConfig::default(),
        }
    }
}

impl FwConfig {
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|e| ConfigError::Io(path_ref.to_path_buf(), e))?;
        Self::from_str(&content)
    }

    pub fn from_str(s: &str) -> Result<Self, ConfigError> {
        let config: FwConfig = toml::from_str(s)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let has_ssh = self.ports.tcp_in.iter().any(|p| {
            if p.is_single() {
                p.start() == 22
            } else {
                p.start() <= 22 && p.end() >= 22
            }
        });

        if !has_ssh && !self.general.testing_mode {
            tracing::warn!("Warning: Port 22 (SSH) is not explicitly listed in tcp_in and testing_mode is disabled!");
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeneralConfig {
    /// Enable testing mode (auto-revert firewall rules after timeout to prevent SSH lockouts)
    #[serde(default = "default_testing_mode")]
    pub testing_mode: bool,

    /// Timeout in seconds for testing mode rollback (default: 300s = 5m)
    #[serde(default = "default_testing_timeout_secs")]
    pub testing_timeout_secs: u64,

    /// Log dropped incoming packets
    #[serde(default = "default_true")]
    pub log_dropped_packets: bool,

    /// Log level prefix for syslog / journald (default: "fwbull-drop: ")
    #[serde(default = "default_log_prefix")]
    pub log_prefix: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            testing_mode: default_testing_mode(),
            testing_timeout_secs: default_testing_timeout_secs(),
            log_dropped_packets: default_true(),
            log_prefix: default_log_prefix(),
        }
    }
}

impl GeneralConfig {
    pub fn testing_timeout(&self) -> Duration {
        Duration::from_secs(self.testing_timeout_secs)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortsConfig {
    /// Inbound allowed TCP ports (e.g. [22, 80, 443, "8000-8080"])
    #[serde(default = "default_tcp_in")]
    pub tcp_in: Vec<PortRange>,

    /// Outbound allowed TCP ports (e.g. [22, 53, 80, 443])
    #[serde(default = "default_tcp_out")]
    pub tcp_out: Vec<PortRange>,

    /// Inbound allowed UDP ports (e.g. [53, 123])
    #[serde(default = "default_udp_in")]
    pub udp_in: Vec<PortRange>,

    /// Outbound allowed UDP ports (e.g. [53, 123])
    #[serde(default = "default_udp_out")]
    pub udp_out: Vec<PortRange>,

    /// Allow incoming ICMP ping (Echo Request)
    #[serde(default = "default_true")]
    pub icmp_in: bool,

    /// Allow outgoing ICMP
    #[serde(default = "default_true")]
    pub icmp_out: bool,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            tcp_in: default_tcp_in(),
            tcp_out: default_tcp_out(),
            udp_in: default_udp_in(),
            udp_out: default_udp_out(),
            icmp_in: default_true(),
            icmp_out: default_true(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkConfig {
    /// Dedicated nftables table name (default: "fwbull")
    #[serde(default = "default_table_name")]
    pub table_name: String,

    /// Network interfaces to protect (empty means all interfaces except loopback)
    #[serde(default)]
    pub protected_interfaces: Vec<String>,

    /// Enable IPv6 filtering alongside IPv4
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            table_name: default_table_name(),
            protected_interfaces: Vec::new(),
            enable_ipv6: default_true(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListsConfig {
    /// Explicit static allow list for IPs/CIDRs
    #[serde(default)]
    pub allow_ips: Vec<IpNet>,

    /// Explicit static deny list for IPs/CIDRs
    #[serde(default)]
    pub deny_ips: Vec<IpNet>,

    /// Explicit list of IPs/CIDRs that LFD must never ban
    #[serde(default)]
    pub ignore_ips: Vec<IpNet>,

    /// Path to external allow file (one IP/CIDR per line)
    pub allow_file: Option<PathBuf>,

    /// Path to external deny file (one IP/CIDR per line)
    pub deny_file: Option<PathBuf>,

    /// Path to external ignore file (one IP/CIDR per line)
    pub ignore_file: Option<PathBuf>,
}

impl Default for ListsConfig {
    fn default() -> Self {
        Self {
            allow_ips: Vec::new(),
            deny_ips: Vec::new(),
            ignore_ips: Vec::new(),
            allow_file: None,
            deny_file: None,
            ignore_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LfdConfig {
    /// Enable LFD (Login Failure Daemon)
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Custom log path to monitor. If None, auto-detects /var/log/auth.log or /var/log/secure
    pub log_path: Option<PathBuf>,

    /// Maximum failed attempts before triggering temporary ban
    #[serde(default = "default_max_failures")]
    pub max_failures: usize,

    /// Sliding time window in seconds to count failures (default: 300s = 5m)
    #[serde(default = "default_failure_window_secs")]
    pub failure_window_secs: u64,

    /// Duration of temporary ban in seconds (default: 3600s = 1 hour)
    #[serde(default = "default_temp_ban_secs")]
    pub temp_ban_secs: u64,

    /// Enable escalation from temporary bans to permanent ban
    #[serde(default = "default_true")]
    pub perm_block_enabled: bool,

    /// Number of temporary bans within window before permanent ban
    #[serde(default = "default_perm_block_count")]
    pub perm_block_count: usize,

    /// Time window in seconds for counting temporary bans (default: 86400s = 24h)
    #[serde(default = "default_perm_block_window_secs")]
    pub perm_block_window_secs: u64,
}

impl Default for LfdConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            log_path: None,
            max_failures: default_max_failures(),
            failure_window_secs: default_failure_window_secs(),
            temp_ban_secs: default_temp_ban_secs(),
            perm_block_enabled: default_true(),
            perm_block_count: default_perm_block_count(),
            perm_block_window_secs: default_perm_block_window_secs(),
        }
    }
}

impl LfdConfig {
    pub fn failure_window(&self) -> Duration {
        Duration::from_secs(self.failure_window_secs)
    }

    pub fn resolved_log_path(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.log_path {
            if p.exists() {
                return Some(p.clone());
            }
        }
        let debian_path = PathBuf::from("/var/log/auth.log");
        if debian_path.exists() {
            return Some(debian_path);
        }
        let rhel_path = PathBuf::from("/var/log/secure");
        if rhel_path.exists() {
            return Some(rhel_path);
        }
        self.log_path.clone().or(Some(debian_path))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortscanConfig {
    /// Enable Port Scan detection (Port Tracking)
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Maximum blocked ports touched before temporary ban
    #[serde(default = "default_max_scans")]
    pub max_scans: usize,

    /// Sliding time window in seconds for portscan (default: 60s)
    #[serde(default = "default_scan_window_secs")]
    pub scan_window_secs: u64,

    /// Duration of temporary ban in seconds for portscan (default: 7200s = 2h)
    #[serde(default = "default_scan_ban_secs")]
    pub temp_ban_secs: u64,

    /// Log prefix used by nftables for portscan drops
    #[serde(default = "default_scan_log_prefix")]
    pub log_prefix: String,
}

impl Default for PortscanConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            max_scans: default_max_scans(),
            scan_window_secs: default_scan_window_secs(),
            temp_ban_secs: default_scan_ban_secs(),
            log_prefix: default_scan_log_prefix(),
        }
    }
}

impl PortscanConfig {
    pub fn scan_window(&self) -> Duration {
        Duration::from_secs(self.scan_window_secs)
    }
}

/// SYN Flood Protection configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SynfloodConfig {
    /// Enable SYN flood protection
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Rate limit for SYN packets (default: "100/second")
    #[serde(default = "default_synflood_rate")]
    pub rate: String,

    /// Burst limit for SYN packets (default: 150)
    #[serde(default = "default_synflood_burst")]
    pub burst: u32,
}

impl Default for SynfloodConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            rate: default_synflood_rate(),
            burst: default_synflood_burst(),
        }
    }
}

/// Concurrent connection limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnlimitConfig {
    /// Enable connection limit
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Ports to enforce connection limit on (e.g. [80, 443])
    #[serde(default = "default_connlimit_ports")]
    pub ports: Vec<PortRange>,

    /// Maximum concurrent connections per IP
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
}

impl Default for ConnlimitConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            ports: default_connlimit_ports(),
            max_connections: default_max_connections(),
        }
    }
}

/// Port flood rate limit configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortfloodConfig {
    /// Enable port flood protection
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Target ports to apply flood limits on
    #[serde(default = "default_portflood_ports")]
    pub ports: Vec<PortRange>,

    /// Max new connections per IP within window
    #[serde(default = "default_portflood_max_hits")]
    pub max_hits: u32,

    /// Window duration in seconds
    #[serde(default = "default_portflood_window_secs")]
    pub window_secs: u64,
}

impl Default for PortfloodConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            ports: default_portflood_ports(),
            max_hits: default_portflood_max_hits(),
            window_secs: default_portflood_window_secs(),
        }
    }
}

fn default_false() -> bool {
    false
}

fn default_synflood_rate() -> String {
    "100/second".to_string()
}

fn default_synflood_burst() -> u32 {
    150
}

fn default_connlimit_ports() -> Vec<PortRange> {
    vec![PortRange::single(80), PortRange::single(443)]
}

fn default_max_connections() -> u32 {
    30
}

fn default_portflood_ports() -> Vec<PortRange> {
    vec![PortRange::single(22)]
}

fn default_portflood_max_hits() -> u32 {
    5
}

fn default_portflood_window_secs() -> u64 {
    300
}

fn default_perm_block_count() -> usize {
    4
}

fn default_perm_block_window_secs() -> u64 {
    86400
}

fn default_max_scans() -> usize {
    3
}

fn default_scan_window_secs() -> u64 {
    60
}

fn default_scan_ban_secs() -> u64 {
    7200
}

fn default_scan_log_prefix() -> String {
    "fwbull-scan: ".to_string()
}

fn default_true() -> bool {
    true
}

fn default_max_failures() -> usize {
    5
}

fn default_failure_window_secs() -> u64 {
    300
}

fn default_temp_ban_secs() -> u64 {
    3600
}

fn default_testing_mode() -> bool {
    true // Testing mode ON by default for safety on VPS!
}

fn default_testing_timeout_secs() -> u64 {
    300
}

fn default_log_prefix() -> String {
    "fwbull-drop: ".to_string()
}

fn default_table_name() -> String {
    "fwbull".to_string()
}

fn default_tcp_in() -> Vec<PortRange> {
    vec![
        PortRange::single(22),
        PortRange::single(80),
        PortRange::single(443),
    ]
}

fn default_tcp_out() -> Vec<PortRange> {
    vec![
        PortRange::single(22),
        PortRange::single(53),
        PortRange::single(80),
        PortRange::single(443),
    ]
}

fn default_udp_in() -> Vec<PortRange> {
    vec![
        PortRange::single(53),
    ]
}

fn default_udp_out() -> Vec<PortRange> {
    vec![
        PortRange::single(53),
        PortRange::single(123),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_parsing() {
        let toml_str = r#"
        [general]
        testing_mode = true
        testing_timeout_secs = 120

        [ports]
        tcp_in = [22, 80, 443, "8000:8080"]
        tcp_out = [80, 443]
        udp_in = [53]
        udp_out = [53, 123]
        icmp_in = true

        [network]
        table_name = "fwbull"
        enable_ipv6 = true

        [lists]
        allow_ips = ["192.168.1.0/24", "10.0.0.1/32"]
        deny_ips = ["203.0.113.50/32"]
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.general.testing_mode);
        assert_eq!(cfg.general.testing_timeout_secs, 120);
        assert_eq!(cfg.ports.tcp_in.len(), 4);
        assert_eq!(cfg.ports.tcp_in[3], PortRange::range(8000, 8080).unwrap());
        assert_eq!(cfg.lists.allow_ips.len(), 2);
        assert_eq!(cfg.lists.deny_ips.len(), 1);
    }

    #[test]
    fn test_empty_config_uses_defaults() {
        let cfg = FwConfig::from_str("").unwrap();
        assert!(cfg.general.testing_mode);
        assert_eq!(cfg.network.table_name, "fwbull");
        assert!(cfg.ports.tcp_in.contains(&PortRange::single(22)));
    }
}
