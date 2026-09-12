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
    #[serde(default)]
    pub notifications: NotificationConfig,
    #[serde(default)]
    pub plugins: PluginConfig,
    #[serde(default)]
    pub dyndns: DynDnsConfig,
    #[serde(default)]
    pub geoip: GeoIpConfig,
    #[serde(default)]
    pub dirwatch: DirwatchConfig,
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
            notifications: NotificationConfig::default(),
            plugins: PluginConfig::default(),
            dyndns: DynDnsConfig::default(),
            geoip: GeoIpConfig::default(),
            dirwatch: DirwatchConfig::default(),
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

        for watcher in &self.lfd.watchers {
            for rule in &watcher.rules {
                let re = regex::Regex::new(&rule.regex).map_err(|e| {
                    ConfigError::Validation(format!(
                        "Invalid regex in watcher '{}', rule '{}': {}",
                        watcher.name, rule.name, e
                    ))
                })?;
                if !re.capture_names().any(|name| name == Some("ip")) {
                    return Err(ConfigError::Validation(format!(
                        "Regex in watcher '{}', rule '{}' must contain named capture group '(?P<ip>...)'",
                        watcher.name, rule.name
                    )));
                }
            }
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

    /// Enable selective port-specific bans (only block attacked ports instead of all server ports)
    #[serde(default = "default_false")]
    pub selective_ban: bool,

    /// Time window in seconds for counting temporary bans (default: 86400s = 24h)
    #[serde(default = "default_perm_block_window_secs")]
    pub perm_block_window_secs: u64,

    /// Additional custom log watchers and regex rules
    #[serde(default)]
    pub watchers: Vec<CustomWatcherConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomRuleConfig {
    pub name: String,
    pub regex: String,
    #[serde(default)]
    pub ports: Vec<PortRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomWatcherConfig {
    pub name: String,
    pub log_path: PathBuf,
    #[serde(default)]
    pub ports: Vec<PortRange>,
    #[serde(default = "default_max_failures")]
    pub max_failures: usize,
    #[serde(default = "default_failure_window_secs")]
    pub failure_window_secs: u64,
    #[serde(default = "default_temp_ban_secs")]
    pub temp_ban_secs: u64,
    #[serde(default)]
    pub rules: Vec<CustomRuleConfig>,
}

impl CustomWatcherConfig {
    pub fn failure_window(&self) -> Duration {
        Duration::from_secs(self.failure_window_secs)
    }
}

impl Default for LfdConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            log_path: None,
            selective_ban: default_false(),
            max_failures: default_max_failures(),
            failure_window_secs: default_failure_window_secs(),
            temp_ban_secs: default_temp_ban_secs(),
            perm_block_enabled: default_true(),
            perm_block_count: default_perm_block_count(),
            perm_block_window_secs: default_perm_block_window_secs(),
            watchers: Vec::new(),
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

/// Notification and Webhook configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationConfig {
    /// Enable notifications
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// HTTP Webhook URL (e.g. Discord, Slack, custom SIEM)
    pub webhook_url: Option<String>,

    /// Events to dispatch to webhook (e.g. ["temp_ban", "permanent_ban", "unban", "portscan"])
    #[serde(default)]
    pub webhook_events: Vec<String>,

    /// Timeout in seconds for webhook delivery
    #[serde(default = "default_webhook_timeout_secs")]
    pub webhook_timeout_secs: u64,

    /// Script or command to execute when an IP is banned (supports placeholders {ip}, {service}, {reason})
    pub on_ban: Option<String>,

    /// Script or command to execute when an IP is unbanned
    pub on_unban: Option<String>,

    /// Script or command to execute when a port scan is detected
    pub on_portscan: Option<String>,

    /// Timeout in seconds for script execution
    #[serde(default = "default_script_timeout_secs")]
    pub script_timeout_secs: u64,

    /// Maximum concurrent script processes
    #[serde(default = "default_max_concurrent_scripts")]
    pub max_concurrent_scripts: usize,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            webhook_url: None,
            webhook_events: Vec::new(),
            webhook_timeout_secs: default_webhook_timeout_secs(),
            on_ban: None,
            on_unban: None,
            on_portscan: None,
            script_timeout_secs: default_script_timeout_secs(),
            max_concurrent_scripts: default_max_concurrent_scripts(),
        }
    }
}

/// External Plugins & IPC Configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginConfig {
    /// Enable Unix domain socket IPC for external plugins and daemons
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Path to Unix domain socket for real-time NDJSON event streaming (default: "/run/fwbull/events.sock")
    pub events_socket: Option<PathBuf>,

    /// Path to Unix domain socket for external control commands (default: "/run/fwbull/control.sock")
    pub control_socket: Option<PathBuf>,
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            events_socket: Some(PathBuf::from("/run/fwbull/events.sock")),
            control_socket: Some(PathBuf::from("/run/fwbull/control.sock")),
        }
    }
}

/// Dynamic DNS (DynDNS) resolution and sync configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynDnsConfig {
    /// Enable Dynamic DNS resolution worker
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// List of dynamic hostnames to monitor (e.g. ["admin.duckdns.org", "vpn.example.com"])
    #[serde(default)]
    pub hosts: Vec<String>,

    /// Polling interval in seconds (default: 300s = 5 minutes)
    #[serde(default = "default_dyndns_interval_secs")]
    pub interval_secs: u64,
}

impl Default for DynDnsConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            hosts: Vec::new(),
            interval_secs: default_dyndns_interval_secs(),
        }
    }
}

impl DynDnsConfig {
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs)
    }
}

/// GeoIP Country-Code Packet Filtering configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoIpConfig {
    /// Enable GeoIP country-based filtering
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// List of ISO 3166-1 alpha-2 country codes to deny globally (e.g. ["CN", "RU"])
    #[serde(default)]
    pub cc_deny: Vec<String>,

    /// List of ISO 3166-1 alpha-2 country codes to allow globally (if non-empty, only these countries are permitted)
    #[serde(default)]
    pub cc_allow: Vec<String>,

    /// Port-specific country access restrictions
    #[serde(default)]
    pub cc_allow_ports: Vec<CcPortRule>,

    /// Path to GeoIP CIDR database directory (default: "/var/lib/fwbull/geoip" or "/usr/share/fwbull/geoip")
    pub db_path: Option<PathBuf>,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            cc_deny: Vec::new(),
            cc_allow: Vec::new(),
            cc_allow_ports: Vec::new(),
            db_path: None,
        }
    }
}

/// Port-specific Country Code rule mapping
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CcPortRule {
    /// Destination ports to restrict
    #[serde(default)]
    pub ports: Vec<PortRange>,

    /// Allowed country ISO codes for the specified ports (e.g. ["BR", "US"])
    #[serde(default)]
    pub countries: Vec<String>,
}

/// Real-time Directory and Exploit Watcher configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirwatchConfig {
    /// Enable real-time directory and exploit monitoring
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Directories to monitor for suspicious files (default: ["/tmp", "/dev/shm", "/var/tmp"])
    #[serde(default = "default_dirwatch_paths")]
    pub paths: Vec<PathBuf>,

    /// Automatically neutralize permissions (`chmod 0000`) on detected exploit/script files
    #[serde(default = "default_true")]
    pub quarantine: bool,

    /// File extensions considered suspicious in temporary directories (default: ["php", "py", "sh", "pl", "cgi", "so", "exe"])
    #[serde(default = "default_dirwatch_extensions")]
    pub scan_extensions: Vec<String>,

    /// Inspect first 4 bytes of newly created files for ELF magic header (0x7F 'E' 'L' 'F')
    #[serde(default = "default_true")]
    pub check_elf: bool,
}

impl Default for DirwatchConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            paths: default_dirwatch_paths(),
            quarantine: default_true(),
            scan_extensions: default_dirwatch_extensions(),
            check_elf: default_true(),
        }
    }
}

fn default_dirwatch_paths() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/dev/shm"),
        PathBuf::from("/var/tmp"),
    ]
}

fn default_dirwatch_extensions() -> Vec<String> {
    vec![
        "php".to_string(),
        "py".to_string(),
        "sh".to_string(),
        "pl".to_string(),
        "cgi".to_string(),
        "so".to_string(),
        "exe".to_string(),
    ]
}

fn default_dyndns_interval_secs() -> u64 {
    300
}

fn default_webhook_timeout_secs() -> u64 {
    5
}

fn default_script_timeout_secs() -> u64 {
    10
}

fn default_max_concurrent_scripts() -> usize {
    5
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
        assert!(!cfg.lfd.selective_ban);
        assert!(!cfg.dyndns.enabled);
    }

    #[test]
    fn test_dyndns_and_selective_ban_config() {
        let toml_str = r#"
        [lfd]
        selective_ban = true

        [[lfd.watchers]]
        name = "custom-web"
        log_path = "/var/log/nginx/access.log"
        ports = [80, 443]
        max_failures = 10
        rules = [
            { name = "wp-login", regex = "POST /wp-login.php .* (?P<ip>[0-9.]+)", ports = [80] }
        ]

        [dyndns]
        enabled = true
        hosts = ["admin.duckdns.org", "vpn.example.com"]
        interval_secs = 60
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.lfd.selective_ban);
        assert_eq!(cfg.lfd.watchers.len(), 1);
        assert_eq!(cfg.lfd.watchers[0].ports, vec![PortRange::single(80), PortRange::single(443)]);
        assert_eq!(cfg.lfd.watchers[0].rules[0].ports, vec![PortRange::single(80)]);
        assert!(cfg.dyndns.enabled);
        assert_eq!(cfg.dyndns.hosts.len(), 2);
        assert_eq!(cfg.dyndns.interval_secs, 60);
    }

    #[test]
    fn test_geoip_and_dirwatch_config() {
        let toml_str = r#"
        [geoip]
        enabled = true
        cc_deny = ["CN", "RU"]
        cc_allow = ["BR", "US"]
        
        [[geoip.cc_allow_ports]]
        ports = [22, "8080-8090"]
        countries = ["BR"]

        [dirwatch]
        enabled = true
        paths = ["/tmp", "/dev/shm"]
        quarantine = true
        scan_extensions = ["php", "sh", "py"]
        check_elf = true
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.geoip.enabled);
        assert_eq!(cfg.geoip.cc_deny, vec!["CN", "RU"]);
        assert_eq!(cfg.geoip.cc_allow, vec!["BR", "US"]);
        assert_eq!(cfg.geoip.cc_allow_ports.len(), 1);
        assert_eq!(cfg.geoip.cc_allow_ports[0].countries, vec!["BR"]);
        assert_eq!(
            cfg.geoip.cc_allow_ports[0].ports,
            vec![PortRange::single(22), PortRange::range(8080, 8090).unwrap()]
        );

        assert!(cfg.dirwatch.enabled);
        assert_eq!(cfg.dirwatch.paths, vec![PathBuf::from("/tmp"), PathBuf::from("/dev/shm")]);
        assert!(cfg.dirwatch.quarantine);
        assert_eq!(cfg.dirwatch.scan_extensions, vec!["php", "sh", "py"]);
        assert!(cfg.dirwatch.check_elf);
    }
}
