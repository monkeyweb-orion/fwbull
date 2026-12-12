/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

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
    #[error("Failed to parse TOML configuration in {0}: {1}")]
    FileParse(PathBuf, String),
    #[error("Configuration validation error: {0}")]
    Validation(String),
}

/// Recursively merges `overlay` into `base` following fwbull modular configuration rules:
/// - Tables are merged recursively.
/// - Scalar values (String, Integer, Float, Boolean, Datetime) in `overlay` overwrite `base`.
/// - Arrays are concatenated:
///   - For primitive/scalar items, duplicates are avoided (`!base_arr.contains(item)`).
///   - For table items with a `"name"` property (e.g. custom watchers, feeds), if an item with the same
///     name exists in `base_arr`, it is deep-merged; otherwise it is appended.
///   - For other items, if an identical item is not already present, it is appended.
pub fn merge_toml_values(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (key, overlay_val) in overlay_table {
                if let Some(base_val) = base_table.get_mut(&key) {
                    merge_toml_values(base_val, overlay_val);
                } else {
                    base_table.insert(key, overlay_val);
                }
            }
        }
        (toml::Value::Array(base_arr), toml::Value::Array(overlay_arr)) => {
            for overlay_elem in overlay_arr {
                if let toml::Value::Table(ref overlay_tab) = overlay_elem {
                    if let Some(name_val) = overlay_tab.get("name") {
                        if let Some(pos) = base_arr.iter().position(|item| {
                            if let toml::Value::Table(ref base_tab) = item {
                                base_tab.get("name") == Some(name_val)
                            } else {
                                false
                            }
                        }) {
                            merge_toml_values(&mut base_arr[pos], overlay_elem);
                            continue;
                        }
                    }
                }

                if !base_arr.contains(&overlay_elem) {
                    base_arr.push(overlay_elem);
                }
            }
        }
        (base_val, overlay_val) => {
            *base_val = overlay_val;
        }
    }
}

/// Global Firewall Configuration (`fwbull.toml`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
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
    #[serde(default, alias = "pt")]
    pub process_watchdog: ProcessWatchdogConfig,
    #[serde(default)]
    pub messenger: MessengerConfig,
    #[serde(default, alias = "mesh")]
    pub cluster: ClusterConfig,
    #[serde(default)]
    pub portknocking: PortKnockingConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub threat_intel: ThreatIntelConfig,
    #[serde(default)]
    pub cloudflare: CloudflareConfig,
    #[serde(default)]
    pub api: AdminApiConfig,
    #[serde(default)]
    pub containers: ContainerConfig,
    #[serde(default)]
    pub process_monitor: ProcessMonitorConfig,
    #[serde(default, alias = "cluster_preset")]
    pub cluster_profile: ClusterProfileConfig,
    #[serde(default)]
    pub reports: ReportConfig,

    /// List of file paths loaded and merged into this configuration (base file and conf.d files)
    #[serde(skip)]
    pub loaded_files: Vec<PathBuf>,

    /// Path to the conf.d directory if discovered and used
    #[serde(skip)]
    pub conf_d_dir: Option<PathBuf>,
}

impl FwConfig {
    /// Load configuration by discovering, ordering, and deep-merging base file and conf.d directory.
    pub fn load(config_path: Option<&Path>, conf_dir: Option<&Path>) -> Result<Self, ConfigError> {
        let (resolved_file, mut resolved_conf_d) = Self::discover_paths(config_path, conf_dir);

        let mut root_val = toml::Value::Table(toml::map::Map::new());
        let mut loaded_files = Vec::new();

        if let Some(ref file_path) = resolved_file {
            let content =
                fs::read_to_string(file_path).map_err(|e| ConfigError::Io(file_path.clone(), e))?;
            let file_val: toml::Value = toml::from_str(&content)
                .map_err(|e| ConfigError::FileParse(file_path.clone(), e.to_string()))?;

            // If conf_dir was not explicitly provided via CLI, check if declared in [general] of base file
            if conf_dir.is_none() {
                if let Some(cfg_conf_dir) = file_val
                    .get("general")
                    .and_then(|g| g.get("conf_dir"))
                    .and_then(|cd| cd.as_str())
                {
                    let cd_path = PathBuf::from(cfg_conf_dir);
                    let final_cd = if cd_path.is_relative() {
                        file_path
                            .parent()
                            .map(|p| p.join(&cd_path))
                            .unwrap_or(cd_path)
                    } else {
                        cd_path
                    };
                    if final_cd.exists() && final_cd.is_dir() {
                        resolved_conf_d = Some(final_cd);
                    }
                }
            }

            merge_toml_values(&mut root_val, file_val);
            loaded_files.push(file_path.clone());
        }

        if let Some(ref dir_path) = resolved_conf_d {
            if dir_path.is_dir() {
                let mut conf_files = Vec::new();
                if let Ok(entries) = fs::read_dir(dir_path) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_file() {
                            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                                if !name.starts_with('.') && name.ends_with(".toml") {
                                    conf_files.push(path);
                                }
                            }
                        }
                    }
                }
                conf_files.sort();

                for conf_file in conf_files {
                    let content = fs::read_to_string(&conf_file)
                        .map_err(|e| ConfigError::Io(conf_file.clone(), e))?;
                    let conf_val: toml::Value = toml::from_str(&content)
                        .map_err(|e| ConfigError::FileParse(conf_file.clone(), e.to_string()))?;
                    merge_toml_values(&mut root_val, conf_val);
                    loaded_files.push(conf_file);
                }
            }
        }

        let mut config: FwConfig = if loaded_files.is_empty() {
            if let Some(p) = config_path {
                if !p.exists() {
                    return Err(ConfigError::Io(
                        p.to_path_buf(),
                        std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "Configuration file not found",
                        ),
                    ));
                }
            }
            FwConfig::default()
        } else {
            root_val.try_into().map_err(ConfigError::Parse)?
        };

        config.loaded_files = loaded_files;
        config.conf_d_dir = resolved_conf_d;
        config.validate()?;
        Ok(config)
    }

    /// Discovers base config file and conf.d directory based on overrides and standard paths.
    pub fn discover_paths(
        config_path: Option<&Path>,
        conf_dir: Option<&Path>,
    ) -> (Option<PathBuf>, Option<PathBuf>) {
        let file_path = if let Some(p) = config_path {
            if p.exists() {
                Some(p.to_path_buf())
            } else {
                None
            }
        } else {
            let local = PathBuf::from("fwbull.toml");
            if local.exists() {
                Some(local)
            } else {
                let system = PathBuf::from("/etc/fwbull/fwbull.toml");
                if system.exists() {
                    Some(system)
                } else {
                    None
                }
            }
        };

        let dir_path = if let Some(d) = conf_dir {
            if d.exists() && d.is_dir() {
                Some(d.to_path_buf())
            } else {
                None
            }
        } else if let Some(ref fp) = file_path {
            let adjacent = fp.parent().map(|p| p.join("conf.d"));
            adjacent.filter(|adj| adj.exists() && adj.is_dir())
        } else {
            let local_d = PathBuf::from("conf.d");
            if local_d.exists() && local_d.is_dir() {
                Some(local_d)
            } else {
                let sys_d = PathBuf::from("/etc/fwbull/conf.d");
                if sys_d.exists() && sys_d.is_dir() {
                    Some(sys_d)
                } else {
                    None
                }
            }
        };

        (file_path, dir_path)
    }

    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        Self::load(Some(path_ref), None)
    }

    #[allow(clippy::should_implement_trait)]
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

    /// Log rate limit (e.g. "10/minute", "5/second") to prevent Log DoS
    #[serde(default = "default_log_rate_limit")]
    pub log_rate_limit: String,

    /// Initial packet burst limit for dropped packet logging (default: 5)
    #[serde(default = "default_log_burst_limit")]
    pub log_burst_limit: u32,

    /// Silently drop inbound broadcast/multicast packets (mDNS, IGMP, SSDP, router
    /// discovery broadcasts) before the drop-log rule, so LAN chatter does not flood
    /// kern.log. These packets are dropped by the default policy either way.
    #[serde(default = "default_true")]
    pub log_ignore_broadcast_multicast: bool,

    /// Optional path to modular drop-in configuration directory (default: conf.d adjacent to config or /etc/fwbull/conf.d)
    #[serde(default)]
    pub conf_dir: Option<PathBuf>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            testing_mode: default_testing_mode(),
            testing_timeout_secs: default_testing_timeout_secs(),
            log_dropped_packets: default_true(),
            log_prefix: default_log_prefix(),
            log_rate_limit: default_log_rate_limit(),
            log_burst_limit: default_log_burst_limit(),
            log_ignore_broadcast_multicast: default_true(),
            conf_dir: None,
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

    /// Explicitly blocked inbound TCP ports
    #[serde(default)]
    pub tcp_deny_in: Vec<PortRange>,

    /// Explicitly blocked inbound UDP ports
    #[serde(default)]
    pub udp_deny_in: Vec<PortRange>,

    /// Explicitly blocked outbound TCP ports (when filter_outbound = false)
    #[serde(default)]
    pub tcp_deny_out: Vec<PortRange>,

    /// Explicitly blocked outbound UDP ports (when filter_outbound = false)
    #[serde(default)]
    pub udp_deny_out: Vec<PortRange>,

    /// Enforce strict outbound filtering (policy drop on output chain)
    #[serde(default)]
    pub filter_outbound: bool,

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
            tcp_deny_in: Vec::new(),
            udp_deny_in: Vec::new(),
            tcp_deny_out: Vec::new(),
            udp_deny_out: Vec::new(),
            filter_outbound: false,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LfdBackend {
    #[default]
    Auto,
    Journald,
    File,
}

fn default_journal_units() -> Vec<String> {
    vec![
        "ssh".to_string(),
        "sshd".to_string(),
        "dropbear".to_string(),
        "dovecot".to_string(),
        "postfix".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LfdConfig {
    /// Enable Login Failure Daemon (LFD)
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Log capture backend: "auto" (default), "journald", or "file"
    #[serde(default)]
    pub backend: LfdBackend,

    /// Primary authentication log file path (optional, used when backend is "file" or auto-detected)
    #[serde(default)]
    pub log_path: Option<PathBuf>,

    /// Systemd journal units to monitor when using journald backend
    #[serde(default = "default_journal_units")]
    pub journal_units: Vec<String>,

    /// Maximum failed logins before temporary ban (default: 5)
    #[serde(default = "default_max_failures")]
    pub max_failures: usize,

    /// Sliding time window in seconds for counting failures (default: 300s = 5m)
    #[serde(default = "default_failure_window_secs")]
    pub failure_window_secs: u64,

    /// Duration of temporary ban in seconds (default: 3600s = 1h)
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
    /// Optional Cloudflare Zone ID to direct bans from this watcher exclusively to this zone
    #[serde(default)]
    pub cloudflare_zone_id: Option<String>,
}

impl CustomWatcherConfig {
    pub fn failure_window(&self) -> Duration {
        Duration::from_secs(self.failure_window_secs)
    }
}

impl Default for LfdConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            backend: LfdBackend::default(),
            log_path: None,
            journal_units: default_journal_units(),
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

    /// Determines whether to use systemd-journald based on configuration and host environment
    pub fn should_use_journald(&self) -> bool {
        match self.backend {
            LfdBackend::Journald => true,
            LfdBackend::File => false,
            LfdBackend::Auto => {
                // If explicit log_path is configured and exists, prefer file
                if let Some(ref p) = self.log_path {
                    if p.exists() {
                        return false;
                    }
                }
                // If standard syslog files exist, use file
                if Path::new("/var/log/auth.log").exists() || Path::new("/var/log/secure").exists()
                {
                    return false;
                }
                // If systemd journal runtime exists or journalctl is available, use journald
                Path::new("/run/systemd/journal").exists() || Path::new("/var/log/journal").exists()
            }
        }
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
    #[serde(default = "default_false")]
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

    /// Log rate limit for portscan detection logs (default: "10/minute")
    #[serde(default = "default_log_rate_limit")]
    pub log_rate_limit: String,

    /// Initial burst limit for portscan logs (default: 5)
    #[serde(default = "default_log_burst_limit")]
    pub log_burst_limit: u32,
}

impl Default for PortscanConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            max_scans: default_max_scans(),
            scan_window_secs: default_scan_window_secs(),
            temp_ban_secs: default_scan_ban_secs(),
            log_prefix: default_scan_log_prefix(),
            log_rate_limit: default_log_rate_limit(),
            log_burst_limit: default_log_burst_limit(),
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

    /// Script or command to execute when an anomalous process is detected
    pub on_process: Option<String>,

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
            on_process: None,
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

    /// Enable automatic periodic background download and update of country zones
    #[serde(default = "default_false")]
    pub auto_update: bool,

    /// Interval in days for automatic GeoIP database updates (default: 7)
    #[serde(default = "default_geoip_update_interval_days")]
    pub update_interval_days: u64,

    /// URL template for downloading IPv4 country zone files (default: "https://www.ipdeny.com/ipblocks/data/countries/{cc}.zone")
    #[serde(default = "default_source_url_v4")]
    pub source_url_v4: String,

    /// URL template for downloading IPv6 country zone files (default: "https://www.ipdeny.com/ipv6/ipaddresses/blocks/{cc}.zone")
    #[serde(default = "default_source_url_v6")]
    pub source_url_v6: String,
}

impl GeoIpConfig {
    /// Return all unique country codes configured across `cc_deny`, `cc_allow`, and `cc_allow_ports`.
    pub fn all_configured_countries(&self) -> Vec<String> {
        let mut countries = std::collections::BTreeSet::new();
        for cc in &self.cc_deny {
            let trimmed = cc.trim().to_uppercase();
            if !trimmed.is_empty() {
                countries.insert(trimmed);
            }
        }
        for cc in &self.cc_allow {
            let trimmed = cc.trim().to_uppercase();
            if !trimmed.is_empty() {
                countries.insert(trimmed);
            }
        }
        for rule in &self.cc_allow_ports {
            for cc in &rule.countries {
                let trimmed = cc.trim().to_uppercase();
                if !trimmed.is_empty() {
                    countries.insert(trimmed);
                }
            }
        }
        countries.into_iter().collect()
    }
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            cc_deny: Vec::new(),
            cc_allow: Vec::new(),
            cc_allow_ports: Vec::new(),
            db_path: None,
            auto_update: default_false(),
            update_interval_days: default_geoip_update_interval_days(),
            source_url_v4: default_source_url_v4(),
            source_url_v6: default_source_url_v6(),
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

/// Process Tracking & Watchdog configuration (`[process_watchdog]` or `[pt]`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessWatchdogConfig {
    /// Enable continuous OS process monitoring
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Scan interval in seconds (default: 60s)
    #[serde(default = "default_pt_interval_secs")]
    pub interval_secs: u64,

    /// Maximum continuous process runtime in seconds before alert/kill (0 = disabled)
    #[serde(default)]
    pub max_runtime_secs: u64,

    /// Maximum resident memory in megabytes (RSS) before alert/kill (0 = disabled)
    #[serde(default)]
    pub max_rss_mb: u64,

    /// Check if process binary is running from volatile directories (/tmp, /dev/shm, /var/tmp)
    #[serde(default = "default_true")]
    pub check_temp_dirs: bool,

    /// Terminate (kill) suspicious or non-compliant processes
    #[serde(default = "default_false")]
    pub kill_process: bool,

    /// List of executable names, paths or substrings to ignore (e.g. ["sshd", "mysqld", "nginx"])
    #[serde(default)]
    pub ignore_processes: Vec<String>,

    /// Path to external process ignore file (one name or path per line)
    pub ignore_file: Option<PathBuf>,

    /// List of usernames whose processes should be ignored
    #[serde(default)]
    pub ignore_users: Vec<String>,
}

impl Default for ProcessWatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            interval_secs: default_pt_interval_secs(),
            max_runtime_secs: 0,
            max_rss_mb: 0,
            check_temp_dirs: default_true(),
            kill_process: default_false(),
            ignore_processes: Vec::new(),
            ignore_file: None,
            ignore_users: Vec::new(),
        }
    }
}

impl ProcessWatchdogConfig {
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs)
    }
}

fn default_pt_interval_secs() -> u64 {
    60
}

/// Real-time Process Monitor configuration (`[process_monitor]`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessMonitorConfig {
    /// Enable real-time OS process monitoring via Netlink / cn_proc
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Action to execute on anomaly detection: "log", "alert", "kill" (default: "log")
    #[serde(default = "default_process_monitor_action")]
    pub action: String,

    /// List of forbidden directories from which binary execution is blocked/flagged
    #[serde(default = "default_forbidden_paths")]
    pub forbidden_paths: Vec<String>,

    /// Check if process binary has been unlinked/deleted from disk while running
    #[serde(default = "default_true")]
    pub detect_deleted_binaries: bool,

    /// List of paths or glob patterns to ignore
    #[serde(default)]
    pub ignore_paths: Vec<String>,

    /// List of executable names to ignore
    #[serde(default)]
    pub ignore_executables: Vec<String>,

    /// List of usernames whose processes should be ignored
    #[serde(default)]
    pub ignore_users: Vec<String>,
}

fn default_process_monitor_action() -> String {
    "log".to_string()
}

fn default_forbidden_paths() -> Vec<String> {
    vec![
        "/tmp".to_string(),
        "/var/tmp".to_string(),
        "/dev/shm".to_string(),
        "/run/user".to_string(),
    ]
}

impl Default for ProcessMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            action: default_process_monitor_action(),
            forbidden_paths: default_forbidden_paths(),
            detect_deleted_binaries: default_true(),
            ignore_paths: Vec::new(),
            ignore_executables: Vec::new(),
            ignore_users: Vec::new(),
        }
    }
}

/// Embedded HTTP Messenger Service configuration (`[messenger]`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessengerConfig {
    /// Enable embedded HTTP notification server for banned clients
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Local port to bind the Messenger HTTP server (default: 8888)
    #[serde(default = "default_messenger_port")]
    pub port: u16,

    /// Title displayed on the block notification web page
    #[serde(default = "default_messenger_title")]
    pub title: String,

    /// Custom explanatory message shown to the user
    #[serde(default = "default_messenger_message")]
    pub custom_message: String,

    /// Technical support email address for ban inquiries
    #[serde(default = "default_messenger_email")]
    pub support_email: String,
}

impl Default for MessengerConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            port: default_messenger_port(),
            title: default_messenger_title(),
            custom_message: default_messenger_message(),
            support_email: default_messenger_email(),
        }
    }
}

/// Cluster Mesh State Sync configuration (`[cluster]` or `[mesh]`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterConfig {
    /// Enable Cluster Mesh State Sync
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Unique node identifier within the cluster (defaults to hostname if empty)
    #[serde(default = "default_node_id")]
    pub node_id: String,

    /// Local UDP socket address to bind (default: "0.0.0.0:9876")
    #[serde(default = "default_cluster_bind_addr")]
    pub bind_addr: String,

    /// List of cluster peer addresses (e.g. ["192.168.1.11:9876", "192.168.1.12:9876"])
    #[serde(default)]
    pub peers: Vec<String>,

    /// Shared secret key used for HMAC-SHA256 packet signing
    #[serde(default)]
    pub cluster_secret: String,

    /// Automatically sync temporary bans across cluster peers
    #[serde(default = "default_true")]
    pub sync_temp_bans: bool,

    /// Automatically sync permanent bans across cluster peers
    #[serde(default = "default_true")]
    pub sync_perm_bans: bool,

    /// Maximum allowable clock skew in seconds for anti-replay verification
    #[serde(default = "default_clock_skew_secs")]
    pub clock_skew_secs: u64,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            node_id: default_node_id(),
            bind_addr: default_cluster_bind_addr(),
            peers: Vec::new(),
            cluster_secret: String::new(),
            sync_temp_bans: default_true(),
            sync_perm_bans: default_true(),
            clock_skew_secs: default_clock_skew_secs(),
        }
    }
}

fn default_node_id() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "node-1".to_string())
}

fn default_cluster_bind_addr() -> String {
    "0.0.0.0:9876".to_string()
}

fn default_clock_skew_secs() -> u64 {
    30
}

/// Dynamic Port Knocking configuration (`[portknocking]`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortKnockingConfig {
    /// Enable dynamic Port Knocking
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// List of protected services and their knocking sequences
    #[serde(default)]
    pub services: Vec<KnockServiceConfig>,
}

impl Default for PortKnockingConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            services: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnockServiceConfig {
    /// Name of the protected service (e.g. "SSH-Admin")
    pub name: String,

    /// Target destination port to open upon sequence completion (e.g. 22)
    pub target_port: u16,

    /// Sequence of ports to touch in order (e.g. [7000, 8000, 9000])
    #[serde(default)]
    pub sequence: Vec<u16>,

    /// Protocol for knock packets ("tcp", "udp", or "any", default: "tcp")
    #[serde(default = "default_knock_protocol")]
    pub protocol: String,

    /// Maximum time window in seconds to complete the knocking sequence (default: 15s)
    #[serde(default = "default_knock_window_secs")]
    pub window_secs: u64,

    /// Duration in seconds to keep target_port open for authenticated IP (default: 3600s = 1 hour)
    #[serde(default = "default_knock_open_secs")]
    pub open_secs: u64,
}

fn default_knock_protocol() -> String {
    "tcp".to_string()
}

fn default_knock_window_secs() -> u64 {
    15
}

fn default_knock_open_secs() -> u64 {
    3600
}

fn default_messenger_port() -> u16 {
    8888
}

fn default_messenger_title() -> String {
    "Access Temporarily Restricted".to_string()
}

fn default_messenger_message() -> String {
    "Your IP address has been temporarily blocked by fwbull due to security policy violations (e.g. excessive authentication failures or unauthorized scanning).".to_string()
}

fn default_messenger_email() -> String {
    "security@example.com".to_string()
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

fn default_geoip_update_interval_days() -> u64 {
    7
}

fn default_source_url_v4() -> String {
    "https://www.ipdeny.com/ipblocks/data/countries/{cc}.zone".to_string()
}

fn default_source_url_v6() -> String {
    "https://www.ipdeny.com/ipv6/ipaddresses/blocks/{cc}.zone".to_string()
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

fn default_log_rate_limit() -> String {
    "10/minute".to_string()
}

fn default_log_burst_limit() -> u32 {
    5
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
    vec![PortRange::single(53)]
}

fn default_udp_out() -> Vec<PortRange> {
    vec![PortRange::single(53), PortRange::single(123)]
}

/// Prometheus metrics exporter configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetricsConfig {
    /// Enable Prometheus /metrics exporter HTTP endpoint
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Bind address and port for HTTP server (default: "127.0.0.1:9100")
    #[serde(default = "default_metrics_bind_addr")]
    pub bind_addr: String,

    /// HTTP request path for metrics (default: "/metrics")
    #[serde(default = "default_metrics_path")]
    pub path: String,
}

fn default_metrics_bind_addr() -> String {
    "127.0.0.1:9100".to_string()
}

fn default_metrics_path() -> String {
    "/metrics".to_string()
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: default_metrics_bind_addr(),
            path: default_metrics_path(),
        }
    }
}

/// Threat intelligence and dynamic blocklists configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatIntelConfig {
    /// Enable threat intelligence blocklists
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Sync interval in seconds (default: 43200s = 12h)
    #[serde(default = "default_threat_intel_sync_interval")]
    pub sync_interval_secs: u64,

    /// HTTP request timeout in seconds for downloading feeds (default: 15s)
    #[serde(default = "default_threat_intel_timeout")]
    pub download_timeout_secs: u64,

    /// Local disk cache file path for subnets (default: "/var/lib/fwbull/threat_intel.cache")
    #[serde(default = "default_threat_intel_cache_path")]
    pub cache_path: String,

    /// Remote blocklist feeds
    #[serde(default = "default_threat_intel_feeds")]
    pub feeds: Vec<FeedConfig>,

    /// AbuseIPDB API integration
    #[serde(default)]
    pub abuseipdb: AbuseIpDbConfig,
}

impl ThreatIntelConfig {
    pub fn sync_interval(&self) -> Duration {
        Duration::from_secs(self.sync_interval_secs.max(60))
    }

    pub fn download_timeout(&self) -> Duration {
        Duration::from_secs(self.download_timeout_secs.max(5))
    }

    pub fn cache_path(&self) -> &str {
        if self.cache_path.is_empty() {
            "/var/lib/fwbull/threat_intel.cache"
        } else {
            &self.cache_path
        }
    }
}

fn default_threat_intel_sync_interval() -> u64 {
    43200
}

fn default_threat_intel_timeout() -> u64 {
    15
}

fn default_threat_intel_cache_path() -> String {
    "/var/lib/fwbull/threat_intel.cache".to_string()
}

fn default_threat_intel_feeds() -> Vec<FeedConfig> {
    vec![
        FeedConfig {
            name: "spamhaus-drop".to_string(),
            url: "https://www.spamhaus.org/drop/drop.txt".to_string(),
            enabled: true,
        },
        FeedConfig {
            name: "spamhaus-edrop".to_string(),
            url: "https://www.spamhaus.org/drop/edrop.txt".to_string(),
            enabled: true,
        },
        FeedConfig {
            name: "ipsum-level-3".to_string(),
            url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt".to_string(),
            enabled: true,
        },
        FeedConfig {
            name: "cins-army".to_string(),
            url: "https://cinsscore.com/list/ci-badguys.txt".to_string(),
            enabled: true,
        },
        FeedConfig {
            name: "greensnow".to_string(),
            url: "https://blocklist.greensnow.co/greensnow.txt".to_string(),
            enabled: true,
        },
        FeedConfig {
            name: "tor-exit-nodes".to_string(),
            url: "https://check.torproject.org/torbulkexitlist".to_string(),
            enabled: false,
        },
    ]
}

impl Default for ThreatIntelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sync_interval_secs: default_threat_intel_sync_interval(),
            download_timeout_secs: default_threat_intel_timeout(),
            cache_path: default_threat_intel_cache_path(),
            feeds: default_threat_intel_feeds(),
            abuseipdb: AbuseIpDbConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbuseIpDbConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,

    #[serde(default)]
    pub api_key: String,

    #[serde(default = "default_false")]
    pub auto_report: bool,

    #[serde(default = "default_confidence_threshold")]
    pub confidence_threshold: u8,
}

fn default_confidence_threshold() -> u8 {
    75
}

impl Default for AbuseIpDbConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key: String::new(),
            auto_report: false,
            confidence_threshold: default_confidence_threshold(),
        }
    }
}

/// Cloudflare Inbound Origin Cloaking configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudflareOriginConfig {
    /// Enable restriction of web ports exclusively to Cloudflare proxies
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Web ports to restrict to Cloudflare proxies (default: [80, 443])
    #[serde(default = "default_cloudflare_web_ports")]
    pub web_ports: Vec<u16>,

    /// Auto-update Cloudflare IPv4 and IPv6 subnets
    #[serde(default = "default_true")]
    pub auto_update_ips: bool,

    /// Interval in hours to refresh Cloudflare IP lists (default: 168 hours / 1 week)
    #[serde(default = "default_cloudflare_update_interval_hours")]
    pub update_interval_hours: u64,

    /// Cache file path for Cloudflare subnets
    #[serde(default = "default_cloudflare_cache_path")]
    pub cache_path: PathBuf,
}

fn default_cloudflare_web_ports() -> Vec<u16> {
    vec![80, 443]
}

fn default_cloudflare_update_interval_hours() -> u64 {
    168
}

fn default_cloudflare_cache_path() -> PathBuf {
    PathBuf::from("/var/lib/fwbull/cloudflare_ips.cache")
}

fn default_cloudflare_state_file() -> PathBuf {
    PathBuf::from("/var/lib/fwbull/cloudflare_rules.json")
}

impl Default for CloudflareOriginConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            web_ports: default_cloudflare_web_ports(),
            auto_update_ips: true,
            update_interval_hours: default_cloudflare_update_interval_hours(),
            cache_path: default_cloudflare_cache_path(),
        }
    }
}

/// Cloudflare Edge WAF & IP Access Rules configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudflareConfig {
    /// Enable Cloudflare edge synchronization
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Cloudflare API Token (recommended with Zone/Account Firewall permissions)
    #[serde(default)]
    pub api_token: String,

    /// Legacy API Key (used alongside email if api_token is not provided)
    #[serde(default)]
    pub api_key: String,

    /// Account email (for legacy API key authentication)
    #[serde(default)]
    pub email: String,

    /// Target Cloudflare Zone ID (legacy single-zone target)
    #[serde(default)]
    pub zone_id: String,

    /// Target Cloudflare Zone IDs (multi-zone parallel synchronization)
    #[serde(default)]
    pub zone_ids: Vec<String>,

    /// Target Cloudflare Account ID (for account-level rules protecting all zones)
    #[serde(default)]
    pub account_id: String,

    /// Cloudflare firewall action mode ("block", "challenge", "js_challenge", "managed_challenge")
    #[serde(default = "default_cloudflare_mode")]
    pub mode: String,

    /// Synchronize temporary bans to Cloudflare edge
    #[serde(default = "default_true")]
    pub sync_temp_bans: bool,

    /// Synchronize permanent bans to Cloudflare edge
    #[serde(default = "default_true")]
    pub sync_perm_bans: bool,

    /// API request timeout in seconds
    #[serde(default = "default_cloudflare_timeout")]
    pub timeout_secs: u64,

    /// Persistent state file tracking active Cloudflare edge rules
    #[serde(default = "default_cloudflare_state_file")]
    pub state_file: PathBuf,

    /// Inbound origin cloaking configuration (restricting web ports to Cloudflare proxies)
    #[serde(default)]
    pub origin_protection: CloudflareOriginConfig,
}

fn default_cloudflare_mode() -> String {
    "block".to_string()
}

fn default_cloudflare_timeout() -> u64 {
    10
}

impl Default for CloudflareConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_token: String::new(),
            api_key: String::new(),
            email: String::new(),
            zone_id: String::new(),
            zone_ids: Vec::new(),
            account_id: String::new(),
            mode: default_cloudflare_mode(),
            sync_temp_bans: true,
            sync_perm_bans: true,
            timeout_secs: default_cloudflare_timeout(),
            state_file: default_cloudflare_state_file(),
            origin_protection: CloudflareOriginConfig::default(),
        }
    }
}

impl CloudflareConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs)
    }

    /// Resolve all target zone IDs (merging zone_ids and legacy zone_id)
    pub fn resolved_zone_ids(&self) -> Vec<String> {
        let mut ids = self.zone_ids.clone();
        if !self.zone_id.is_empty() && !ids.contains(&self.zone_id) {
            ids.push(self.zone_id.clone());
        }
        ids
    }
}

/// Admin REST API server configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminApiConfig {
    /// Enable embedded admin REST API server
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Bind address and port for HTTP server (e.g. "127.0.0.1:8080")
    #[serde(default = "default_admin_api_bind_addr")]
    pub bind_addr: String,

    /// Optional Bearer auth token for API authentication
    #[serde(default)]
    pub auth_token: String,

    /// CORS allowed origins
    #[serde(default = "default_admin_api_allow_origins")]
    pub allow_origins: Vec<String>,
}

fn default_admin_api_bind_addr() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_admin_api_allow_origins() -> Vec<String> {
    vec!["*".to_string()]
}

impl Default for AdminApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: default_admin_api_bind_addr(),
            auth_token: String::new(),
            allow_origins: default_admin_api_allow_origins(),
        }
    }
}

/// Container runtime and networking configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerConfig {
    /// Enable container networking awareness in forward chain
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Support Docker interfaces (docker0, br-*)
    #[serde(default = "default_true")]
    pub docker_support: bool,

    /// Support Kubernetes / CNI interfaces (cni0, flannel.*, cali*, tun*)
    #[serde(default = "default_true")]
    pub k8s_support: bool,

    /// Custom network interface names/patterns (e.g. "tailscale*", "wg0")
    #[serde(default)]
    pub custom_interfaces: Vec<String>,

    /// Filter forwarded traffic using fwbull ban sets (eliminates Docker bypass)
    #[serde(default = "default_true")]
    pub filter_forward: bool,
}

impl Default for ContainerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            docker_support: true,
            k8s_support: true,
            custom_interfaces: Vec::new(),
            filter_forward: true,
        }
    }
}

impl ContainerConfig {
    pub fn all_interfaces(&self) -> Vec<String> {
        let mut ifaces = Vec::new();
        if self.docker_support {
            ifaces.push("docker0".to_string());
            ifaces.push("br-*".to_string());
        }
        if self.k8s_support {
            ifaces.push("cni0".to_string());
            ifaces.push("flannel.*".to_string());
            ifaces.push("cali*".to_string());
            ifaces.push("tun*".to_string());
        }
        for custom in &self.custom_interfaces {
            if !ifaces.contains(custom) {
                ifaces.push(custom.clone());
            }
        }
        ifaces
    }
}

/// Cluster and orchestrator network presets
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ClusterPreset {
    DockerSwarm,
    K3s,
    K8sControlPlane,
    K8sWorker,
}

impl ClusterPreset {
    /// Returns (tcp_ports, udp_ports, allow_esp_protocol)
    pub fn ports(&self) -> (Vec<PortRange>, Vec<PortRange>, bool) {
        match self {
            ClusterPreset::DockerSwarm => (
                vec![PortRange::single(2377), PortRange::single(7946)],
                vec![PortRange::single(7946), PortRange::single(4789)],
                true, // IP protocol 50 (ESP) for encrypted overlay
            ),
            ClusterPreset::K3s => (
                vec![
                    PortRange::single(6443),
                    PortRange::single(10250),
                    PortRange::range(2379, 2380).unwrap(),
                ],
                vec![PortRange::single(8472)],
                false,
            ),
            ClusterPreset::K8sControlPlane => (
                vec![
                    PortRange::single(6443),
                    PortRange::range(2379, 2380).unwrap(),
                    PortRange::single(10250),
                    PortRange::single(10259),
                    PortRange::single(10257),
                ],
                vec![],
                false,
            ),
            ClusterPreset::K8sWorker => (
                vec![
                    PortRange::single(10250),
                    PortRange::range(30000, 32767).unwrap(),
                ],
                vec![],
                false,
            ),
        }
    }
}

/// Cluster profile configuration for restricting orchestrator ports to member nodes
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClusterProfileConfig {
    /// Enable cluster profile preset rules
    #[serde(default = "default_false")]
    pub enabled: bool,

    /// Selected cluster preset
    #[serde(default)]
    pub preset: Option<ClusterPreset>,

    /// Authorized cluster member node IPs / CIDRs
    #[serde(default)]
    pub nodes: Vec<IpNet>,
}

fn default_delivery_mode() -> String {
    "smtp".to_string()
}

fn default_sendmail_path() -> String {
    "/usr/sbin/sendmail".to_string()
}

fn default_smtp_host() -> String {
    "localhost".to_string()
}

fn default_smtp_port() -> u16 {
    587
}

fn default_smtp_encryption() -> String {
    "starttls".to_string()
}

fn default_smtp_from() -> String {
    "fwbull Firewall <root@localhost>".to_string()
}

fn default_smtp_timeout_secs() -> u64 {
    15
}

/// SMTP configuration for dispatching reports (`[reports.smtp]`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmtpConfig {
    #[serde(default = "default_smtp_host")]
    pub host: String,

    #[serde(default = "default_smtp_port")]
    pub port: u16,

    /// Encryption mode: "starttls", "tls", or "none"
    #[serde(default = "default_smtp_encryption")]
    pub encryption: String,

    #[serde(default)]
    pub username: String,

    /// Password or environment variable reference like "env:SMTP_PASSWORD"
    #[serde(default)]
    pub password: String,

    /// Sender address, e.g. "fwbull Firewall <fwbull@empresa.com>"
    #[serde(default = "default_smtp_from")]
    pub from: String,

    /// Connection/Send timeout in seconds
    #[serde(default = "default_smtp_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: default_smtp_host(),
            port: default_smtp_port(),
            encryption: default_smtp_encryption(),
            username: String::new(),
            password: String::new(),
            from: default_smtp_from(),
            timeout_secs: default_smtp_timeout_secs(),
        }
    }
}

impl SmtpConfig {
    /// Resolves password, expanding "env:VAR_NAME" to the environment variable if present.
    pub fn resolved_password(&self) -> String {
        if let Some(var_name) = self.password.strip_prefix("env:") {
            std::env::var(var_name).unwrap_or_default()
        } else {
            self.password.clone()
        }
    }
}

/// Report recipient definition (`name` and `email`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RecipientConfig {
    #[serde(default)]
    pub name: String,
    pub email: String,
}

/// Schedule configuration for a specific reporting frequency
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ScheduleConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,

    #[serde(default)]
    pub time: Option<String>,

    #[serde(default)]
    pub recipients: Vec<RecipientConfig>,
}

/// Automated reporting configuration (`[reports]`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,

    #[serde(default = "default_delivery_mode")]
    pub delivery: String,

    #[serde(default)]
    pub smtp: SmtpConfig,

    #[serde(default = "default_sendmail_path")]
    pub sendmail_path: String,

    #[serde(default)]
    pub daily: ScheduleConfig,

    #[serde(default)]
    pub weekly: ScheduleConfig,

    #[serde(default)]
    pub monthly: ScheduleConfig,

    #[serde(default, alias = "semi_annual", alias = "semi-annual")]
    pub semiannual: ScheduleConfig,

    #[serde(default)]
    pub annual: ScheduleConfig,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            enabled: default_false(),
            delivery: default_delivery_mode(),
            smtp: SmtpConfig::default(),
            sendmail_path: default_sendmail_path(),
            daily: ScheduleConfig::default(),
            weekly: ScheduleConfig::default(),
            monthly: ScheduleConfig::default(),
            semiannual: ScheduleConfig::default(),
            annual: ScheduleConfig::default(),
        }
    }
}

impl ReportConfig {
    /// Returns the schedule config for a given period name (e.g. "daily", "weekly", "monthly", "semi-annual", "annual")
    pub fn get_schedule(&self, period: &str) -> Option<&ScheduleConfig> {
        match period.to_lowercase().replace('_', "-").as_str() {
            "daily" => Some(&self.daily),
            "weekly" => Some(&self.weekly),
            "monthly" => Some(&self.monthly),
            "semi-annual" | "semiannual" => Some(&self.semiannual),
            "annual" | "yearly" => Some(&self.annual),
            _ => None,
        }
    }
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
        assert!(!cfg.lfd.enabled);
        assert!(!cfg.portscan.enabled);
        assert!(!cfg.containers.enabled);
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
        assert_eq!(
            cfg.lfd.watchers[0].ports,
            vec![PortRange::single(80), PortRange::single(443)]
        );
        assert_eq!(
            cfg.lfd.watchers[0].rules[0].ports,
            vec![PortRange::single(80)]
        );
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
        assert_eq!(
            cfg.dirwatch.paths,
            vec![PathBuf::from("/tmp"), PathBuf::from("/dev/shm")]
        );
        assert!(cfg.dirwatch.quarantine);
        assert_eq!(cfg.dirwatch.scan_extensions, vec!["php", "sh", "py"]);
        assert!(cfg.dirwatch.check_elf);
    }

    #[test]
    fn test_process_watchdog_and_messenger_config() {
        let toml_str = r#"
        [process_watchdog]
        enabled = true
        interval_secs = 30
        max_runtime_secs = 3600
        max_rss_mb = 512
        check_temp_dirs = true
        kill_process = true
        ignore_processes = ["sshd", "systemd", "/usr/sbin/nginx"]
        ignore_users = ["root"]

        [messenger]
        enabled = true
        port = 8888
        title = "Blocked Access"
        custom_message = "Your IP is banned."
        support_email = "help@company.com"
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.process_watchdog.enabled);
        assert_eq!(cfg.process_watchdog.interval_secs, 30);
        assert_eq!(cfg.process_watchdog.max_runtime_secs, 3600);
        assert_eq!(cfg.process_watchdog.max_rss_mb, 512);
        assert!(cfg.process_watchdog.check_temp_dirs);
        assert!(cfg.process_watchdog.kill_process);
        assert_eq!(cfg.process_watchdog.ignore_processes.len(), 3);
        assert_eq!(cfg.process_watchdog.ignore_users, vec!["root"]);

        assert!(cfg.messenger.enabled);
        assert_eq!(cfg.messenger.port, 8888);
        assert_eq!(cfg.messenger.title, "Blocked Access");
        assert_eq!(cfg.messenger.custom_message, "Your IP is banned.");
        assert_eq!(cfg.messenger.support_email, "help@company.com");
    }

    #[test]
    fn test_cluster_mesh_and_portknocking_config() {
        let toml_str = r#"
        [cluster]
        enabled = true
        node_id = "fw-node-alpha"
        bind_addr = "0.0.0.0:9876"
        peers = ["10.0.0.2:9876", "10.0.0.3:9876"]
        cluster_secret = "super_secure_mesh_secret_key_123"
        sync_temp_bans = true
        sync_perm_bans = true
        clock_skew_secs = 45

        [portknocking]
        enabled = true

        [[portknocking.services]]
        name = "SSH-Secret"
        target_port = 22
        sequence = [7000, 8000, 9000]
        protocol = "tcp"
        window_secs = 10
        open_secs = 1800
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.cluster.enabled);
        assert_eq!(cfg.cluster.node_id, "fw-node-alpha");
        assert_eq!(cfg.cluster.bind_addr, "0.0.0.0:9876");
        assert_eq!(cfg.cluster.peers.len(), 2);
        assert_eq!(
            cfg.cluster.cluster_secret,
            "super_secure_mesh_secret_key_123"
        );
        assert!(cfg.cluster.sync_temp_bans);
        assert!(cfg.cluster.sync_perm_bans);
        assert_eq!(cfg.cluster.clock_skew_secs, 45);

        assert!(cfg.portknocking.enabled);
        assert_eq!(cfg.portknocking.services.len(), 1);
        assert_eq!(cfg.portknocking.services[0].name, "SSH-Secret");
        assert_eq!(cfg.portknocking.services[0].target_port, 22);
        assert_eq!(
            cfg.portknocking.services[0].sequence,
            vec![7000, 8000, 9000]
        );
        assert_eq!(cfg.portknocking.services[0].protocol, "tcp");
        assert_eq!(cfg.portknocking.services[0].window_secs, 10);
        assert_eq!(cfg.portknocking.services[0].open_secs, 1800);
    }

    #[test]
    fn test_metrics_config() {
        let toml_str = r#"
        [metrics]
        enabled = true
        bind_addr = "0.0.0.0:9100"
        path = "/metrics"
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.metrics.enabled);
        assert_eq!(cfg.metrics.bind_addr, "0.0.0.0:9100");
        assert_eq!(cfg.metrics.path, "/metrics");
    }

    #[test]
    fn test_threat_intel_config() {
        let toml_str = r#"
        [threat_intel]
        enabled = true
        sync_interval_secs = 3600
        download_timeout_secs = 20

        [[threat_intel.feeds]]
        name = "custom-blocklist"
        url = "https://example.com/badips.txt"
        enabled = true

        [threat_intel.abuseipdb]
        enabled = true
        api_key = "test_api_key_123"
        auto_report = true
        confidence_threshold = 80
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.threat_intel.enabled);
        assert_eq!(cfg.threat_intel.sync_interval_secs, 3600);
        assert_eq!(cfg.threat_intel.download_timeout_secs, 20);
        assert_eq!(cfg.threat_intel.feeds.len(), 1);
        assert_eq!(cfg.threat_intel.feeds[0].name, "custom-blocklist");
        assert_eq!(
            cfg.threat_intel.feeds[0].url,
            "https://example.com/badips.txt"
        );
        assert!(cfg.threat_intel.feeds[0].enabled);

        assert!(cfg.threat_intel.abuseipdb.enabled);
        assert_eq!(cfg.threat_intel.abuseipdb.api_key, "test_api_key_123");
        assert!(cfg.threat_intel.abuseipdb.auto_report);
        assert_eq!(cfg.threat_intel.abuseipdb.confidence_threshold, 80);
    }

    #[test]
    fn test_cloudflare_config() {
        let toml_str = r#"
        [cloudflare]
        enabled = true
        api_token = "cf_test_token_abcdef"
        zone_id = "023e105f4ecef8ad9ca31a8372d0c353"
        mode = "challenge"
        sync_temp_bans = true
        sync_perm_bans = false
        timeout_secs = 15
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.cloudflare.enabled);
        assert_eq!(cfg.cloudflare.api_token, "cf_test_token_abcdef");
        assert_eq!(cfg.cloudflare.zone_id, "023e105f4ecef8ad9ca31a8372d0c353");
        assert_eq!(cfg.cloudflare.mode, "challenge");
        assert!(cfg.cloudflare.sync_temp_bans);
        assert!(!cfg.cloudflare.sync_perm_bans);
        assert_eq!(cfg.cloudflare.timeout_secs, 15);
    }

    #[test]
    fn test_admin_api_config() {
        let toml_str = r#"
        [api]
        enabled = true
        bind_addr = "0.0.0.0:8080"
        auth_token = "secure_admin_jwt_or_bearer_token"
        allow_origins = ["https://panel.example.com"]
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.api.enabled);
        assert_eq!(cfg.api.bind_addr, "0.0.0.0:8080");
        assert_eq!(cfg.api.auth_token, "secure_admin_jwt_or_bearer_token");
        assert_eq!(cfg.api.allow_origins, vec!["https://panel.example.com"]);
    }

    #[test]
    fn test_containers_and_cluster_profile_config() {
        let toml_str = r#"
        [containers]
        enabled = true
        docker_support = true
        k8s_support = true
        custom_interfaces = ["tailscale*", "wg0"]
        filter_forward = true

        [cluster_profile]
        enabled = true
        preset = "docker-swarm"
        nodes = ["10.0.0.1/32", "10.0.0.2/32"]
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.containers.enabled);
        assert!(cfg.containers.docker_support);
        assert!(cfg.containers.k8s_support);
        assert_eq!(cfg.containers.custom_interfaces, vec!["tailscale*", "wg0"]);
        assert!(cfg.containers.filter_forward);

        let ifaces = cfg.containers.all_interfaces();
        assert!(ifaces.contains(&"docker0".to_string()));
        assert!(ifaces.contains(&"cni0".to_string()));
        assert!(ifaces.contains(&"tailscale*".to_string()));

        assert!(cfg.cluster_profile.enabled);
        assert_eq!(cfg.cluster_profile.preset, Some(ClusterPreset::DockerSwarm));
        assert_eq!(cfg.cluster_profile.nodes.len(), 2);

        let (tcp, udp, esp) = ClusterPreset::DockerSwarm.ports();
        assert!(tcp.contains(&PortRange::single(2377)));
        assert!(udp.contains(&PortRange::single(4789)));
        assert!(esp);

        let (k3s_tcp, k3s_udp, k3s_esp) = ClusterPreset::K3s.ports();
        assert!(k3s_tcp.contains(&PortRange::single(6443)));
        assert!(k3s_udp.contains(&PortRange::single(8472)));
        assert!(!k3s_esp);
    }

    #[test]
    fn test_lfd_backend_config() {
        let toml_str = r#"
        [lfd]
        backend = "journald"
        journal_units = ["ssh", "sshd", "custom-auth"]
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert_eq!(cfg.lfd.backend, LfdBackend::Journald);
        assert_eq!(cfg.lfd.journal_units, vec!["ssh", "sshd", "custom-auth"]);
        assert!(cfg.lfd.should_use_journald());

        let default_cfg = FwConfig::default();
        assert_eq!(default_cfg.lfd.backend, LfdBackend::Auto);
        assert!(default_cfg.lfd.journal_units.contains(&"sshd".to_string()));
    }

    #[test]
    fn test_geoip_sync_config_and_countries() {
        let toml_str = r#"
        [geoip]
        enabled = true
        cc_deny = ["cn", "RU"]
        cc_allow = ["br"]
        cc_allow_ports = [
            { ports = [22], countries = ["us", "br"] },
            { ports = [80, 443], countries = ["fr"] }
        ]
        auto_update = true
        update_interval_days = 14
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.geoip.enabled);
        assert!(cfg.geoip.auto_update);
        assert_eq!(cfg.geoip.update_interval_days, 14);
        assert_eq!(
            cfg.geoip.source_url_v4,
            "https://www.ipdeny.com/ipblocks/data/countries/{cc}.zone"
        );

        let countries = cfg.geoip.all_configured_countries();
        assert_eq!(countries, vec!["BR", "CN", "FR", "RU", "US"]);
    }

    #[test]
    fn test_ports_config_deny_and_filter_outbound() {
        let toml_str = r#"
        [ports]
        tcp_in = [22]
        tcp_deny_in = [23, "8000-8080"]
        udp_deny_in = [5060]
        tcp_out = [22, 53, 80, 443]
        tcp_deny_out = [25, 465]
        udp_deny_out = [1900]
        filter_outbound = true
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert_eq!(cfg.ports.tcp_in, vec![PortRange::single(22)]);
        assert_eq!(
            cfg.ports.tcp_deny_in,
            vec![PortRange::single(23), PortRange::range(8000, 8080).unwrap()]
        );
        assert_eq!(cfg.ports.udp_deny_in, vec![PortRange::single(5060)]);
        assert_eq!(
            cfg.ports.tcp_deny_out,
            vec![PortRange::single(25), PortRange::single(465)]
        );
        assert_eq!(cfg.ports.udp_deny_out, vec![PortRange::single(1900)]);
        assert!(cfg.ports.filter_outbound);
    }

    #[test]
    fn test_cloudflare_multi_zone_and_account_config() {
        let toml_str = r#"
        [cloudflare]
        enabled = true
        api_token = "secret-token-123"
        account_id = "acc_456"
        zone_ids = ["zone_1", "zone_2"]
        zone_id = "zone_legacy"
        mode = "challenge"
        sync_temp_bans = true
        sync_perm_bans = false
        timeout_secs = 25
        state_file = "/tmp/cf_state.json"
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.cloudflare.enabled);
        assert_eq!(cfg.cloudflare.api_token, "secret-token-123");
        assert_eq!(cfg.cloudflare.account_id, "acc_456");
        assert_eq!(cfg.cloudflare.mode, "challenge");
        assert!(!cfg.cloudflare.sync_perm_bans);
        assert_eq!(cfg.cloudflare.timeout_secs, 25);
        assert_eq!(
            cfg.cloudflare.state_file,
            PathBuf::from("/tmp/cf_state.json")
        );

        let resolved = cfg.cloudflare.resolved_zone_ids();
        assert_eq!(resolved, vec!["zone_1", "zone_2", "zone_legacy"]);
    }

    #[test]
    fn test_cloudflare_watcher_zone_id_config() {
        let toml_str = r#"
        [[lfd.watchers]]
        name = "nginx-site-a"
        log_path = "/var/log/nginx/site_a.log"
        cloudflare_zone_id = "zone_site_a"
        rules = [
            { name = "wp-login", regex = '(?P<ip>\S+) - POST /wp-login' }
        ]

        [[lfd.watchers]]
        name = "nginx-generic"
        log_path = "/var/log/nginx/generic.log"
        rules = [
            { name = "probe", regex = '(?P<ip>\S+) - GET /env' }
        ]
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert_eq!(cfg.lfd.watchers.len(), 2);
        assert_eq!(cfg.lfd.watchers[0].name, "nginx-site-a");
        assert_eq!(
            cfg.lfd.watchers[0].cloudflare_zone_id.as_deref(),
            Some("zone_site_a")
        );
        assert_eq!(cfg.lfd.watchers[1].name, "nginx-generic");
        assert_eq!(cfg.lfd.watchers[1].cloudflare_zone_id, None);
    }

    #[test]
    fn test_cloudflare_origin_protection_config() {
        let toml_str = r#"
        [cloudflare.origin_protection]
        enabled = true
        web_ports = [80, 443, 8443]
        auto_update_ips = true
        update_interval_hours = 72
        cache_path = "/tmp/cf_ips.cache"
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.cloudflare.origin_protection.enabled);
        assert_eq!(
            cfg.cloudflare.origin_protection.web_ports,
            vec![80, 443, 8443]
        );
        assert!(cfg.cloudflare.origin_protection.auto_update_ips);
        assert_eq!(cfg.cloudflare.origin_protection.update_interval_hours, 72);
        assert_eq!(
            cfg.cloudflare.origin_protection.cache_path,
            PathBuf::from("/tmp/cf_ips.cache")
        );
    }

    #[test]
    fn test_merge_toml_values_tables_and_scalars() {
        let base_str = r#"
        [general]
        testing_mode = true
        testing_timeout_secs = 300
        log_prefix = "base-drop: "
        "#;
        let overlay_str = r#"
        [general]
        testing_mode = false
        log_prefix = "custom-drop: "
        "#;

        let mut base_val: toml::Value = toml::from_str(base_str).unwrap();
        let overlay_val: toml::Value = toml::from_str(overlay_str).unwrap();

        merge_toml_values(&mut base_val, overlay_val);

        let cfg: FwConfig = base_val.try_into().unwrap();
        assert!(!cfg.general.testing_mode);
        assert_eq!(cfg.general.testing_timeout_secs, 300);
        assert_eq!(cfg.general.log_prefix, "custom-drop: ");
    }

    #[test]
    fn test_merge_toml_arrays_and_deduplication() {
        let base_str = r#"
        [ports]
        tcp_in = [22, 80]
        tcp_out = [53]
        [lists]
        allow_ips = ["192.168.1.1/32"]
        "#;
        let overlay_str = r#"
        [ports]
        tcp_in = [80, 443, "8000:8080"]
        tcp_out = [53, 123]
        [lists]
        allow_ips = ["192.168.1.1/32", "10.0.0.0/8"]
        "#;

        let mut base_val: toml::Value = toml::from_str(base_str).unwrap();
        let overlay_val: toml::Value = toml::from_str(overlay_str).unwrap();

        merge_toml_values(&mut base_val, overlay_val);

        let cfg: FwConfig = base_val.try_into().unwrap();
        assert_eq!(cfg.ports.tcp_in.len(), 4);
        assert!(cfg.ports.tcp_in.contains(&PortRange::single(22)));
        assert!(cfg.ports.tcp_in.contains(&PortRange::single(80)));
        assert!(cfg.ports.tcp_in.contains(&PortRange::single(443)));
        assert!(cfg
            .ports
            .tcp_in
            .contains(&PortRange::range(8000, 8080).unwrap()));

        assert_eq!(cfg.ports.tcp_out.len(), 2);
        assert_eq!(cfg.lists.allow_ips.len(), 2);
    }

    #[test]
    fn test_merge_toml_watchers() {
        let base_str = r#"
        [[lfd.watchers]]
        name = "nginx"
        log_path = "/var/log/nginx/access.log"
        max_failures = 5
        rules = [{ name = "rule1", regex = '(?P<ip>\S+) - test' }]

        [[lfd.watchers]]
        name = "sshd"
        log_path = "/var/log/auth.log"
        max_failures = 3
        rules = [{ name = "ssh1", regex = '(?P<ip>\S+) - ssh' }]
        "#;
        let overlay_str = r#"
        [[lfd.watchers]]
        name = "proftpd"
        log_path = "/var/log/proftpd.log"
        max_failures = 4
        rules = [{ name = "ftp1", regex = '(?P<ip>\S+) - ftp' }]

        [[lfd.watchers]]
        name = "nginx"
        max_failures = 10
        "#;

        let mut base_val: toml::Value = toml::from_str(base_str).unwrap();
        let overlay_val: toml::Value = toml::from_str(overlay_str).unwrap();

        merge_toml_values(&mut base_val, overlay_val);

        let cfg: FwConfig = base_val.try_into().unwrap();
        assert_eq!(cfg.lfd.watchers.len(), 3);
        let nginx_watcher = cfg.lfd.watchers.iter().find(|w| w.name == "nginx").unwrap();
        assert_eq!(nginx_watcher.max_failures, 10);
        assert_eq!(
            nginx_watcher.log_path,
            PathBuf::from("/var/log/nginx/access.log")
        );
        assert!(cfg.lfd.watchers.iter().any(|w| w.name == "sshd"));
        assert!(cfg.lfd.watchers.iter().any(|w| w.name == "proftpd"));
    }

    #[test]
    fn test_conf_d_loader_multiple_files_and_ignores() {
        let test_dir = std::env::temp_dir().join(format!(
            "fwbull_conf_d_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conf_d = test_dir.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();

        let base_file = test_dir.join("fwbull.toml");
        fs::write(
            &base_file,
            r#"
            [general]
            testing_mode = true
            [ports]
            tcp_in = [22]
            "#,
        )
        .unwrap();

        fs::write(
            conf_d.join("10-web.toml"),
            r#"
            [ports]
            tcp_in = [80, 443]
            "#,
        )
        .unwrap();

        fs::write(
            conf_d.join("20-lfd.toml"),
            r#"
            [lfd]
            enabled = true
            max_failures = 7
            "#,
        )
        .unwrap();

        // Files that MUST be ignored
        fs::write(conf_d.join(".gitkeep"), "").unwrap();
        fs::write(conf_d.join("backup.toml.bak"), "[ports]\ntcp_in = [9999]").unwrap();
        fs::write(conf_d.join("README.md"), "# Instructions").unwrap();

        let loaded = FwConfig::load(Some(&base_file), Some(&conf_d)).unwrap();

        assert!(loaded.general.testing_mode);
        assert!(loaded.ports.tcp_in.contains(&PortRange::single(22)));
        assert!(loaded.ports.tcp_in.contains(&PortRange::single(80)));
        assert!(loaded.ports.tcp_in.contains(&PortRange::single(443)));
        assert!(!loaded.ports.tcp_in.contains(&PortRange::single(9999))); // Ignored .bak!

        assert!(loaded.lfd.enabled);
        assert_eq!(loaded.lfd.max_failures, 7);
        assert_eq!(loaded.loaded_files.len(), 3); // base + 10-web + 20-lfd
        assert_eq!(loaded.conf_d_dir, Some(conf_d.clone()));

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_conf_d_purely_modular_without_base() {
        let test_dir = std::env::temp_dir().join(format!(
            "fwbull_conf_d_modular_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conf_d = test_dir.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();

        fs::write(
            conf_d.join("01-general.toml"),
            r#"
            [general]
            testing_mode = false
            "#,
        )
        .unwrap();

        fs::write(
            conf_d.join("10-ports.toml"),
            r#"
            [ports]
            tcp_in = [22, 8080]
            "#,
        )
        .unwrap();

        let non_existent_base = test_dir.join("fwbull.toml");
        let loaded = FwConfig::load(Some(&non_existent_base), Some(&conf_d)).unwrap();

        assert!(!loaded.general.testing_mode);
        assert!(loaded.ports.tcp_in.contains(&PortRange::single(22)));
        assert!(loaded.ports.tcp_in.contains(&PortRange::single(8080)));
        assert_eq!(loaded.loaded_files.len(), 2);
        assert!(!loaded.lfd.enabled); // Opt-in: not declared, so disabled!
        assert!(!loaded.portscan.enabled);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_conf_d_configured_in_general_section() {
        let test_dir = std::env::temp_dir().join(format!(
            "fwbull_conf_d_in_general_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let custom_conf_d = test_dir.join("custom_rules.d");
        fs::create_dir_all(&custom_conf_d).unwrap();

        let base_file = test_dir.join("fwbull.toml");
        fs::write(
            &base_file,
            format!(
                r#"
                [general]
                testing_mode = false
                conf_dir = "{}"
                [ports]
                tcp_in = [22]
                "#,
                custom_conf_d.display()
            ),
        )
        .unwrap();

        fs::write(
            custom_conf_d.join("50-extra.toml"),
            r#"
            [ports]
            tcp_in = [8443]
            "#,
        )
        .unwrap();

        // No cli conf_dir passed, should pick up from [general].conf_dir
        let loaded = FwConfig::load(Some(&base_file), None).unwrap();

        assert!(!loaded.general.testing_mode);
        assert!(loaded.ports.tcp_in.contains(&PortRange::single(22)));
        assert!(loaded.ports.tcp_in.contains(&PortRange::single(8443)));
        assert_eq!(loaded.loaded_files.len(), 2);
        assert_eq!(loaded.conf_d_dir, Some(custom_conf_d.clone()));

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_reports_config_parsing() {
        let toml_str = r#"
        [reports]
        enabled = true
        delivery = "smtp"
        sendmail_path = "/usr/bin/sendmail"

        [reports.smtp]
        host = "mail.example.com"
        port = 465
        encryption = "tls"
        username = "admin"
        password = "secret_password"
        from = "fwbull <noreply@example.com>"
        timeout_secs = 20

        [reports.daily]
        enabled = true
        time = "07:30"
        recipients = [
            { name = "NOC Lead", email = "noc@example.com" },
            { email = "ops@example.com" }
        ]

        [reports.weekly]
        enabled = true
        recipients = [
            { name = "SecTeam", email = "sec@example.com" }
        ]

        [reports.semi-annual]
        enabled = true
        recipients = [
            { name = "Audit", email = "audit@example.com" }
        ]
        "#;

        let cfg = FwConfig::from_str(toml_str).unwrap();
        assert!(cfg.reports.enabled);
        assert_eq!(cfg.reports.delivery, "smtp");
        assert_eq!(cfg.reports.sendmail_path, "/usr/bin/sendmail");

        assert_eq!(cfg.reports.smtp.host, "mail.example.com");
        assert_eq!(cfg.reports.smtp.port, 465);
        assert_eq!(cfg.reports.smtp.encryption, "tls");
        assert_eq!(cfg.reports.smtp.username, "admin");
        assert_eq!(cfg.reports.smtp.password, "secret_password");
        assert_eq!(cfg.reports.smtp.resolved_password(), "secret_password");
        assert_eq!(cfg.reports.smtp.from, "fwbull <noreply@example.com>");
        assert_eq!(cfg.reports.smtp.timeout_secs, 20);

        assert!(cfg.reports.daily.enabled);
        assert_eq!(cfg.reports.daily.time.as_deref(), Some("07:30"));
        assert_eq!(cfg.reports.daily.recipients.len(), 2);
        assert_eq!(cfg.reports.daily.recipients[0].name, "NOC Lead");
        assert_eq!(cfg.reports.daily.recipients[0].email, "noc@example.com");
        assert_eq!(cfg.reports.daily.recipients[1].name, "");
        assert_eq!(cfg.reports.daily.recipients[1].email, "ops@example.com");

        assert!(cfg.reports.weekly.enabled);
        assert_eq!(cfg.reports.weekly.recipients.len(), 1);

        assert!(cfg.reports.semiannual.enabled);
        assert_eq!(cfg.reports.semiannual.recipients[0].email, "audit@example.com");

        assert!(!cfg.reports.monthly.enabled);
        assert!(!cfg.reports.annual.enabled);

        // Schedule lookup
        assert!(cfg.reports.get_schedule("daily").unwrap().enabled);
        assert!(cfg.reports.get_schedule("semi_annual").unwrap().enabled);
        assert!(cfg.reports.get_schedule("semiannual").unwrap().enabled);
        assert!(!cfg.reports.get_schedule("monthly").unwrap().enabled);
        assert!(cfg.reports.get_schedule("invalid").is_none());
    }

    #[test]
    fn test_reports_password_env_resolution() {
        std::env::set_var("TEST_SMTP_PASS", "super_secret_env_value");
        let mut smtp = SmtpConfig {
            password: "env:TEST_SMTP_PASS".to_string(),
            ..Default::default()
        };
        assert_eq!(smtp.resolved_password(), "super_secret_env_value");

        smtp.password = "literal_password".to_string();
        assert_eq!(smtp.resolved_password(), "literal_password");

        smtp.password = "env:NON_EXISTENT_VAR_12345".to_string();
        assert_eq!(smtp.resolved_password(), "");
        std::env::remove_var("TEST_SMTP_PASS");
    }
}
