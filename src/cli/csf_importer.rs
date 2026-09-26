/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::port::PortRange;
use crate::config::FwConfig;
use ipnet::IpNet;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Default)]
pub struct CsfImportResult {
    pub config: FwConfig,
    pub denied_ips: Vec<(IpNet, Option<String>)>,
    pub allowed_ips: Vec<(IpNet, Option<String>)>,
    pub ignored_ips: Vec<(IpNet, Option<String>)>,
    pub migrated_directives: Vec<(String, String)>,
    pub ignored_directives: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

impl CsfImportResult {
    /// Format a human-readable summary of the migration process.
    pub fn generate_summary(&self) -> String {
        let mut out = String::new();
        out.push_str("====================================================\n");
        out.push_str("           CSF -> fwbull Migration Summary          \n");
        out.push_str("====================================================\n\n");

        out.push_str(&format!(
            "✓ Migrated Directives : {}\n",
            self.migrated_directives.len()
        ));
        out.push_str(&format!(
            "⊘ Ignored/Unsupported : {}\n",
            self.ignored_directives.len()
        ));
        out.push_str(&format!(
            "✦ Denied IPs Migrated : {}\n",
            self.denied_ips.len()
        ));
        out.push_str(&format!(
            "✦ Allowed IPs Migrated: {}\n",
            self.allowed_ips.len()
        ));
        out.push_str(&format!(
            "✦ Ignored IPs Migrated: {}\n\n",
            self.ignored_ips.len()
        ));

        out.push_str("--- Ports Configured ---\n");
        out.push_str(&format!("  TCP IN : {:?}\n", self.config.ports.tcp_in));
        out.push_str(&format!("  TCP OUT: {:?}\n", self.config.ports.tcp_out));
        out.push_str(&format!("  UDP IN : {:?}\n", self.config.ports.udp_in));
        out.push_str(&format!("  UDP OUT: {:?}\n", self.config.ports.udp_out));
        out.push_str(&format!("  ICMP IN: {}\n", self.config.ports.icmp_in));
        out.push_str(&format!("  ICMP OUT: {}\n\n", self.config.ports.icmp_out));

        out.push_str("--- LFD & DoS Settings ---\n");
        out.push_str(&format!(
            "  LFD Enabled       : {}\n",
            self.config.lfd.enabled
        ));
        out.push_str(&format!(
            "  Max Failures      : {}\n",
            self.config.lfd.max_failures
        ));
        out.push_str(&format!(
            "  Failure Window    : {}s\n",
            self.config.lfd.failure_window_secs
        ));
        out.push_str(&format!(
            "  Temp Ban Duration : {}s\n",
            self.config.lfd.temp_ban_secs
        ));
        out.push_str(&format!(
            "  Perm Block Enabled: {}\n",
            self.config.lfd.perm_block_enabled
        ));
        out.push_str(&format!(
            "  Perm Threshold    : {}\n",
            self.config.lfd.perm_block_count
        ));
        out.push_str(&format!(
            "  SYN Flood Enabled : {}\n",
            self.config.synflood.enabled
        ));

        if !self.warnings.is_empty() {
            out.push_str("\n--- Warnings & Notices ---\n");
            for w in &self.warnings {
                out.push_str(&format!("  ⚠ {}\n", w));
            }
        }

        out.push_str("====================================================\n");
        out
    }

    /// Save the generated fwbull.toml and IP lists to disk.
    pub fn save<P: AsRef<Path>>(&self, output_file: P) -> std::io::Result<()> {
        let out_path = output_file.as_ref();
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let toml_str = toml::to_string_pretty(&self.config)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        // If file already exists, create a backup
        if out_path.exists() {
            let backup_path = out_path.with_extension(format!(
                "toml.bak.{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            ));
            let _ = fs::copy(out_path, backup_path);
        }

        fs::write(out_path, toml_str)?;

        // Save deny, allow, and ignore files if lists exist and paths are defined
        let base_dir = out_path.parent().unwrap_or_else(|| Path::new("."));

        if !self.denied_ips.is_empty() {
            let deny_path = self
                .config
                .lists
                .deny_file
                .clone()
                .unwrap_or_else(|| base_dir.join("deny.ips"));
            write_ip_list(&deny_path, &self.denied_ips)?;
        }

        if !self.allowed_ips.is_empty() {
            let allow_path = self
                .config
                .lists
                .allow_file
                .clone()
                .unwrap_or_else(|| base_dir.join("allow.ips"));
            write_ip_list(&allow_path, &self.allowed_ips)?;
        }

        if !self.ignored_ips.is_empty() {
            let ignore_path = self
                .config
                .lists
                .ignore_file
                .clone()
                .unwrap_or_else(|| base_dir.join("ignore.ips"));
            write_ip_list(&ignore_path, &self.ignored_ips)?;
        }

        Ok(())
    }
}

fn write_ip_list(path: &Path, list: &[(IpNet, Option<String>)]) -> std::io::Result<()> {
    let mut content = String::new();
    for (ip, comment) in list {
        if let Some(c) = comment {
            content.push_str(&format!("{} # {}\n", ip, c));
        } else {
            content.push_str(&format!("{}\n", ip));
        }
    }
    fs::write(path, content)
}

pub struct CsfParser;

impl CsfParser {
    /// Parse a csf.conf string into key-value map.
    pub fn parse_conf_str(content: &str) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_uppercase();
                let mut val = v.trim();
                // Strip inline comment if outside quotes
                if let Some(quote_start) = val.find('"') {
                    if let Some(quote_end) = val[quote_start + 1..].find('"') {
                        val = &val[quote_start + 1..quote_start + 1 + quote_end];
                    }
                } else if let Some((clean_val, _)) = val.split_once('#') {
                    val = clean_val.trim();
                }
                map.insert(key, val.trim().to_string());
            }
        }
        map
    }

    /// Parse a CSF port string (e.g. "20,21,22,80,443,30000:35000").
    pub fn parse_ports(port_str: &str) -> (Vec<PortRange>, Vec<String>) {
        let mut ports = Vec::new();
        let mut warnings = Vec::new();

        for part in port_str.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            // Check for range with ':' or '_' or '-' or '..'
            if let Some((start_s, end_s)) = part
                .split_once(':')
                .or_else(|| part.split_once('_'))
                .or_else(|| part.split_once(".."))
            {
                if let (Ok(s), Ok(e)) = (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
                {
                    match PortRange::range(s, e) {
                        Ok(range) => ports.push(range),
                        Err(e_err) => {
                            warnings.push(format!("Invalid port range '{}-{}': {}", s, e, e_err))
                        }
                    }
                } else {
                    warnings.push(format!("Could not parse port range '{}'", part));
                }
            } else if let Ok(p) = part.parse::<u16>() {
                ports.push(PortRange::single(p));
            } else {
                warnings.push(format!("Ignoring unparseable port token '{}'", part));
            }
        }
        (ports, warnings)
    }

    /// Parse IP list file (csf.deny, csf.allow, csf.ignore).
    pub fn parse_ip_list_str(content: &str) -> (Vec<(IpNet, Option<String>)>, Vec<String>) {
        let mut list = Vec::new();
        let mut warnings = Vec::new();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let (ip_part, comment_part) = match line.split_once('#') {
                Some((ip_str, comment_str)) => {
                    (ip_str.trim(), Some(comment_str.trim().to_string()))
                }
                None => (line.trim(), None),
            };

            // Also handle inline pipe comments if present (e.g. 1.2.3.4|do not touch)
            let (ip_clean, comment_clean) = if comment_part.is_none() {
                if let Some((ip_str, c)) = ip_part.split_once('|') {
                    (ip_str.trim(), Some(c.trim().to_string()))
                } else {
                    (ip_part, None)
                }
            } else {
                (ip_part, comment_part)
            };

            if let Ok(net) = IpNet::from_str(ip_clean) {
                list.push((net, comment_clean));
            } else if let Ok(addr) = ip_clean.parse::<std::net::IpAddr>() {
                list.push((IpNet::from(addr), comment_clean));
            } else {
                warnings.push(format!("Invalid IP or CIDR ignored: '{}'", ip_clean));
            }
        }

        (list, warnings)
    }

    /// Import CSF configuration from a csf.conf file path with optional associated lists.
    pub fn import_from_file<P: AsRef<Path>>(
        csf_conf_path: P,
        include_lists: bool,
    ) -> std::io::Result<CsfImportResult> {
        let conf_path = csf_conf_path.as_ref();
        let conf_content = fs::read_to_string(conf_path)?;
        let mut result = Self::import_from_str(&conf_content);

        if include_lists {
            let parent_dir = conf_path.parent().unwrap_or_else(|| Path::new("."));

            let deny_path = parent_dir.join("csf.deny");
            if deny_path.exists() {
                if let Ok(content) = fs::read_to_string(&deny_path) {
                    let (ips, warns) = Self::parse_ip_list_str(&content);
                    result.denied_ips = ips;
                    result.warnings.extend(warns);
                }
            }

            let allow_path = parent_dir.join("csf.allow");
            if allow_path.exists() {
                if let Ok(content) = fs::read_to_string(&allow_path) {
                    let (ips, warns) = Self::parse_ip_list_str(&content);
                    result.allowed_ips = ips;
                    result.warnings.extend(warns);
                }
            }

            let ignore_path = parent_dir.join("csf.ignore");
            if ignore_path.exists() {
                if let Ok(content) = fs::read_to_string(&ignore_path) {
                    let (ips, warns) = Self::parse_ip_list_str(&content);
                    result.ignored_ips = ips;
                    result.warnings.extend(warns);
                }
            }
        }

        Ok(result)
    }

    /// Import CSF configuration from string content.
    pub fn import_from_str(conf_content: &str) -> CsfImportResult {
        let raw_map = Self::parse_conf_str(conf_content);
        let mut config = FwConfig::default();
        let mut migrated = Vec::new();
        let mut ignored = Vec::new();
        let mut warnings = Vec::new();

        // 1. General Settings
        if let Some(val) = raw_map.get("TESTING") {
            config.general.testing_mode = val == "1";
            migrated.push(("TESTING".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("TESTING_INTERVAL") {
            if let Ok(mins) = val.parse::<u64>() {
                config.general.testing_timeout_secs = mins * 60;
                migrated.push(("TESTING_INTERVAL".to_string(), val.clone()));
            }
        }

        if let Some(val) = raw_map
            .get("DROP_LOGGING")
            .or_else(|| raw_map.get("DROP_NOLOG"))
        {
            config.general.log_dropped_packets = val == "1";
            migrated.push(("DROP_LOGGING".to_string(), val.clone()));
        }

        // 2. Ports
        if let Some(val) = raw_map.get("TCP_IN") {
            let (ports, warns) = Self::parse_ports(val);
            if !ports.is_empty() {
                config.ports.tcp_in = ports;
            }
            warnings.extend(warns);
            migrated.push(("TCP_IN".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("TCP_OUT") {
            let (ports, warns) = Self::parse_ports(val);
            if !ports.is_empty() {
                config.ports.tcp_out = ports;
            }
            warnings.extend(warns);
            migrated.push(("TCP_OUT".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("UDP_IN") {
            let (ports, warns) = Self::parse_ports(val);
            if !ports.is_empty() {
                config.ports.udp_in = ports;
            }
            warnings.extend(warns);
            migrated.push(("UDP_IN".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("UDP_OUT") {
            let (ports, warns) = Self::parse_ports(val);
            if !ports.is_empty() {
                config.ports.udp_out = ports;
            }
            warnings.extend(warns);
            migrated.push(("UDP_OUT".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("ICMP_IN") {
            config.ports.icmp_in = val == "1";
            migrated.push(("ICMP_IN".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("ICMP_OUT") {
            config.ports.icmp_out = val == "1";
            migrated.push(("ICMP_OUT".to_string(), val.clone()));
        }

        // 3. Network & Interfaces
        if let Some(val) = raw_map.get("IPV6") {
            config.network.enable_ipv6 = val == "1";
            migrated.push(("IPV6".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("ETH_DEVICE") {
            if !val.is_empty() {
                config.network.protected_interfaces =
                    val.split(',').map(|s| s.trim().to_string()).collect();
                migrated.push(("ETH_DEVICE".to_string(), val.clone()));
            }
        }

        // 4. LFD Settings
        if let Some(val) = raw_map.get("LF_DAEMON") {
            config.lfd.enabled = val == "1";
            migrated.push(("LF_DAEMON".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("LF_TRIGGER") {
            if let Ok(trig) = val.parse::<usize>() {
                if trig > 0 {
                    config.lfd.max_failures = trig;
                    migrated.push(("LF_TRIGGER".to_string(), val.clone()));
                }
            }
        }

        if let Some(val) = raw_map.get("LF_INTERVAL") {
            if let Ok(sec) = val.parse::<u64>() {
                if sec > 0 {
                    config.lfd.failure_window_secs = sec;
                    migrated.push(("LF_INTERVAL".to_string(), val.clone()));
                }
            }
        }

        if let Some(val) = raw_map.get("LF_TRIGGER_PERM") {
            if let Ok(perm) = val.parse::<usize>() {
                if perm > 0 {
                    config.lfd.perm_block_enabled = true;
                    config.lfd.perm_block_count = perm;
                } else {
                    config.lfd.perm_block_enabled = false;
                }
                migrated.push(("LF_TRIGGER_PERM".to_string(), val.clone()));
            }
        }

        if let Some(val) = raw_map.get("LF_SELECTIVE") {
            config.lfd.selective_ban = val == "1";
            migrated.push(("LF_SELECTIVE".to_string(), val.clone()));
        }

        // 5. SYN Flood Mitigation
        if let Some(val) = raw_map.get("SYNFLOOD") {
            config.synflood.enabled = val == "1";
            migrated.push(("SYNFLOOD".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("SYNFLOOD_RATE") {
            config.synflood.rate = val.clone();
            migrated.push(("SYNFLOOD_RATE".to_string(), val.clone()));
        }

        if let Some(val) = raw_map.get("SYNFLOOD_BURST") {
            if let Ok(burst) = val.parse::<u32>() {
                config.synflood.burst = burst;
                migrated.push(("SYNFLOOD_BURST".to_string(), val.clone()));
            }
        }

        // 6. Portflood
        if let Some(val) = raw_map.get("PORTFLOOD") {
            if !val.is_empty() {
                let mut p_vec = Vec::new();
                for item in val.split(',') {
                    let parts: Vec<&str> = item.split(';').map(|s| s.trim()).collect();
                    if !parts.is_empty() {
                        if let Ok(port) = parts[0].parse::<u16>() {
                            p_vec.push(PortRange::single(port));
                        }
                    }
                }
                if !p_vec.is_empty() {
                    config.portflood.enabled = true;
                    config.portflood.ports = p_vec;
                    migrated.push(("PORTFLOOD".to_string(), val.clone()));
                }
            }
        }

        // Categorize non-migrated keys
        let migrated_keys: std::collections::HashSet<&str> =
            migrated.iter().map(|(k, _)| k.as_str()).collect();

        for (k, v) in &raw_map {
            if !migrated_keys.contains(k.as_str()) {
                ignored.push((k.clone(), v.clone()));
            }
        }

        CsfImportResult {
            config,
            denied_ips: Vec::new(),
            allowed_ips: Vec::new(),
            ignored_ips: Vec::new(),
            migrated_directives: migrated,
            ignored_directives: ignored,
            warnings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ports() {
        let (ports, warns) = CsfParser::parse_ports("22,80,443,30000:35000,8080");
        assert!(warns.is_empty());
        assert_eq!(ports.len(), 5);
        assert_eq!(ports[0], PortRange::single(22));
        assert_eq!(ports[1], PortRange::single(80));
        assert_eq!(ports[2], PortRange::single(443));
        assert_eq!(ports[3], PortRange::range(30000, 35000).unwrap());
        assert_eq!(ports[4], PortRange::single(8080));
    }

    #[test]
    fn test_parse_ip_list() {
        let content = r#"
192.0.2.1 # Admin office
198.51.100.0/24 # Malicious subnet
203.0.113.5
# Comment line
invalid-ip
"#;
        let (ips, warns) = CsfParser::parse_ip_list_str(content);
        assert_eq!(ips.len(), 3);
        assert_eq!(ips[0].0, "192.0.2.1/32".parse::<IpNet>().unwrap());
        assert_eq!(ips[0].1, Some("Admin office".to_string()));
        assert_eq!(ips[1].0, "198.51.100.0/24".parse::<IpNet>().unwrap());
        assert_eq!(ips[2].0, "203.0.113.5/32".parse::<IpNet>().unwrap());
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains("invalid-ip"));
    }

    #[test]
    fn test_import_csf_conf_str() {
        let csf_sample = r#"
TESTING = "0"
TESTING_INTERVAL = "10"
TCP_IN = "22,80,443,8000:8080"
TCP_OUT = "53,80,443"
UDP_IN = "53"
UDP_OUT = "53,123"
ICMP_IN = "1"
ICMP_OUT = "0"
IPV6 = "1"
LF_TRIGGER = "6"
LF_INTERVAL = "600"
LF_TRIGGER_PERM = "4"
SYNFLOOD = "1"
SYNFLOOD_RATE = "150/s"
SYNFLOOD_BURST = "200"
UNKNOWN_PERL_DIRECTIVE = "foobar"
"#;
        let result = CsfParser::import_from_str(csf_sample);
        assert!(!result.config.general.testing_mode);
        assert_eq!(result.config.general.testing_timeout_secs, 600);
        assert_eq!(result.config.ports.tcp_in.len(), 4);
        assert!(result.config.ports.icmp_in);
        assert!(!result.config.ports.icmp_out);
        assert_eq!(result.config.lfd.max_failures, 6);
        assert_eq!(result.config.lfd.failure_window_secs, 600);
        assert_eq!(result.config.lfd.perm_block_count, 4);
        assert!(result.config.synflood.enabled);
        assert_eq!(result.config.synflood.rate, "150/s");
        assert_eq!(result.config.synflood.burst, 200);

        let summary = result.generate_summary();
        assert!(summary.contains("CSF -> fwbull Migration Summary"));
        assert!(summary.contains("TCP IN"));
    }

    #[test]
    fn test_import_from_file_and_save() {
        let temp_dir = std::env::temp_dir().join(format!(
            "fwbull_test_csf_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let csf_conf = temp_dir.join("csf.conf");
        let csf_deny = temp_dir.join("csf.deny");
        let csf_allow = temp_dir.join("csf.allow");

        std::fs::write(&csf_conf, "TCP_IN = \"22,80,443\"\nTCP_OUT = \"53,80,443\"\nICMP_IN = \"1\"\nLF_TRIGGER = \"5\"\n").unwrap();
        std::fs::write(&csf_deny, "198.51.100.1 # Bad bot\n").unwrap();
        std::fs::write(&csf_allow, "192.0.2.100 # Trusted admin\n").unwrap();

        let result = CsfParser::import_from_file(&csf_conf, true).expect("import succeeds");
        assert_eq!(result.config.ports.tcp_in.len(), 3);
        assert_eq!(result.denied_ips.len(), 1);
        assert_eq!(result.allowed_ips.len(), 1);

        let out_toml = temp_dir.join("out.toml");
        result.save(&out_toml).expect("save succeeds");
        assert!(out_toml.exists());
        let toml_read = std::fs::read_to_string(&out_toml).unwrap();
        assert!(toml_read.contains("tcp_in"));
        assert!(toml_read.contains("22"));
        assert!(toml_read.contains("80"));
        assert!(toml_read.contains("443"));

        let deny_file = temp_dir.join("deny.ips");
        assert!(deny_file.exists());
        let deny_read = std::fs::read_to_string(&deny_file).unwrap();
        assert!(deny_read.contains("198.51.100.1/32 # Bad bot"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
