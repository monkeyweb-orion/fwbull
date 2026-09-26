/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::firewall::backend::FirewallBackend;
use anyhow::{Context, Result};
use ipnet::IpNet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetKind {
    Allow,
    Deny,
    TempDeny,
}

impl SetKind {
    pub fn set_name(&self, is_ipv6: bool) -> &'static str {
        match (self, is_ipv6) {
            (SetKind::Allow, false) => "allow_ipv4",
            (SetKind::Allow, true) => "allow_ipv6",
            (SetKind::Deny, false) => "deny_ipv4",
            (SetKind::Deny, true) => "deny_ipv6",
            (SetKind::TempDeny, false) => "temp_deny_ipv4",
            (SetKind::TempDeny, true) => "temp_deny_ipv6",
        }
    }
}

pub struct IpSetManager;

impl IpSetManager {
    /// Add an IP or CIDR to the active nftables set and optionally persist to file
    pub async fn add_ip<B: FirewallBackend>(
        backend: &B,
        table_name: &str,
        ip_str: &str,
        kind: SetKind,
        timeout_secs: Option<u64>,
        comment: Option<&str>,
        persist_file: Option<&Path>,
    ) -> Result<()> {
        let ipnet = IpNet::from_str(ip_str)
            .or_else(|_| {
                // If provided without CIDR, default to /32 (IPv4) or /128 (IPv6)
                if ip_str.contains(':') {
                    IpNet::from_str(&format!("{}/128", ip_str))
                } else {
                    IpNet::from_str(&format!("{}/32", ip_str))
                }
            })
            .with_context(|| format!("Invalid IP address or CIDR format: {}", ip_str))?;

        let is_ipv6 = matches!(ipnet, IpNet::V6(_));
        let set_name = kind.set_name(is_ipv6);

        // Add to active nftables set
        backend
            .add_set_element(
                "inet",
                table_name,
                set_name,
                &ipnet.to_string(),
                timeout_secs,
                comment,
            )
            .await
            .with_context(|| format!("Failed to add {} to nftables set {}", ipnet, set_name))?;

        // Persist to file if requested and not temporary
        if let Some(file_path) = persist_file {
            if kind != SetKind::TempDeny {
                Self::append_to_file(file_path, &ipnet.to_string(), comment)?;
            }
        }

        Ok(())
    }

    /// Remove an IP or CIDR from the active nftables set and optionally clean up from file
    pub async fn remove_ip<B: FirewallBackend>(
        backend: &B,
        table_name: &str,
        ip_str: &str,
        kind: SetKind,
        persist_file: Option<&Path>,
    ) -> Result<()> {
        let ipnet = IpNet::from_str(ip_str)
            .or_else(|_| {
                if ip_str.contains(':') {
                    IpNet::from_str(&format!("{}/128", ip_str))
                } else {
                    IpNet::from_str(&format!("{}/32", ip_str))
                }
            })
            .with_context(|| format!("Invalid IP address or CIDR format: {}", ip_str))?;

        let is_ipv6 = matches!(ipnet, IpNet::V6(_));
        let set_name = kind.set_name(is_ipv6);

        backend
            .delete_set_element("inet", table_name, set_name, &ipnet.to_string())
            .await
            .with_context(|| {
                format!("Failed to remove {} from nftables set {}", ipnet, set_name)
            })?;

        if let Some(file_path) = persist_file {
            Self::remove_from_file(file_path, &ipnet.to_string())?;
        }

        Ok(())
    }

    /// Add a port-specific ban for an IP on a specific port (TCP or UDP)
    pub async fn add_port_ban<B: FirewallBackend>(
        backend: &B,
        table_name: &str,
        ip: std::net::IpAddr,
        port: u16,
        is_udp: bool,
        timeout_secs: Option<u64>,
        comment: Option<&str>,
    ) -> Result<()> {
        let is_ipv6 = ip.is_ipv6();
        let set_name = match (is_ipv6, is_udp) {
            (false, false) => "port_ban_tcp_v4",
            (false, true) => "port_ban_udp_v4",
            (true, false) => "port_ban_tcp_v6",
            (true, true) => "port_ban_udp_v6",
        };
        let element = format!("{} . {}", ip, port);
        backend
            .add_set_element(
                "inet",
                table_name,
                set_name,
                &element,
                timeout_secs,
                comment,
            )
            .await
            .with_context(|| {
                format!("Failed to add {}:{} to nftables set {}", ip, port, set_name)
            })?;
        Ok(())
    }

    /// Remove a port-specific ban for an IP on a specific port
    pub async fn remove_port_ban<B: FirewallBackend>(
        backend: &B,
        table_name: &str,
        ip: std::net::IpAddr,
        port: u16,
        is_udp: bool,
    ) -> Result<()> {
        let is_ipv6 = ip.is_ipv6();
        let set_name = match (is_ipv6, is_udp) {
            (false, false) => "port_ban_tcp_v4",
            (false, true) => "port_ban_udp_v4",
            (true, false) => "port_ban_tcp_v6",
            (true, true) => "port_ban_udp_v6",
        };
        let element = format!("{} . {}", ip, port);
        backend
            .delete_set_element("inet", table_name, set_name, &element)
            .await
            .with_context(|| {
                format!(
                    "Failed to remove {}:{} from nftables set {}",
                    ip, port, set_name
                )
            })?;
        Ok(())
    }

    fn append_to_file(path: &Path, ip_str: &str, comment: Option<&str>) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("Failed to open list file {:?}", path))?;

        if let Some(c) = comment {
            let clean = crate::firewall::backend::sanitize_nft_comment(c);
            if !clean.is_empty() {
                writeln!(file, "{} # {}", ip_str, clean)?;
            } else {
                writeln!(file, "{}", ip_str)?;
            }
        } else {
            writeln!(file, "{}", ip_str)?;
        }
        Ok(())
    }

    fn remove_from_file(path: &Path, ip_str: &str) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }

        let content = fs::read_to_string(path)?;
        let lines: Vec<&str> = content
            .lines()
            .filter(|line| {
                let entry = line.split('#').next().unwrap_or("").trim();
                entry != ip_str
            })
            .collect();

        fs::write(
            path,
            lines.join("\n") + if lines.is_empty() { "" } else { "\n" },
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::backend::CommandOutput;
    use async_trait::async_trait;
    use std::sync::Mutex;

    struct MockBackend {
        pub added: Mutex<Vec<(String, String, Option<u64>)>>,
        pub deleted: Mutex<Vec<(String, String)>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                added: Mutex::new(Vec::new()),
                deleted: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl FirewallBackend for MockBackend {
        async fn apply_ruleset(&self, _ruleset: &str) -> Result<CommandOutput> {
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn delete_table(&self, _family: &str, _table: &str) -> Result<CommandOutput> {
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn table_exists(&self, _family: &str, _table: &str) -> Result<bool> {
            Ok(true)
        }
        async fn add_set_element(
            &self,
            _family: &str,
            _table_name: &str,
            set_name: &str,
            element: &str,
            timeout_secs: Option<u64>,
            _comment: Option<&str>,
        ) -> Result<CommandOutput> {
            self.added.lock().unwrap().push((
                set_name.to_string(),
                element.to_string(),
                timeout_secs,
            ));
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn delete_set_element(
            &self,
            _family: &str,
            _table_name: &str,
            set_name: &str,
            element: &str,
        ) -> Result<CommandOutput> {
            self.deleted
                .lock()
                .unwrap()
                .push((set_name.to_string(), element.to_string()));
            Ok(CommandOutput {
                success: true,
                stdout: "".into(),
                stderr: "".into(),
                status_code: Some(0),
            })
        }
        async fn list_set(&self, _f: &str, _t: &str, _s: &str) -> Result<Vec<String>> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn test_add_and_remove_ip() {
        let mock = MockBackend::new();
        IpSetManager::add_ip(
            &mock,
            "fwbull",
            "192.168.1.100",
            SetKind::Deny,
            None,
            Some("bad actor"),
            None,
        )
        .await
        .unwrap();

        {
            let added = mock.added.lock().unwrap();
            assert_eq!(added.len(), 1);
            assert_eq!(added[0].0, "deny_ipv4");
            assert_eq!(added[0].1, "192.168.1.100/32");
            assert_eq!(added[0].2, None);
        }

        IpSetManager::remove_ip(&mock, "fwbull", "192.168.1.100/32", SetKind::Deny, None)
            .await
            .unwrap();

        let deleted = mock.deleted.lock().unwrap();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].0, "deny_ipv4");
        assert_eq!(deleted[0].1, "192.168.1.100/32");
    }

    #[tokio::test]
    async fn test_temp_deny_timeout() {
        let mock = MockBackend::new();
        IpSetManager::add_ip(
            &mock,
            "fwbull",
            "203.0.113.5",
            SetKind::TempDeny,
            Some(300),
            Some("brute force"),
            None,
        )
        .await
        .unwrap();

        let added = mock.added.lock().unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].0, "temp_deny_ipv4");
        assert_eq!(added[0].1, "203.0.113.5/32");
        assert_eq!(added[0].2, Some(300));
    }

    #[tokio::test]
    async fn test_port_ban() {
        let mock = MockBackend::new();
        let ip: std::net::IpAddr = "198.51.100.44".parse().unwrap();
        IpSetManager::add_port_ban(
            &mock,
            "fwbull",
            ip,
            22,
            false,
            Some(1800),
            Some("ssh brute"),
        )
        .await
        .unwrap();

        {
            let added = mock.added.lock().unwrap();
            assert_eq!(added.len(), 1);
            assert_eq!(added[0].0, "port_ban_tcp_v4");
            assert_eq!(added[0].1, "198.51.100.44 . 22");
            assert_eq!(added[0].2, Some(1800));
        }

        IpSetManager::remove_port_ban(&mock, "fwbull", ip, 22, false)
            .await
            .unwrap();

        let deleted = mock.deleted.lock().unwrap();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].0, "port_ban_tcp_v4");
        assert_eq!(deleted[0].1, "198.51.100.44 . 22");
    }
}
