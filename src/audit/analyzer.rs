/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::proc::{ListeningSocket, SocketProto};
use crate::config::{FwConfig, PortRange};
use std::collections::HashSet;

/**
 * Enum to represent the audit status.
 */
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditStatus {
    /// Port is explicitly allowed in firewall configuration
    Allowed,
    /// Service is listening on public interface (0.0.0.0 or public IP) but blocked by firewall
    Blocked,
    /// Service is listening only on loopback (127.0.0.1 / ::1), secure by default
    LocalOnly,
    /// Port is opened in firewall configuration, but no local service is listening on it
    UnusedAllow,
}

/**
 * Struct to represent an audit item.
 */
#[derive(Debug, Clone)]
pub struct AuditItem {
    pub proto: SocketProto,
    pub port: u16,
    pub bind_ip: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub container_info: Option<String>,
    pub status: AuditStatus,
    pub note: String,
}

/**
 * Struct to analyze the audit items.
 */
pub struct AuditAnalyzer;

/**
 * Analyze the audit items and return a vector of AuditItem.
 */
impl AuditAnalyzer {
    pub fn analyze(sockets: &[ListeningSocket], config: &FwConfig) -> Vec<AuditItem> {
        let mut items = Vec::new();
        let mut active_tcp_ports = HashSet::new();
        let mut active_udp_ports = HashSet::new();

        for sock in sockets {
            let is_loopback = sock.is_loopback();
            let is_allowed = match sock.proto {
                SocketProto::Tcp => {
                    active_tcp_ports.insert(sock.port);
                    Self::is_port_in_list(sock.port, &config.ports.tcp_in)
                        || (config.messenger.enabled && sock.port == config.messenger.port)
                        || (config.portknocking.enabled
                            && config.portknocking.services.iter().any(|s| {
                                (s.protocol.to_lowercase() == "tcp"
                                    || s.protocol.to_lowercase() == "any")
                                    && s.sequence.contains(&sock.port)
                            }))
                }
                SocketProto::Udp => {
                    active_udp_ports.insert(sock.port);
                    Self::is_port_in_list(sock.port, &config.ports.udp_in)
                        || (config.cluster.enabled
                            && config
                                .cluster
                                .bind_addr
                                .parse::<std::net::SocketAddr>()
                                .map(|a| a.port() == sock.port)
                                .unwrap_or(false))
                        || (config.portknocking.enabled
                            && config.portknocking.services.iter().any(|s| {
                                (s.protocol.to_lowercase() == "udp"
                                    || s.protocol.to_lowercase() == "any")
                                    && s.sequence.contains(&sock.port)
                            }))
                }
            };

            let (status, note) = if is_allowed {
                (
                    AuditStatus::Allowed,
                    "Covered by firewall rule (Accessible)".to_string(),
                )
            } else if is_loopback {
                (
                    AuditStatus::LocalOnly,
                    "Safe (Listening on loopback only)".to_string(),
                )
            } else {
                (
                    AuditStatus::Blocked,
                    "⚠️  Service listening on public interface but port is CLOSED in firewall!"
                        .to_string(),
                )
            };

            items.push(AuditItem {
                proto: sock.proto.clone(),
                port: sock.port,
                bind_ip: sock.ip.to_string(),
                pid: sock.pid,
                process_name: sock.process_name.clone(),
                container_info: sock.container_info.clone(),
                status,
                note,
            });
        }

        // Check for UNUSED_ALLOW ports (configured in firewall but no process listening)
        for range in &config.ports.tcp_in {
            if range.is_single() {
                let port = range.start();
                if !active_tcp_ports.contains(&port) {
                    items.push(AuditItem {
                        proto: SocketProto::Tcp,
                        port,
                        bind_ip: "-".to_string(),
                        pid: None,
                        process_name: None,
                        container_info: None,
                        status: AuditStatus::UnusedAllow,
                        note: "Port open in tcp_in, but no active service is listening".to_string(),
                    });
                }
            }
        }

        for range in &config.ports.udp_in {
            if range.is_single() {
                let port = range.start();
                if !active_udp_ports.contains(&port) {
                    items.push(AuditItem {
                        proto: SocketProto::Udp,
                        port,
                        bind_ip: "-".to_string(),
                        pid: None,
                        process_name: None,
                        container_info: None,
                        status: AuditStatus::UnusedAllow,
                        note: "Port open in udp_in, but no active service is listening".to_string(),
                    });
                }
            }
        }

        // Sort items by protocol then port
        items.sort_by(|a, b| {
            let p_order = match (&a.proto, &b.proto) {
                (SocketProto::Tcp, SocketProto::Udp) => std::cmp::Ordering::Less,
                (SocketProto::Udp, SocketProto::Tcp) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            };
            if p_order == std::cmp::Ordering::Equal {
                a.port.cmp(&b.port)
            } else {
                p_order
            }
        });

        items
    }

    fn is_port_in_list(port: u16, port_ranges: &[PortRange]) -> bool {
        port_ranges.iter().any(|range| {
            if range.is_single() {
                range.start() == port
            } else {
                range.start() <= port && range.end() >= port
            }
        })
    }

    /// Render formatted report for terminal output
    pub fn render_report(items: &[AuditItem]) -> String {
        let mut out = String::new();
        out.push_str("========================================================================================================================\n");
        out.push_str("                                         fwbull Port & Process Audit Report                                             \n");
        out.push_str("========================================================================================================================\n");
        out.push_str(&format!(
            "{:<6} {:<7} {:<18} {:<8} {:<32} {:<16} {}\n",
            "PROTO",
            "PORT",
            "BIND IP",
            "PID",
            "PROCESS / CONTAINER",
            "FIREWALL STATUS",
            "DIAGNOSIS"
        ));
        out.push_str("------------------------------------------------------------------------------------------------------------------------\n");

        let mut allowed_count = 0;
        let mut blocked_count = 0;
        let mut local_count = 0;
        let mut unused_count = 0;

        for item in items {
            let proto_str = match item.proto {
                SocketProto::Tcp => "TCP",
                SocketProto::Udp => "UDP",
            };
            let pid_str = item
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string());
            let proc_str = match (&item.process_name, &item.container_info) {
                (Some(p), Some(c)) => format!("{} -> {}", p, c),
                (Some(p), None) => p.clone(),
                (None, Some(c)) => format!("Container: {}", c),
                (None, None) => "-".to_string(),
            };

            let status_str = match item.status {
                AuditStatus::Allowed => {
                    allowed_count += 1;
                    "ALLOWED (Open)"
                }
                AuditStatus::Blocked => {
                    blocked_count += 1;
                    "BLOCKED (Closed)"
                }
                AuditStatus::LocalOnly => {
                    local_count += 1;
                    "LOCAL ONLY"
                }
                AuditStatus::UnusedAllow => {
                    unused_count += 1;
                    "UNUSED ALLOW"
                }
            };

            out.push_str(&format!(
                "{:<6} {:<7} {:<18} {:<8} {:<32} {:<16} {}\n",
                proto_str, item.port, item.bind_ip, pid_str, proc_str, status_str, item.note
            ));
        }

        out.push_str("========================================================================================================================\n");
        out.push_str(&format!(
            "Summary: {} allowed active, {} blocked exposed, {} local-only, {} open but unused.\n",
            allowed_count, blocked_count, local_count, unused_count
        ));

        if blocked_count > 0 {
            out.push_str("💡 Tip: If any BLOCKED services should be accessible externally, add their ports to tcp_in / udp_in in /etc/fwbull/fwbull.toml.\n");
        }
        if unused_count > 0 {
            out.push_str("💡 Tip: Consider removing UNUSED ALLOW ports from your config to minimize unnecessary attack surface.\n");
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_audit_analyzer_classification() {
        let config = FwConfig::default(); // tcp_in: [22, 80, 443]

        let sockets = vec![
            ListeningSocket {
                proto: SocketProto::Tcp,
                ip: std::net::IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                port: 22,
                inode: 100,
                pid: Some(123),
                process_name: Some("sshd".to_string()),
                container_info: None,
            },
            ListeningSocket {
                proto: SocketProto::Tcp,
                ip: std::net::IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                port: 8080,
                inode: 101,
                pid: Some(456),
                process_name: Some("docker-proxy".to_string()),
                container_info: Some("web-app (nginx:alpine)".to_string()),
            },
            ListeningSocket {
                proto: SocketProto::Tcp,
                ip: std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                port: 3306,
                inode: 102,
                pid: Some(789),
                process_name: Some("mysqld".to_string()),
                container_info: None,
            },
        ];

        let results = AuditAnalyzer::analyze(&sockets, &config);

        let ssh_item = results.iter().find(|i| i.port == 22).unwrap();
        assert_eq!(ssh_item.status, AuditStatus::Allowed);

        let node_item = results.iter().find(|i| i.port == 8080).unwrap();
        assert_eq!(node_item.status, AuditStatus::Blocked);
        assert_eq!(
            node_item.container_info.as_deref(),
            Some("web-app (nginx:alpine)")
        );

        let mysql_item = results.iter().find(|i| i.port == 3306).unwrap();
        assert_eq!(mysql_item.status, AuditStatus::LocalOnly);

        let report = AuditAnalyzer::render_report(&results);
        assert!(report.contains("docker-proxy -> web-app (nginx:alpine)"));
    }
}
