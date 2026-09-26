/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningSocket {
    pub proto: SocketProto,
    pub ip: IpAddr,
    pub port: u16,
    pub inode: u64,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub container_info: Option<String>,
}

impl ListeningSocket {
    pub fn is_loopback(&self) -> bool {
        self.ip.is_loopback()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerPortMapping {
    pub port: u16,
    pub proto: String,
    pub container_name: String,
    pub image: String,
}

pub struct DockerInspector;

impl DockerInspector {
    pub fn get_container_port_mappings() -> Vec<ContainerPortMapping> {
        Self::get_container_port_mappings_from_socket("/var/run/docker.sock")
    }

    pub fn get_container_port_mappings_from_socket(socket_path: &str) -> Vec<ContainerPortMapping> {
        if !std::path::Path::new(socket_path).exists() {
            return Vec::new();
        }

        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let mut stream = match UnixStream::connect(socket_path) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

        let request = "GET /containers/json HTTP/1.0\r\nHost: localhost\r\n\r\n";
        if stream.write_all(request.as_bytes()).is_err() {
            return Vec::new();
        }

        let mut response = String::new();
        if stream.read_to_string(&mut response).is_err() {
            return Vec::new();
        }

        let body = match response.split_once("\r\n\r\n") {
            Some((_, b)) => b,
            None => &response,
        };

        Self::parse_docker_containers_json(body)
    }

    pub fn parse_docker_containers_json(json_str: &str) -> Vec<ContainerPortMapping> {
        let mut mappings = Vec::new();
        if let Ok(containers) = serde_json::from_str::<serde_json::Value>(json_str) {
            if let Some(arr) = containers.as_array() {
                for c in arr {
                    let image = c
                        .get("Image")
                        .and_then(|i| i.as_str())
                        .unwrap_or("")
                        .to_string();
                    let name = c
                        .get("Names")
                        .and_then(|n| n.as_array())
                        .and_then(|names| names.first())
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .trim_start_matches('/')
                        .to_string();

                    if let Some(ports) = c.get("Ports").and_then(|p| p.as_array()) {
                        for p in ports {
                            if let Some(public_port) =
                                p.get("PublicPort").and_then(|pp| pp.as_u64())
                            {
                                let proto = p
                                    .get("Type")
                                    .and_then(|t| t.as_str())
                                    .unwrap_or("tcp")
                                    .to_string();
                                mappings.push(ContainerPortMapping {
                                    port: public_port as u16,
                                    proto,
                                    container_name: name.clone(),
                                    image: image.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }
        mappings
    }
}

pub struct ProcNetCollector;

impl ProcNetCollector {
    /// Collect all listening TCP and active UDP sockets from Linux /proc/net
    pub fn collect_listening_sockets() -> Vec<ListeningSocket> {
        let inode_map = Self::build_inode_to_pid_map();
        let mut sockets = Vec::new();

        // 1. TCP IPv4
        Self::parse_proc_file(
            "/proc/net/tcp",
            SocketProto::Tcp,
            false,
            &inode_map,
            &mut sockets,
        );
        // 2. TCP IPv6
        Self::parse_proc_file(
            "/proc/net/tcp6",
            SocketProto::Tcp,
            true,
            &inode_map,
            &mut sockets,
        );
        // 3. UDP IPv4
        Self::parse_proc_file(
            "/proc/net/udp",
            SocketProto::Udp,
            false,
            &inode_map,
            &mut sockets,
        );
        // 4. UDP IPv6
        Self::parse_proc_file(
            "/proc/net/udp6",
            SocketProto::Udp,
            true,
            &inode_map,
            &mut sockets,
        );

        // Sort by protocol then port
        sockets.sort_by(|a, b| {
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

        // Deduplicate in case IPv4/IPv6 both report
        sockets.dedup_by(|a, b| a.proto == b.proto && a.port == b.port && a.ip == b.ip);

        // Enrich with Docker container metadata if available
        let container_mappings = DockerInspector::get_container_port_mappings();
        for sock in &mut sockets {
            if let Some(mapping) = container_mappings.iter().find(|m| m.port == sock.port) {
                sock.container_info =
                    Some(format!("{} ({})", mapping.container_name, mapping.image));
            }
        }

        sockets
    }

    fn parse_proc_file(
        path: &str,
        proto: SocketProto,
        is_ipv6: bool,
        inode_map: &HashMap<u64, (u32, String)>,
        out: &mut Vec<ListeningSocket>,
    ) {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => return,
        };

        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }

            // In TCP, state 0A is TCP_LISTEN. In UDP, state 07 is typical.
            let state_str = fields[3];
            if proto == SocketProto::Tcp && state_str != "0A" {
                continue;
            }

            let local_address_field = fields[1];
            if let Some((ip, port)) = Self::parse_local_address(local_address_field, is_ipv6) {
                let inode: u64 = fields[9].parse().unwrap_or(0);
                let (pid, process_name) = match inode_map.get(&inode) {
                    Some((p, name)) => (Some(*p), Some(name.clone())),
                    None => (None, None),
                };

                out.push(ListeningSocket {
                    proto: proto.clone(),
                    ip,
                    port,
                    inode,
                    pid,
                    process_name,
                    container_info: None,
                });
            }
        }
    }

    pub fn parse_local_address(s: &str, is_ipv6: bool) -> Option<(IpAddr, u16)> {
        let (ip_hex, port_hex) = s.split_once(':')?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;

        if is_ipv6 {
            if ip_hex.len() != 32 {
                return None;
            }
            // IPv6 addresses in procfs are stored as four 32-bit words in host endian
            let mut octets = [0u8; 16];
            for i in 0..4 {
                let word_hex = &ip_hex[i * 8..(i + 1) * 8];
                let word = u32::from_str_radix(word_hex, 16).ok()?;
                let bytes = word.to_ne_bytes();
                octets[i * 4..(i + 1) * 4].copy_from_slice(&bytes);
            }
            Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
        } else {
            let ip_num = u32::from_str_radix(ip_hex, 16).ok()?;
            // Linux kernel writes IPv4 in network byte order hex (little endian memory format)
            Some((IpAddr::V4(Ipv4Addr::from(ip_num.to_be())), port))
        }
    }

    fn build_inode_to_pid_map() -> HashMap<u64, (u32, String)> {
        let mut map = HashMap::new();
        let proc_dir = match fs::read_dir("/proc") {
            Ok(d) => d,
            Err(_) => return map,
        };

        for entry in proc_dir.flatten() {
            let file_name = entry.file_name();
            let pid_str = file_name.to_string_lossy();
            if let Ok(pid) = pid_str.parse::<u32>() {
                let fd_dir = entry.path().join("fd");
                if let Ok(fd_entries) = fs::read_dir(fd_dir) {
                    let mut process_name = None;
                    for fd_entry in fd_entries.flatten() {
                        if let Ok(link) = fs::read_link(fd_entry.path()) {
                            let link_str = link.to_string_lossy();
                            if link_str.starts_with("socket:[") && link_str.ends_with(']') {
                                let inode_str = &link_str[8..link_str.len() - 1];
                                if let Ok(inode) = inode_str.parse::<u64>() {
                                    let name = process_name.get_or_insert_with(|| {
                                        let comm_path = format!("/proc/{}/comm", pid);
                                        fs::read_to_string(&comm_path)
                                            .map(|s| s.trim().to_string())
                                            .unwrap_or_else(|_| "unknown".to_string())
                                    });
                                    map.insert(inode, (pid, name.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }

        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv4_local_address() {
        // 00000000:0016 -> 0.0.0.0:22
        let (ip, port) = ProcNetCollector::parse_local_address("00000000:0016", false).unwrap();
        assert_eq!(port, 22);
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)));

        // 0100007F:0050 -> 127.0.0.1:80
        let (ip2, port2) = ProcNetCollector::parse_local_address("0100007F:0050", false).unwrap();
        assert_eq!(port2, 80);
        assert_eq!(ip2, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn test_docker_containers_json_parsing() {
        let json_str = r#"[
            {
                "Id": "abc123456789",
                "Names": ["/web-frontend"],
                "Image": "nginx:alpine",
                "Ports": [
                    { "IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp" }
                ]
            },
            {
                "Id": "def987654321",
                "Names": ["/db-cluster"],
                "Image": "postgres:15-alpine",
                "Ports": [
                    { "IP": "0.0.0.0", "PrivatePort": 5432, "PublicPort": 5432, "Type": "tcp" }
                ]
            }
        ]"#;

        let mappings = DockerInspector::parse_docker_containers_json(json_str);
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].port, 8080);
        assert_eq!(mappings[0].container_name, "web-frontend");
        assert_eq!(mappings[0].image, "nginx:alpine");

        assert_eq!(mappings[1].port, 5432);
        assert_eq!(mappings[1].container_name, "db-cluster");
        assert_eq!(mappings[1].image, "postgres:15-alpine");
    }
}
