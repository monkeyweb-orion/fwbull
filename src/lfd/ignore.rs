/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use ipnet::IpNet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

pub struct IgnoreList {
    subnets: Vec<IpNet>,
}

impl IgnoreList {
    pub fn new(configured: &[IpNet], file_path: Option<&Path>) -> Self {
        let mut subnets = configured.to_vec();

        if let Some(path) = file_path {
            if path.exists() {
                if let Ok(content) = fs::read_to_string(path) {
                    for line in content.lines() {
                        let trimmed = line.split('#').next().unwrap_or("").trim();
                        if !trimmed.is_empty() {
                            if let Ok(net) = IpNet::from_str(trimmed).or_else(|_| {
                                if trimmed.contains(':') {
                                    IpNet::from_str(&format!("{}/128", trimmed))
                                } else {
                                    IpNet::from_str(&format!("{}/32", trimmed))
                                }
                            }) {
                                subnets.push(net);
                            }
                        }
                    }
                }
            }
        }

        Self { subnets }
    }

    /// Add standard container bridge and pod subnets to avoid banning container gateways
    pub fn add_container_subnets(&mut self) {
        let container_defaults = [
            "172.17.0.0/16", // default docker0
            "172.18.0.0/16", // docker-compose custom bridges
            "172.19.0.0/16",
            "172.20.0.0/14",
            "10.42.0.0/16",  // K3s Flannel pods
            "10.43.0.0/16",  // K3s services
            "10.244.0.0/16", // K8s Flannel/Calico pods
            "10.96.0.0/12",  // K8s services
        ];
        for cidr in &container_defaults {
            if let Ok(net) = IpNet::from_str(cidr) {
                if !self.subnets.contains(&net) {
                    self.subnets.push(net);
                }
            }
        }
    }

    /// Returns true if `ip` is covered by any ignored IP or subnet
    pub fn is_ignored(&self, ip: IpAddr) -> bool {
        // Always ignore loopback addresses
        if ip.is_loopback() {
            return true;
        }

        self.subnets.iter().any(|net| net.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ignore_list_subnet_matching() {
        let subnets = vec![
            IpNet::from_str("192.168.1.0/24").unwrap(),
            IpNet::from_str("10.0.0.5/32").unwrap(),
        ];
        let list = IgnoreList::new(&subnets, None);

        assert!(list.is_ignored(IpAddr::from_str("192.168.1.50").unwrap()));
        assert!(list.is_ignored(IpAddr::from_str("10.0.0.5").unwrap()));
        assert!(list.is_ignored(IpAddr::from_str("127.0.0.1").unwrap()));
        assert!(!list.is_ignored(IpAddr::from_str("203.0.113.1").unwrap()));
    }

    #[test]
    fn test_ignore_list_container_subnets() {
        let mut list = IgnoreList::new(&[], None);
        list.add_container_subnets();

        assert!(list.is_ignored(IpAddr::from_str("172.17.0.1").unwrap()));
        assert!(list.is_ignored(IpAddr::from_str("10.42.1.5").unwrap()));
        assert!(!list.is_ignored(IpAddr::from_str("203.0.113.88").unwrap()));
    }
}
