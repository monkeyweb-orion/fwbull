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
}
