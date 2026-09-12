use ipnet::IpNet;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

/// In-memory GeoIP database mapping ISO 3166-1 alpha-2 country codes to IP CIDR networks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoIpDatabase {
    countries: HashMap<String, Vec<IpNet>>,
}

impl GeoIpDatabase {
    pub fn new() -> Self {
        Self {
            countries: HashMap::new(),
        }
    }

    /// Insert a single CIDR for a country code.
    pub fn insert_cidr(&mut self, country: &str, cidr: IpNet) {
        let code = country.trim().to_uppercase();
        self.countries.entry(code).or_default().push(cidr);
    }

    /// Insert multiple CIDRs for a country code.
    pub fn insert_cidrs(&mut self, country: &str, cidrs: impl IntoIterator<Item = IpNet>) {
        let code = country.trim().to_uppercase();
        let entry = self.countries.entry(code).or_default();
        entry.extend(cidrs);
    }

    /// Load CIDR networks from a multiline string (e.g. zone file format).
    pub fn load_from_str(&mut self, country: &str, content: &str) -> usize {
        let code = country.trim().to_uppercase();
        let mut count = 0;
        let mut cidrs = Vec::new();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            // Some zone formats have "CIDR" or "IP/mask" or comma separated
            let token = line.split_whitespace().next().unwrap_or(line);
            let token = token.trim_end_matches(',');
            if let Ok(net) = IpNet::from_str(token) {
                cidrs.push(net);
                count += 1;
            }
        }

        if !cidrs.is_empty() {
            self.countries.entry(code).or_default().extend(cidrs);
        }
        count
    }

    /// Load all country zone files from a directory.
    /// Looks for files like `br.zone`, `US.txt`, `cn.cidr`, `RU`, etc.
    pub fn load_from_dir<P: AsRef<Path>>(&mut self, dir: P) -> std::io::Result<usize> {
        let dir_path = dir.as_ref();
        if !dir_path.exists() || !dir_path.is_dir() {
            return Ok(0);
        }

        let mut total_loaded = 0;
        for entry in fs::read_dir(dir_path)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let country = stem.to_uppercase();
                    if country.len() == 2 && country.chars().all(|c| c.is_ascii_alphabetic()) {
                        if let Ok(content) = fs::read_to_string(&path) {
                            total_loaded += self.load_from_str(&country, &content);
                        }
                    }
                }
            }
        }

        Ok(total_loaded)
    }

    /// Retrieve all CIDR networks registered for a specific country code.
    pub fn get_cidrs(&self, country: &str) -> &[IpNet] {
        let code = country.trim().to_uppercase();
        self.countries.get(&code).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Retrieve combined CIDRs for multiple country codes.
    pub fn get_combined_cidrs(&self, countries: &[String]) -> Vec<IpNet> {
        let mut result = Vec::new();
        for cc in countries {
            result.extend_from_slice(self.get_cidrs(cc));
        }
        result
    }

    /// Check whether a given IP address belongs to any CIDR of the specified country.
    pub fn contains_ip(&self, country: &str, ip: &IpAddr) -> bool {
        let cidrs = self.get_cidrs(country);
        cidrs.iter().any(|net| net.contains(ip))
    }

    /// Returns the number of loaded countries.
    pub fn country_count(&self) -> usize {
        self.countries.len()
    }

    /// Returns total number of registered CIDRs across all countries.
    pub fn total_cidr_count(&self) -> usize {
        self.countries.values().map(|v| v.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_geoip_load_and_query() {
        let mut db = GeoIpDatabase::new();
        let br_zones = "
        # Brazil IP ranges
        177.16.0.0/12
        186.192.0.0/11
        2804:100::/32
        ";

        let cn_zones = "
        # China IP ranges
        1.0.1.0/24
        14.1.0.0/16
        ";

        assert_eq!(db.load_from_str("BR", br_zones), 3);
        assert_eq!(db.load_from_str("cn", cn_zones), 2);

        assert_eq!(db.country_count(), 2);
        assert_eq!(db.total_cidr_count(), 5);

        let br_ip: IpAddr = "177.20.1.5".parse().unwrap();
        let cn_ip: IpAddr = "1.0.1.100".parse().unwrap();
        let us_ip: IpAddr = "8.8.8.8".parse().unwrap();

        assert!(db.contains_ip("BR", &br_ip));
        assert!(!db.contains_ip("BR", &cn_ip));
        assert!(db.contains_ip("CN", &cn_ip));
        assert!(!db.contains_ip("CN", &us_ip));

        let combined = db.get_combined_cidrs(&["BR".to_string(), "CN".to_string()]);
        assert_eq!(combined.len(), 5);
    }
}
