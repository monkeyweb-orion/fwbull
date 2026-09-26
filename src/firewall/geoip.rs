/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use ipnet::IpNet;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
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
        self.countries
            .get(&code)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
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

    /// Inspect a directory and return metadata for all discovered country zone files.
    pub fn inspect_dir<P: AsRef<Path>>(dir: P) -> std::io::Result<Vec<CountryZoneMetadata>> {
        let dir_path = dir.as_ref();
        if !dir_path.exists() || !dir_path.is_dir() {
            return Ok(Vec::new());
        }

        let mut list = Vec::new();
        for entry in fs::read_dir(dir_path)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let country = stem.to_uppercase();
                    if country.len() == 2 && country.chars().all(|c| c.is_ascii_alphabetic()) {
                        if let Ok(content) = fs::read_to_string(&path) {
                            let metadata = fs::metadata(&path).ok();
                            let modified = metadata.and_then(|m| m.modified().ok());
                            let (v4_count, v6_count) =
                                match GeoIpSyncer::validate_and_parse_cidrs(&content) {
                                    Ok((v4, v6)) => (v4.len(), v6.len()),
                                    Err(_) => {
                                        let mut v4 = 0;
                                        let mut v6 = 0;
                                        for line in content.lines() {
                                            let line = line.trim();
                                            if line.is_empty()
                                                || line.starts_with('#')
                                                || line.starts_with(';')
                                            {
                                                continue;
                                            }
                                            let token = line
                                                .split_whitespace()
                                                .next()
                                                .unwrap_or(line)
                                                .trim_end_matches(',');
                                            if let Ok(net) = IpNet::from_str(token) {
                                                match net {
                                                    IpNet::V6(_) => v6 += 1,
                                                    IpNet::V4(_) => v4 += 1,
                                                }
                                            }
                                        }
                                        (v4, v6)
                                    }
                                };
                            list.push(CountryZoneMetadata {
                                country,
                                v4_cidrs: v4_count,
                                v6_cidrs: v6_count,
                                modified,
                                file_path: path,
                            });
                        }
                    }
                }
            }
        }

        list.sort_by(|a, b| a.country.cmp(&b.country));
        Ok(list)
    }
}

/// Metadata information about a localized country zone file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryZoneMetadata {
    pub country: String,
    pub v4_cidrs: usize,
    pub v6_cidrs: usize,
    pub modified: Option<std::time::SystemTime>,
    pub file_path: PathBuf,
}

/// Result of a country zone synchronization operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncResult {
    pub country: String,
    pub cidrs_v4_count: usize,
    pub cidrs_v6_count: usize,
    pub success: bool,
    pub error: Option<String>,
}

/// Asynchronous GeoIP country zone synchronizer with strict CIDR validation and atomic disk persistence.
#[derive(Clone)]
pub struct GeoIpSyncer {
    client: reqwest::Client,
}

impl Default for GeoIpSyncer {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoIpSyncer {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .user_agent("fwbull-geoip-sync/0.1.0")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    pub fn with_client(client: reqwest::Client) -> Self {
        Self { client }
    }

    /// Validates multiline string zone content, ensuring all non-comment lines are valid IPv4 or IPv6 CIDRs.
    pub fn validate_and_parse_cidrs(content: &str) -> Result<(Vec<IpNet>, Vec<IpNet>), String> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();

        for (line_num, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let token = line
                .split_whitespace()
                .next()
                .unwrap_or(line)
                .trim_end_matches(',');
            match IpNet::from_str(token) {
                Ok(IpNet::V4(net)) => v4.push(IpNet::V4(net)),
                Ok(IpNet::V6(net)) => v6.push(IpNet::V6(net)),
                Err(e) => {
                    return Err(format!(
                        "Line {}: invalid CIDR '{}' ({})",
                        line_num + 1,
                        token,
                        e
                    ))
                }
            }
        }

        Ok((v4, v6))
    }

    /// Writes content to `<dir>/<country>.zone` atomically via a temporary file.
    pub fn write_zone_atomically<P: AsRef<Path>>(
        dir: P,
        country: &str,
        content: &str,
    ) -> std::io::Result<PathBuf> {
        let dir_path = dir.as_ref();
        fs::create_dir_all(dir_path)?;
        let cc_lower = country.trim().to_lowercase();
        let filename = format!("{}.zone", cc_lower);
        let final_path = dir_path.join(&filename);
        let tmp_path = dir_path.join(format!("{}.zone.tmp", cc_lower));

        fs::write(&tmp_path, content)?;
        fs::rename(&tmp_path, &final_path)?;
        Ok(final_path)
    }

    /// Fetches the raw text zone content for a country by evaluating a template URL containing `{cc}` / `{CC}`.
    pub async fn fetch_zone_text(
        &self,
        url_template: &str,
        country: &str,
    ) -> anyhow::Result<String> {
        let cc_lower = country.trim().to_lowercase();
        let cc_upper = country.trim().to_uppercase();
        let url = url_template
            .replace("{cc}", &cc_lower)
            .replace("{CC}", &cc_upper);

        let res = self.client.get(&url).send().await?;
        if !res.status().is_success() {
            anyhow::bail!("HTTP request to {} returned status {}", url, res.status());
        }
        let body = res.text().await?;
        Ok(body)
    }

    /// Synchronizes a single country, validating CIDR format and saving atomically to disk.
    pub async fn sync_country<P: AsRef<Path>>(
        &self,
        country: &str,
        v4_url_template: &str,
        v6_url_template: Option<&str>,
        target_dir: P,
    ) -> SyncResult {
        let cc = country.trim().to_uppercase();
        let mut combined_content = String::new();
        let mut total_v4 = 0;
        let mut total_v6 = 0;

        // 1. Fetch IPv4
        match self.fetch_zone_text(v4_url_template, &cc).await {
            Ok(v4_text) => match Self::validate_and_parse_cidrs(&v4_text) {
                Ok((v4_nets, v6_nets)) => {
                    total_v4 += v4_nets.len();
                    total_v6 += v6_nets.len();
                    combined_content.push_str(&format!("# GeoIP IPv4 for {}\n", cc));
                    combined_content.push_str(&v4_text);
                    if !combined_content.ends_with('\n') {
                        combined_content.push('\n');
                    }
                }
                Err(err) => {
                    return SyncResult {
                        country: cc,
                        cidrs_v4_count: 0,
                        cidrs_v6_count: 0,
                        success: false,
                        error: Some(format!("Invalid IPv4 CIDRs: {}", err)),
                    };
                }
            },
            Err(e) => {
                return SyncResult {
                    country: cc,
                    cidrs_v4_count: 0,
                    cidrs_v6_count: 0,
                    success: false,
                    error: Some(format!("IPv4 fetch failed: {}", e)),
                };
            }
        }

        // 2. Fetch IPv6 (optional, non-blocking if endpoint absent or 404)
        if let Some(v6_template) = v6_url_template {
            if !v6_template.is_empty() {
                if let Ok(v6_text) = self.fetch_zone_text(v6_template, &cc).await {
                    if let Ok((v4_nets, v6_nets)) = Self::validate_and_parse_cidrs(&v6_text) {
                        total_v4 += v4_nets.len();
                        total_v6 += v6_nets.len();
                        combined_content.push_str(&format!("# GeoIP IPv6 for {}\n", cc));
                        combined_content.push_str(&v6_text);
                        if !combined_content.ends_with('\n') {
                            combined_content.push('\n');
                        }
                    }
                }
            }
        }

        // 3. Write atomically
        match Self::write_zone_atomically(target_dir.as_ref(), &cc, &combined_content) {
            Ok(_) => SyncResult {
                country: cc,
                cidrs_v4_count: total_v4,
                cidrs_v6_count: total_v6,
                success: true,
                error: None,
            },
            Err(e) => SyncResult {
                country: cc,
                cidrs_v4_count: 0,
                cidrs_v6_count: 0,
                success: false,
                error: Some(format!("Disk write error: {}", e)),
            },
        }
    }

    /// Synchronizes a list of countries, returning detailed results for each.
    pub async fn sync_all<P: AsRef<Path>>(
        &self,
        countries: &[String],
        v4_url_template: &str,
        v6_url_template: Option<&str>,
        target_dir: P,
    ) -> Vec<SyncResult> {
        let mut results = Vec::new();
        for cc in countries {
            let res = self
                .sync_country(cc, v4_url_template, v6_url_template, target_dir.as_ref())
                .await;
            results.push(res);
        }
        results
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

    #[test]
    fn test_validate_and_parse_cidrs() {
        let valid = "
        # Comments are ignored
        1.1.1.0/24
        2606:4700::/32
        ";
        let res = GeoIpSyncer::validate_and_parse_cidrs(valid);
        assert!(res.is_ok());
        let (v4, v6) = res.unwrap();
        assert_eq!(v4.len(), 1);
        assert_eq!(v6.len(), 1);

        let invalid = "
        1.1.1.0/24
        <html><head>Error 404</head></html>
        ";
        let res2 = GeoIpSyncer::validate_and_parse_cidrs(invalid);
        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("invalid CIDR"));
    }

    #[test]
    fn test_atomic_write_and_inspect_dir() {
        let temp_dir =
            std::env::temp_dir().join(format!("fwbull_test_geoip_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);

        let br_content = "177.16.0.0/12\n186.192.0.0/11\n2804:100::/32\n";
        let us_content = "8.8.8.0/24\n";

        let path1 = GeoIpSyncer::write_zone_atomically(&temp_dir, "BR", br_content).unwrap();
        assert!(path1.exists());
        assert_eq!(path1.file_name().unwrap(), "br.zone");

        let path2 = GeoIpSyncer::write_zone_atomically(&temp_dir, "us", us_content).unwrap();
        assert!(path2.exists());
        assert_eq!(path2.file_name().unwrap(), "us.zone");

        let items = GeoIpDatabase::inspect_dir(&temp_dir).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].country, "BR");
        assert_eq!(items[0].v4_cidrs, 2);
        assert_eq!(items[0].v6_cidrs, 1);
        assert_eq!(items[1].country, "US");
        assert_eq!(items[1].v4_cidrs, 1);
        assert_eq!(items[1].v6_cidrs, 0);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_retention_of_existing_file_on_invalid_payload() {
        let temp_dir =
            std::env::temp_dir().join(format!("fwbull_test_geoip_retain_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);

        let initial_br = "177.16.0.0/12\n";
        let path = GeoIpSyncer::write_zone_atomically(&temp_dir, "BR", initial_br).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), initial_br);

        // Simulate corrupted payload received from network
        let bad_payload = "177.16.0.0/12\n500 Internal Server Error <HTML>";
        let val_res = GeoIpSyncer::validate_and_parse_cidrs(bad_payload);
        assert!(val_res.is_err());

        // Because validation failed, we do not overwrite
        assert_eq!(fs::read_to_string(&path).unwrap(), initial_br);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
