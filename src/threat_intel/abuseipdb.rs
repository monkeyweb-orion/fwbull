/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbuseIpDbCheckResponse {
    pub data: Option<AbuseIpDbCheckData>,
    pub errors: Option<Vec<AbuseIpDbError>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbuseIpDbCheckData {
    pub ip_address: Option<String>,
    pub is_public: Option<bool>,
    pub ip_version: Option<u8>,
    pub is_whitelisted: Option<bool>,
    pub abuse_confidence_score: Option<u8>,
    pub country_code: Option<String>,
    pub usage_type: Option<String>,
    pub isp: Option<String>,
    pub domain: Option<String>,
    pub total_reports: Option<u64>,
    pub num_distinct_users: Option<u64>,
    pub last_reported_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbuseIpDbError {
    pub detail: String,
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbuseIpDbReportResponse {
    pub data: Option<AbuseIpDbReportData>,
    pub errors: Option<Vec<AbuseIpDbError>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbuseIpDbReportData {
    pub ip_address: Option<String>,
    pub abuse_confidence_score: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct AbuseIpDbClient {
    api_key: String,
    client: reqwest::Client,
}

impl AbuseIpDbClient {
    pub fn new(api_key: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent("fwbull-firewall/0.1.0")
            .build()
            .unwrap_or_default();

        Self { api_key, client }
    }

    /// Query reputation and confidence score for an IP address.
    pub async fn check_ip(&self, ip: IpAddr) -> anyhow::Result<Option<AbuseIpDbCheckData>> {
        if self.api_key.is_empty() {
            anyhow::bail!("AbuseIPDB API key not configured");
        }

        let url = format!(
            "https://api.abuseipdb.com/api/v2/check?ipAddress={}&maxAgeInDays=90&verbose",
            ip
        );

        let resp = self
            .client
            .get(&url)
            .header("Key", &self.api_key)
            .header("Accept", "application/json")
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            warn!("AbuseIPDB check error ({status}): {err_body}");
            anyhow::bail!("AbuseIPDB check returned error status {}", status);
        }

        let check_res: AbuseIpDbCheckResponse = resp.json().await?;
        Ok(check_res.data)
    }

    /// Report a malicious IP with appropriate categories.
    /// Categories example: "18,22" for SSH brute force, "14" for port scan.
    pub async fn report_ip(
        &self,
        ip: IpAddr,
        categories: &str,
        comment: &str,
    ) -> anyhow::Result<Option<AbuseIpDbReportData>> {
        if self.api_key.is_empty() {
            anyhow::bail!("AbuseIPDB API key not configured");
        }

        let url = "https://api.abuseipdb.com/api/v2/report";

        let params = [
            ("ip", ip.to_string()),
            ("categories", categories.to_string()),
            ("comment", comment.to_string()),
        ];

        let resp = self
            .client
            .post(url)
            .header("Key", &self.api_key)
            .header("Accept", "application/json")
            .form(&params)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            error!("AbuseIPDB report error ({status}): {err_body}");
            anyhow::bail!("AbuseIPDB report returned error status {}", status);
        }

        let report_res: AbuseIpDbReportResponse = resp.json().await?;
        if let Some(ref data) = report_res.data {
            info!(
                "Successfully reported {} to AbuseIPDB (new score: {:?})",
                ip, data.abuse_confidence_score
            );
        }

        Ok(report_res.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_check_response() {
        let json_str = r#"{
            "data": {
                "ipAddress": "198.51.100.42",
                "isPublic": true,
                "ipVersion": 4,
                "isWhitelisted": false,
                "abuseConfidenceScore": 95,
                "countryCode": "US",
                "usageType": "Data Center/Web Hosting/Transit",
                "isp": "Bad Hosting LLC",
                "domain": "badhosting.com",
                "totalReports": 45,
                "numDistinctUsers": 12,
                "lastReportedAt": "2026-09-13T18:00:00+00:00"
            }
        }"#;

        let res: AbuseIpDbCheckResponse = serde_json::from_str(json_str).unwrap();
        assert!(res.data.is_some());
        let data = res.data.unwrap();
        assert_eq!(data.ip_address.unwrap(), "198.51.100.42");
        assert_eq!(data.abuse_confidence_score.unwrap(), 95);
        assert_eq!(data.total_reports.unwrap(), 45);
    }
}
