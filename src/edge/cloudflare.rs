/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::CloudflareConfig;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessRuleTarget {
    pub target: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateAccessRuleRequest {
    pub mode: String,
    pub configuration: AccessRuleTarget,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRuleResult {
    pub id: String,
    pub mode: String,
    pub configuration: AccessRuleTarget,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfError {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareResponse<T> {
    pub success: bool,
    pub result: Option<T>,
    #[serde(default)]
    pub errors: Vec<CfError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenVerifyResult {
    pub id: Option<String>,
    pub status: String,
}

#[derive(Clone)]
pub struct CloudflareClient {
    config: CloudflareConfig,
    http_client: reqwest::Client,
}

impl CloudflareClient {
    pub fn new(config: CloudflareConfig) -> Self {
        let timeout = config.timeout();
        let http_client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            config,
            http_client,
        }
    }

    /// Attach authentication headers (API Token or X-Auth-Key/Email)
    fn apply_auth(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if !self.config.api_token.is_empty() {
            builder.bearer_auth(&self.config.api_token)
        } else if !self.config.api_key.is_empty() && !self.config.email.is_empty() {
            builder
                .header("X-Auth-Key", &self.config.api_key)
                .header("X-Auth-Email", &self.config.email)
        } else {
            builder
        }
    }

    fn make_target_type(ip: &str) -> &'static str {
        if ip.contains(':') {
            if ip.contains('/') {
                "ip_range"
            } else {
                "ip6"
            }
        } else {
            if ip.contains('/') {
                "ip_range"
            } else {
                "ip"
            }
        }
    }

    /// Create an IP Access Rule for a specific Zone
    pub async fn add_ip_rule_zone(
        &self,
        zone_id: &str,
        ip: &str,
        reason: &str,
    ) -> anyhow::Result<String> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/firewall/access_rules/rules",
            zone_id
        );
        self.send_add_ip_rule(&url, ip, reason, &format!("zone {}", zone_id))
            .await
    }

    /// Delete an IP Access Rule from a specific Zone
    pub async fn delete_ip_rule_zone(&self, zone_id: &str, rule_id: &str) -> anyhow::Result<()> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/firewall/access_rules/rules/{}",
            zone_id, rule_id
        );
        self.send_delete_rule(&url, rule_id, &format!("zone {}", zone_id))
            .await
    }

    /// Create an IP Access Rule at the Account level (protecting all zones under account)
    pub async fn add_ip_rule_account(
        &self,
        account_id: &str,
        ip: &str,
        reason: &str,
    ) -> anyhow::Result<String> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/accounts/{}/firewall/access_rules/rules",
            account_id
        );
        self.send_add_ip_rule(&url, ip, reason, &format!("account {}", account_id))
            .await
    }

    /// Delete an IP Access Rule from the Account level
    pub async fn delete_ip_rule_account(
        &self,
        account_id: &str,
        rule_id: &str,
    ) -> anyhow::Result<()> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/accounts/{}/firewall/access_rules/rules/{}",
            account_id, rule_id
        );
        self.send_delete_rule(&url, rule_id, &format!("account {}", account_id))
            .await
    }

    /// Delete a rule based on target metadata ("zone" or "account")
    pub async fn delete_rule_by_target(
        &self,
        target_type: &str,
        target_id: &str,
        rule_id: &str,
    ) -> anyhow::Result<()> {
        match target_type {
            "account" => self.delete_ip_rule_account(target_id, rule_id).await,
            "zone" => self.delete_ip_rule_zone(target_id, rule_id).await,
            _ => self.delete_ip_rule(rule_id).await,
        }
    }

    /// Legacy endpoint resolution for fallback add
    fn get_default_endpoint_url(&self) -> String {
        if !self.config.account_id.is_empty() {
            format!(
                "https://api.cloudflare.com/client/v4/accounts/{}/firewall/access_rules/rules",
                self.config.account_id
            )
        } else if !self.config.zone_id.is_empty() {
            format!(
                "https://api.cloudflare.com/client/v4/zones/{}/firewall/access_rules/rules",
                self.config.zone_id
            )
        } else if let Some(first_zone) = self.config.zone_ids.first() {
            format!(
                "https://api.cloudflare.com/client/v4/zones/{}/firewall/access_rules/rules",
                first_zone
            )
        } else {
            "https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules".to_string()
        }
    }

    /// Create an IP Access Rule using default configured target
    pub async fn add_ip_rule(&self, ip: &str, reason: &str) -> anyhow::Result<String> {
        let url = self.get_default_endpoint_url();
        self.send_add_ip_rule(&url, ip, reason, "default target")
            .await
    }

    /// Delete an IP Access Rule by rule ID using default configured target
    pub async fn delete_ip_rule(&self, rule_id: &str) -> anyhow::Result<()> {
        let base_url = self.get_default_endpoint_url();
        let url = format!("{}/{}", base_url, rule_id);
        self.send_delete_rule(&url, rule_id, "default target").await
    }

    async fn send_add_ip_rule(
        &self,
        url: &str,
        ip: &str,
        reason: &str,
        target_desc: &str,
    ) -> anyhow::Result<String> {
        let target_type = Self::make_target_type(ip);

        let payload = CreateAccessRuleRequest {
            mode: self.config.mode.clone(),
            configuration: AccessRuleTarget {
                target: target_type.to_string(),
                value: ip.to_string(),
            },
            notes: Some(format!("fwbull auto-ban: {}", reason)),
        };

        let req = self.http_client.post(url).json(&payload);
        let req = self.apply_auth(req);

        debug!(
            "Submitting Cloudflare IP Access Rule for {} to {} ({})",
            ip, url, target_desc
        );
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("Cloudflare API request failed for {}: {}", ip, e))?;

        let status = resp.status();
        let body: CloudflareResponse<AccessRuleResult> = resp
            .json()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to parse Cloudflare API response: {}", e))?;

        if !status.is_success() || !body.success {
            let err_msgs = body
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.code, e.message))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(anyhow::anyhow!(
                "Cloudflare API error (HTTP {}): {}",
                status,
                err_msgs
            ));
        }

        if let Some(res) = body.result {
            info!(
                "Successfully created Cloudflare edge rule {} for IP {} on {} (mode: {})",
                res.id, ip, target_desc, res.mode
            );
            Ok(res.id)
        } else {
            Err(anyhow::anyhow!(
                "Cloudflare returned success without rule ID"
            ))
        }
    }

    async fn send_delete_rule(
        &self,
        url: &str,
        rule_id: &str,
        target_desc: &str,
    ) -> anyhow::Result<()> {
        let req = self.http_client.delete(url);
        let req = self.apply_auth(req);

        let resp = req.send().await.map_err(|e| {
            anyhow::anyhow!("Cloudflare delete rule {} request failed: {}", rule_id, e)
        })?;

        let status = resp.status();
        let body: CloudflareResponse<serde_json::Value> = resp
            .json()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to parse Cloudflare delete response: {}", e))?;

        if !status.is_success() || !body.success {
            let err_msgs = body
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.code, e.message))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(anyhow::anyhow!(
                "Cloudflare delete rule error on {} (HTTP {}): {}",
                target_desc,
                status,
                err_msgs
            ));
        }

        info!(
            "Successfully removed Cloudflare edge rule {} from {}",
            rule_id, target_desc
        );
        Ok(())
    }

    /// Test connection and verify API token / credentials validity
    pub async fn test_connection(&self) -> anyhow::Result<String> {
        let (url, is_verify_endpoint) = if !self.config.api_token.is_empty() {
            (
                "https://api.cloudflare.com/client/v4/user/tokens/verify",
                true,
            )
        } else if !self.config.api_key.is_empty() && !self.config.email.is_empty() {
            ("https://api.cloudflare.com/client/v4/user", false)
        } else {
            return Err(anyhow::anyhow!(
                "No Cloudflare credentials configured (provide api_token or api_key + email)"
            ));
        };

        let req = self.http_client.get(url);
        let req = self.apply_auth(req);

        let resp = req
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to connect to Cloudflare API: {}", e))?;

        let status = resp.status();
        if is_verify_endpoint {
            let body: CloudflareResponse<TokenVerifyResult> = resp.json().await.map_err(|e| {
                anyhow::anyhow!("Failed to parse token verification response: {}", e)
            })?;

            if status.is_success() && body.success {
                let token_status = body
                    .result
                    .map(|r| r.status)
                    .unwrap_or_else(|| "active".to_string());
                Ok(format!(
                    "Token verification successful (Status: {})",
                    token_status
                ))
            } else {
                let err_msgs = body
                    .errors
                    .iter()
                    .map(|e| format!("{}: {}", e.code, e.message))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(anyhow::anyhow!(
                    "Cloudflare token invalid (HTTP {}): {}",
                    status,
                    err_msgs
                ))
            }
        } else {
            let body: CloudflareResponse<serde_json::Value> = resp
                .json()
                .await
                .map_err(|e| anyhow::anyhow!("Failed to parse user response: {}", e))?;

            if status.is_success() && body.success {
                Ok("Authentication successful (Legacy API Key)".to_string())
            } else {
                let err_msgs = body
                    .errors
                    .iter()
                    .map(|e| format!("{}: {}", e.code, e.message))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(anyhow::anyhow!(
                    "Cloudflare authentication failed (HTTP {}): {}",
                    status,
                    err_msgs
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_access_rule_request_payload() {
        let req = CreateAccessRuleRequest {
            mode: "block".to_string(),
            configuration: AccessRuleTarget {
                target: "ip".to_string(),
                value: "198.51.100.25".to_string(),
            },
            notes: Some("fwbull auto-ban: SSH brute-force".to_string()),
        };

        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""mode":"block""#));
        assert!(json.contains(r#""target":"ip""#));
        assert!(json.contains(r#""value":"198.51.100.25""#));
        assert!(json.contains(r#""notes":"fwbull auto-ban: SSH brute-force""#));
    }

    #[test]
    fn test_target_type_resolution() {
        assert_eq!(CloudflareClient::make_target_type("192.0.2.1"), "ip");
        assert_eq!(
            CloudflareClient::make_target_type("192.0.2.0/24"),
            "ip_range"
        );
        assert_eq!(CloudflareClient::make_target_type("2001:db8::1"), "ip6");
        assert_eq!(
            CloudflareClient::make_target_type("2001:db8::/64"),
            "ip_range"
        );
    }

    #[test]
    fn test_parse_cloudflare_success_response() {
        let raw_json = r#"{
            "success": true,
            "errors": [],
            "messages": [],
            "result": {
                "id": "92f17202e2f0d703e3e4b4700d3a556f",
                "paused": false,
                "modified_on": "2026-09-13T12:00:00Z",
                "allowed_modes": ["block", "challenge", "js_challenge"],
                "mode": "block",
                "notes": "fwbull auto-ban",
                "configuration": {
                    "target": "ip",
                    "value": "198.51.100.25"
                }
            }
        }"#;

        let parsed: CloudflareResponse<AccessRuleResult> = serde_json::from_str(raw_json).unwrap();
        assert!(parsed.success);
        let res = parsed.result.unwrap();
        assert_eq!(res.id, "92f17202e2f0d703e3e4b4700d3a556f");
        assert_eq!(res.mode, "block");
        assert_eq!(res.configuration.value, "198.51.100.25");
    }
}
