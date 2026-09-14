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

    /// Build base URL for IP Access Rules (Zone or Account level)
    fn get_endpoint_url(&self) -> String {
        if !self.config.zone_id.is_empty() {
            format!(
                "https://api.cloudflare.com/client/v4/zones/{}/firewall/access_rules/rules",
                self.config.zone_id
            )
        } else if !self.config.account_id.is_empty() {
            format!(
                "https://api.cloudflare.com/client/v4/accounts/{}/firewall/access_rules/rules",
                self.config.account_id
            )
        } else {
            // User-level rule endpoint
            "https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules".to_string()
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

    /// Create an IP Access Rule on Cloudflare edge
    pub async fn add_ip_rule(&self, ip: &str, reason: &str) -> anyhow::Result<String> {
        let target_type = if ip.contains(':') {
            if ip.contains('/') { "ip_range" } else { "ip6" }
        } else {
            if ip.contains('/') { "ip_range" } else { "ip" }
        };

        let payload = CreateAccessRuleRequest {
            mode: self.config.mode.clone(),
            configuration: AccessRuleTarget {
                target: target_type.to_string(),
                value: ip.to_string(),
            },
            notes: Some(format!("fwbull auto-ban: {}", reason)),
        };

        let url = self.get_endpoint_url();
        let req = self.http_client.post(&url).json(&payload);
        let req = self.apply_auth(req);

        debug!("Submitting Cloudflare IP Access Rule for {} to {}", ip, url);
        let resp = req.send().await.map_err(|e| {
            anyhow::anyhow!("Cloudflare API request failed for {}: {}", ip, e)
        })?;

        let status = resp.status();
        let body: CloudflareResponse<AccessRuleResult> = resp.json().await.map_err(|e| {
            anyhow::anyhow!("Failed to parse Cloudflare API response: {}", e)
        })?;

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
                "Successfully created Cloudflare edge rule {} for IP {} (mode: {})",
                res.id, ip, res.mode
            );
            Ok(res.id)
        } else {
            Err(anyhow::anyhow!("Cloudflare returned success without rule ID"))
        }
    }

    /// Delete an IP Access Rule by its Cloudflare rule ID
    pub async fn delete_ip_rule(&self, rule_id: &str) -> anyhow::Result<()> {
        let base_url = self.get_endpoint_url();
        let url = format!("{}/{}", base_url, rule_id);

        let req = self.http_client.delete(&url);
        let req = self.apply_auth(req);

        let resp = req.send().await.map_err(|e| {
            anyhow::anyhow!("Cloudflare delete rule {} request failed: {}", rule_id, e)
        })?;

        let status = resp.status();
        let body: CloudflareResponse<serde_json::Value> = resp.json().await.map_err(|e| {
            anyhow::anyhow!("Failed to parse Cloudflare delete response: {}", e)
        })?;

        if !status.is_success() || !body.success {
            let err_msgs = body
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.code, e.message))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(anyhow::anyhow!(
                "Cloudflare delete rule error (HTTP {}): {}",
                status,
                err_msgs
            ));
        }

        info!("Successfully removed Cloudflare edge rule {}", rule_id);
        Ok(())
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
