/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub status_code: Option<i32>,
}

#[async_trait]
pub trait FirewallBackend: Send + Sync {
    async fn apply_ruleset(&self, ruleset: &str) -> Result<CommandOutput>;
    async fn delete_table(&self, family: &str, table_name: &str) -> Result<CommandOutput>;
    async fn table_exists(&self, family: &str, table_name: &str) -> Result<bool>;
    async fn add_set_element(
        &self,
        family: &str,
        table_name: &str,
        set_name: &str,
        element: &str,
        timeout_secs: Option<u64>,
        comment: Option<&str>,
    ) -> Result<CommandOutput>;
    async fn delete_set_element(
        &self,
        family: &str,
        table_name: &str,
        set_name: &str,
        element: &str,
    ) -> Result<CommandOutput>;
    async fn list_set(&self, family: &str, table_name: &str, set_name: &str)
        -> Result<Vec<String>>;

    /// List active nftables ruleset in the kernel for a table or specific chain
    async fn list_table(
        &self,
        family: &str,
        table_name: &str,
        json: bool,
        chain: Option<&str>,
        stateless: bool,
    ) -> Result<CommandOutput> {
        let _ = (family, table_name, json, chain, stateless);
        Ok(CommandOutput {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
            status_code: Some(0),
        })
    }

    /// Atomically flush and repopulate GeoIP sets without dropping table or active connections
    async fn reload_geoip_sets(
        &self,
        config: &crate::config::FwConfig,
        geoip_db: &crate::firewall::geoip::GeoIpDatabase,
    ) -> Result<CommandOutput> {
        let transaction = crate::firewall::ruleset::RulesetBuilder::build_geoip_reload_transaction(
            config, geoip_db,
        );
        if transaction.trim().is_empty() {
            return Ok(CommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
                status_code: Some(0),
            });
        }
        self.apply_ruleset(&transaction).await
    }

    /// Atomically flush and repopulate Cloudflare Origin sets
    async fn reload_cloudflare_origin_sets(
        &self,
        config: &crate::config::FwConfig,
        v4_subnets: &[ipnet::Ipv4Net],
        v6_subnets: &[ipnet::Ipv6Net],
    ) -> Result<CommandOutput> {
        let transaction =
            crate::firewall::ruleset::RulesetBuilder::build_cloudflare_origin_reload_transaction(
                config, v4_subnets, v6_subnets,
            );
        if transaction.trim().is_empty() {
            return Ok(CommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
                status_code: Some(0),
            });
        }
        self.apply_ruleset(&transaction).await
    }
}

#[derive(Debug, Clone)]
pub struct NftablesBackend;

impl NftablesBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NftablesBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Sanitizes a comment string intended for nftables commands, stripping
/// syntax control characters, quotes, and newlines, and capping length to 128 characters.
pub fn sanitize_nft_comment(comment: &str) -> String {
    let sanitized: String = comment
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ' || *c == '.' || *c == '-' || *c == '_')
        .take(128)
        .collect();
    let words: Vec<&str> = sanitized.split_whitespace().collect();
    words.join(" ")
}

/// Validates that an element string contains only characters expected for IP / CIDR / service sets
pub fn is_valid_set_element(elem: &str) -> bool {
    !elem.trim().is_empty()
        && elem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == ':' || c == '/' || c == ' ')
}

#[async_trait]
impl FirewallBackend for NftablesBackend {
    async fn apply_ruleset(&self, ruleset: &str) -> Result<CommandOutput> {
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Failed to spawn 'nft' binary. Make sure nftables is installed.")?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(ruleset.as_bytes())
                .await
                .context("Failed to write ruleset to nft stdin")?;
        }

        let output = child
            .wait_with_output()
            .await
            .context("Failed to wait on 'nft'")?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        Ok(CommandOutput {
            success: output.status.success(),
            stdout,
            stderr,
            status_code: output.status.code(),
        })
    }

    async fn delete_table(&self, family: &str, table_name: &str) -> Result<CommandOutput> {
        let output = Command::new("nft")
            .args(["delete", "table", family, table_name])
            .output()
            .await
            .context("Failed to execute 'nft delete table'")?;

        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            status_code: output.status.code(),
        })
    }

    async fn table_exists(&self, family: &str, table_name: &str) -> Result<bool> {
        let output = Command::new("nft")
            .args(["list", "table", family, table_name])
            .output()
            .await
            .context("Failed to execute 'nft list table'")?;

        Ok(output.status.success())
    }

    async fn add_set_element(
        &self,
        family: &str,
        table_name: &str,
        set_name: &str,
        element: &str,
        timeout_secs: Option<u64>,
        comment: Option<&str>,
    ) -> Result<CommandOutput> {
        if !is_valid_set_element(element) {
            bail!("Invalid characters in nftables set element: {}", element);
        }

        let mut elem_clause = element.to_string();
        if let Some(t) = timeout_secs {
            elem_clause.push_str(&format!(" timeout {}s", t));
        }
        if let Some(c) = comment {
            let clean = sanitize_nft_comment(c);
            if !clean.is_empty() {
                elem_clause.push_str(&format!(" comment \"{}\"", clean));
            }
        }

        let cmd_arg = format!(
            "add element {} {} {} {{ {} }}",
            family, table_name, set_name, elem_clause
        );
        let output = Command::new("nft")
            .args(["-e", &cmd_arg])
            .output()
            .await
            .context("Failed to execute 'nft add element'")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("Failed to add element to set: {}", stderr);
        }

        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            status_code: output.status.code(),
        })
    }

    async fn delete_set_element(
        &self,
        family: &str,
        table_name: &str,
        set_name: &str,
        element: &str,
    ) -> Result<CommandOutput> {
        if !is_valid_set_element(element) {
            bail!("Invalid characters in nftables set element: {}", element);
        }

        let cmd_arg = format!(
            "delete element {} {} {} {{ {} }}",
            family, table_name, set_name, element
        );
        let output = Command::new("nft")
            .args(["-e", &cmd_arg])
            .output()
            .await
            .context("Failed to execute 'nft delete element'")?;

        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            status_code: output.status.code(),
        })
    }

    async fn list_set(
        &self,
        family: &str,
        table_name: &str,
        set_name: &str,
    ) -> Result<Vec<String>> {
        let output = Command::new("nft")
            .args(["-j", "list", "set", family, table_name, set_name])
            .output()
            .await
            .context("Failed to execute 'nft list set'")?;

        if !output.status.success() {
            return Ok(Vec::new());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) {
            if let Some(nft) = val.get("nftables").and_then(|v| v.as_array()) {
                for item in nft {
                    if let Some(set_obj) = item.get("set") {
                        if let Some(elems) = set_obj.get("elem").and_then(|e| e.as_array()) {
                            let list = elems
                                .iter()
                                .filter_map(|e| {
                                    if let Some(s) = e.as_str() {
                                        Some(s.to_string())
                                    } else if let Some(elem_obj) = e.get("elem") {
                                        elem_obj
                                            .get("val")
                                            .and_then(|v| v.as_str())
                                            .map(|s| s.to_string())
                                    } else {
                                        None
                                    }
                                })
                                .collect();
                            return Ok(list);
                        }
                    }
                }
            }
        }

        Ok(Vec::new())
    }

    async fn list_table(
        &self,
        family: &str,
        table_name: &str,
        json: bool,
        chain: Option<&str>,
        stateless: bool,
    ) -> Result<CommandOutput> {
        let mut cmd = Command::new("nft");
        if json {
            cmd.arg("-j");
        }
        if stateless {
            cmd.arg("-s");
        }
        cmd.arg("list");
        if let Some(c) = chain {
            cmd.args(["chain", family, table_name, c]);
        } else {
            cmd.args(["table", family, table_name]);
        }

        let output = cmd.output().await.context("Failed to execute 'nft list'")?;

        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            status_code: output.status.code(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_nft_comment() {
        assert_eq!(sanitize_nft_comment("Simple comment"), "Simple comment");
        assert_eq!(
            sanitize_nft_comment("attacker\" } ; drop #"),
            "attacker drop"
        );
        assert_eq!(
            sanitize_nft_comment("line1\nline2\rline3"),
            "line1line2line3"
        );
        assert_eq!(sanitize_nft_comment("hello'world"), "helloworld");

        // Caps to 128 chars
        let long_comment = "a".repeat(200);
        let sanitized = sanitize_nft_comment(&long_comment);
        assert_eq!(sanitized.len(), 128);
    }

    #[test]
    fn test_is_valid_set_element() {
        assert!(is_valid_set_element("192.0.2.1"));
        assert!(is_valid_set_element("192.0.2.0/24"));
        assert!(is_valid_set_element("2001:db8::1"));
        assert!(is_valid_set_element("192.0.2.1 . 80"));
        assert!(!is_valid_set_element("192.0.2.1; drop table"));
        assert!(!is_valid_set_element("192.0.2.1\n"));
        assert!(!is_valid_set_element(""));
    }
}
