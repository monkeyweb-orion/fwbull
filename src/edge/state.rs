/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use tracing::{debug, warn};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeRuleEntry {
    pub target_type: String, // "zone" or "account"
    pub target_id: String,   // zone_id or account_id
    pub rule_id: String,     // Cloudflare rule identifier
    pub created_at: u64,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudflareEdgeState {
    /// Map of IP string to active edge rule entries across zones/accounts
    pub rules: HashMap<String, Vec<EdgeRuleEntry>>,
}

impl CloudflareEdgeState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load edge state from a JSON file, returning empty state on missing file or parse error
    pub fn load_from_file(path: &Path) -> Self {
        if !path.exists() {
            debug!(
                "Cloudflare state file {:?} does not exist. Starting empty.",
                path
            );
            return Self::default();
        }

        match File::open(path) {
            Ok(mut file) => {
                let mut contents = String::new();
                if let Err(e) = file.read_to_string(&mut contents) {
                    warn!("Failed to read Cloudflare state file {:?}: {}", path, e);
                    return Self::default();
                }

                match serde_json::from_str::<CloudflareEdgeState>(&contents) {
                    Ok(state) => {
                        debug!(
                            "Loaded {} active Cloudflare edge ban entries from {:?}",
                            state.rules.len(),
                            path
                        );
                        state
                    }
                    Err(e) => {
                        warn!("Failed to parse Cloudflare state file {:?}: {}", path, e);
                        Self::default()
                    }
                }
            }
            Err(e) => {
                warn!("Failed to open Cloudflare state file {:?}: {}", path, e);
                Self::default()
            }
        }
    }

    /// Atomically persist edge state to disk using a temporary file and rename
    pub fn save_to_file(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let file_name = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("rules.json");
        let temp_path = path.with_file_name(format!(".{}.{}_{}.tmp", file_name, pid, nanos));
        let serialized = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        {
            let mut file = File::create(&temp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
        }

        fs::rename(&temp_path, path)?;
        debug!("Persisted Cloudflare edge state to {:?}", path);
        Ok(())
    }

    /// Record a rule for an IP
    pub fn add_rule(&mut self, ip: &str, entry: EdgeRuleEntry) {
        let list = self.rules.entry(ip.to_string()).or_default();
        // Avoid duplicate rule_ids
        if !list.iter().any(|r| r.rule_id == entry.rule_id) {
            list.push(entry);
        }
    }

    /// Remove and return all rules associated with an IP
    pub fn remove_rules_for_ip(&mut self, ip: &str) -> Option<Vec<EdgeRuleEntry>> {
        self.rules.remove(ip)
    }

    /// Clear all rules and return the previous state
    pub fn purge(&mut self) -> HashMap<String, Vec<EdgeRuleEntry>> {
        std::mem::take(&mut self.rules)
    }

    /// Total count of individual edge rules recorded
    pub fn total_rules_count(&self) -> usize {
        self.rules.values().map(|v| v.len()).sum()
    }

    /// Remove and return expired rules
    pub fn drain_expired(&mut self, now_secs: u64) -> Vec<(String, EdgeRuleEntry)> {
        let mut expired = Vec::new();

        self.rules.retain(|ip, entries| {
            entries.retain(|entry| {
                if let Some(exp) = entry.expires_at {
                    if exp <= now_secs {
                        expired.push((ip.clone(), entry.clone()));
                        return false;
                    }
                }
                true
            });
            !entries.is_empty()
        });

        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_and_remove_rules() {
        let mut state = CloudflareEdgeState::new();
        assert_eq!(state.total_rules_count(), 0);

        state.add_rule(
            "198.51.100.10",
            EdgeRuleEntry {
                target_type: "zone".to_string(),
                target_id: "zone_a".to_string(),
                rule_id: "rule_111".to_string(),
                created_at: 1000,
                expires_at: Some(2000),
            },
        );

        state.add_rule(
            "198.51.100.10",
            EdgeRuleEntry {
                target_type: "zone".to_string(),
                target_id: "zone_b".to_string(),
                rule_id: "rule_222".to_string(),
                created_at: 1000,
                expires_at: Some(2000),
            },
        );

        assert_eq!(state.total_rules_count(), 2);
        assert_eq!(state.rules.get("198.51.100.10").unwrap().len(), 2);

        let removed = state.remove_rules_for_ip("198.51.100.10").unwrap();
        assert_eq!(removed.len(), 2);
        assert_eq!(state.total_rules_count(), 0);
    }

    #[test]
    fn test_drain_expired_rules() {
        let mut state = CloudflareEdgeState::new();
        state.add_rule(
            "198.51.100.1",
            EdgeRuleEntry {
                target_type: "account".to_string(),
                target_id: "acc_1".to_string(),
                rule_id: "rule_old".to_string(),
                created_at: 100,
                expires_at: Some(500),
            },
        );
        state.add_rule(
            "198.51.100.2",
            EdgeRuleEntry {
                target_type: "account".to_string(),
                target_id: "acc_1".to_string(),
                rule_id: "rule_future".to_string(),
                created_at: 100,
                expires_at: Some(1500),
            },
        );

        let drained = state.drain_expired(1000);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].0, "198.51.100.1");
        assert_eq!(drained[0].1.rule_id, "rule_old");

        assert_eq!(state.total_rules_count(), 1);
        assert!(state.rules.contains_key("198.51.100.2"));
    }

    #[test]
    fn test_atomic_file_persistence() {
        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir =
            std::env::temp_dir().join(format!("fwbull_test_state_{}_{}", std::process::id(), unique_id));
        let state_path = temp_dir.join("rules.json");

        let mut state = CloudflareEdgeState::new();
        state.add_rule(
            "203.0.113.5",
            EdgeRuleEntry {
                target_type: "zone".to_string(),
                target_id: "zone_x".to_string(),
                rule_id: "rule_xxx".to_string(),
                created_at: 100,
                expires_at: None,
            },
        );

        state
            .save_to_file(&state_path)
            .expect("failed to save state");
        assert!(state_path.exists());

        let loaded = CloudflareEdgeState::load_from_file(&state_path);
        assert_eq!(loaded.total_rules_count(), 1);
        assert_eq!(
            loaded.rules.get("203.0.113.5").unwrap()[0].rule_id,
            "rule_xxx"
        );

        // Clean up
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
