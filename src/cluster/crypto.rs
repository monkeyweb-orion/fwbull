/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

pub const CLUSTER_PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketVerifyError {
    #[error("Invalid protocol version: expected {expected}, got {got}")]
    VersionMismatch { expected: u8, got: u8 },
    #[error("Invalid HMAC signature")]
    InvalidSignature,
    #[error("Clock skew exceeded: message timestamp {timestamp} differs by {diff_secs}s from current time (max allowed {max_skew_secs}s)")]
    ClockSkewExceeded {
        timestamp: u64,
        diff_secs: u64,
        max_skew_secs: u64,
    },
    #[error("Serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClusterAction {
    TempBan {
        ip: IpAddr,
        service: String,
        #[serde(default)]
        ports: Vec<u16>,
        duration_secs: u64,
        reason: String,
    },
    PermanentBan {
        ip: IpAddr,
        service: String,
        #[serde(default)]
        ports: Vec<u16>,
        ban_count: usize,
        reason: String,
    },
    Unban {
        ip: IpAddr,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterMessage {
    pub version: u8,
    pub msg_id: String,
    pub node_id: String,
    pub timestamp: u64,
    pub action: ClusterAction,
}

impl ClusterMessage {
    pub fn new(node_id: impl Into<String>, action: ClusterAction) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let random_part: u32 = rand_simple();
        let msg_id = format!("{}-{}-{}", now, std::process::id(), random_part);
        Self {
            version: CLUSTER_PROTOCOL_VERSION,
            msg_id,
            node_id: node_id.into(),
            timestamp: now,
            action,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, PacketVerifyError> {
        serde_json::to_vec(self).map_err(|e| PacketVerifyError::Serialization(e.to_string()))
    }
}

fn rand_simple() -> u32 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    (now as u32) ^ (std::process::id() << 16)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedClusterPacket {
    pub message: ClusterMessage,
    pub signature: String,
}

impl SignedClusterPacket {
    pub fn sign(message: ClusterMessage, secret: &str) -> Self {
        let signature = compute_signature(&message, secret);
        Self { message, signature }
    }

    pub fn verify(
        &self,
        secret: &str,
        max_skew_secs: u64,
    ) -> Result<&ClusterMessage, PacketVerifyError> {
        if self.message.version != CLUSTER_PROTOCOL_VERSION {
            return Err(PacketVerifyError::VersionMismatch {
                expected: CLUSTER_PROTOCOL_VERSION,
                got: self.message.version,
            });
        }

        // Clock skew check
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let diff = now.abs_diff(self.message.timestamp);

        if max_skew_secs > 0 && diff > max_skew_secs {
            return Err(PacketVerifyError::ClockSkewExceeded {
                timestamp: self.message.timestamp,
                diff_secs: diff,
                max_skew_secs,
            });
        }

        // Constant-time HMAC signature check
        if !verify_signature_constant_time(&self.message, secret, &self.signature) {
            return Err(PacketVerifyError::InvalidSignature);
        }

        Ok(&self.message)
    }

    pub fn encode(&self) -> Result<Vec<u8>, PacketVerifyError> {
        serde_json::to_vec(self).map_err(|e| PacketVerifyError::Serialization(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PacketVerifyError> {
        serde_json::from_slice(bytes).map_err(|e| PacketVerifyError::Serialization(e.to_string()))
    }
}

fn compute_signature(message: &ClusterMessage, secret: &str) -> String {
    let payload = serde_json::to_vec(message).unwrap_or_default();
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC can take key of any size");
    mac.update(&payload);
    let result = mac.finalize();
    hex::encode(result.into_bytes())
}

fn verify_signature_constant_time(
    message: &ClusterMessage,
    secret: &str,
    signature_hex: &str,
) -> bool {
    let Ok(sig_bytes) = hex::decode(signature_hex) else {
        return false;
    };
    let payload = serde_json::to_vec(message).unwrap_or_default();
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(&payload);
    mac.verify_slice(&sig_bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_sign_and_verify_packet() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let action = ClusterAction::TempBan {
            ip,
            service: "sshd".to_string(),
            ports: vec![22],
            duration_secs: 3600,
            reason: "Brute force attack".to_string(),
        };

        let msg = ClusterMessage::new("node-alpha", action);
        let secret = "cluster_secret_key_testing_123";

        let packet = SignedClusterPacket::sign(msg, secret);
        assert!(packet.verify(secret, 30).is_ok());

        // Wrong secret
        assert_eq!(
            packet.verify("wrong_secret", 30),
            Err(PacketVerifyError::InvalidSignature)
        );

        // Encoding & decoding
        let encoded = packet.encode().unwrap();
        let decoded = SignedClusterPacket::decode(&encoded).unwrap();
        assert_eq!(decoded, packet);
        assert!(decoded.verify(secret, 30).is_ok());
    }

    #[test]
    fn test_clock_skew_rejection() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let action = ClusterAction::Unban {
            ip,
            reason: "Manual pardon".to_string(),
        };

        let mut msg = ClusterMessage::new("node-alpha", action);
        msg.timestamp = 1000; // Old timestamp
        let secret = "secret123";

        let packet = SignedClusterPacket::sign(msg, secret);
        let res = packet.verify(secret, 30);
        assert!(matches!(
            res,
            Err(PacketVerifyError::ClockSkewExceeded { .. })
        ));
    }
}
