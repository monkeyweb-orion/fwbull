/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PortRangeError {
    #[error("Port out of range (1-65535): {0}")]
    OutOfRange(u32),
    #[error("Invalid port or range format: {0}")]
    InvalidFormat(String),
    #[error("Start port {0} cannot be greater than end port {1}")]
    InvalidRange(u16, u16),
}

/// Represents either a single port (e.g. 80) or a port range (e.g. 8000-8080).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub fn range(start: u16, end: u16) -> Result<Self, PortRangeError> {
        if start == 0 {
            return Err(PortRangeError::OutOfRange(0));
        }
        if start > end {
            return Err(PortRangeError::InvalidRange(start, end));
        }
        Ok(Self { start, end })
    }

    pub fn start(&self) -> u16 {
        self.start
    }

    pub fn end(&self) -> u16 {
        self.end
    }

    pub fn is_single(&self) -> bool {
        self.start == self.end
    }

    /// Iterator over all ports in this range (inclusive)
    pub fn ports(&self) -> std::ops::RangeInclusive<u16> {
        self.start..=self.end
    }

    /// Formats for nftables rule syntax (e.g. "80" or "8000-8080")
    pub fn to_nft_string(&self) -> String {
        if self.is_single() {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_single() {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl FromStr for PortRange {
    type Err = PortRangeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some((start_s, end_s)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':'))
        {
            let start = start_s
                .trim()
                .parse::<u16>()
                .map_err(|_| PortRangeError::InvalidFormat(s.to_string()))?;
            let end = end_s
                .trim()
                .parse::<u16>()
                .map_err(|_| PortRangeError::InvalidFormat(s.to_string()))?;
            PortRange::range(start, end)
        } else {
            let port = trimmed
                .parse::<u16>()
                .map_err(|_| PortRangeError::InvalidFormat(s.to_string()))?;
            if port == 0 {
                return Err(PortRangeError::OutOfRange(0));
            }
            Ok(PortRange::single(port))
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if self.is_single() {
            serializer.serialize_u16(self.start)
        } else {
            serializer.serialize_str(&self.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum PortHelper {
            Int(u16),
            Str(String),
        }

        match PortHelper::deserialize(deserializer)? {
            PortHelper::Int(p) => {
                if p == 0 {
                    Err(serde::de::Error::custom("Port 0 is invalid"))
                } else {
                    Ok(PortRange::single(p))
                }
            }
            PortHelper::Str(s) => PortRange::from_str(&s).map_err(serde::de::Error::custom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_port() {
        let p = PortRange::from_str("80").unwrap();
        assert_eq!(p.start(), 80);
        assert_eq!(p.end(), 80);
        assert!(p.is_single());
        assert_eq!(p.to_nft_string(), "80");
    }

    #[test]
    fn test_port_range_dash() {
        let p = PortRange::from_str("8000-8080").unwrap();
        assert_eq!(p.start(), 8000);
        assert_eq!(p.end(), 8080);
        assert!(!p.is_single());
        assert_eq!(p.to_nft_string(), "8000-8080");
    }

    #[test]
    fn test_port_range_colon() {
        let p = PortRange::from_str("3000:3050").unwrap();
        assert_eq!(p.start(), 3000);
        assert_eq!(p.end(), 3050);
        assert_eq!(p.to_nft_string(), "3000-3050");
    }

    #[test]
    fn test_invalid_range() {
        assert!(PortRange::from_str("8080-8000").is_err());
        assert!(PortRange::from_str("0").is_err());
        assert!(PortRange::from_str("invalid").is_err());
    }
}
