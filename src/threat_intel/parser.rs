/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use ipnet::IpNet;
use std::net::IpAddr;
use std::str::FromStr;

pub struct FeedParser;

impl FeedParser {
    /// Parse raw text content from blocklist feeds into separate IPv4 and IPv6 subnet lists.
    pub fn parse_feed_content(content: &str) -> (Vec<IpNet>, Vec<IpNet>, Vec<String>) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut warnings = Vec::new();

        for (line_num, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }

            // Strip trailing comments starting with ; or #
            let token_part = line.split([';', '#']).next().unwrap_or("").trim();
            if token_part.is_empty() {
                continue;
            }

            // Take the first whitespace-separated token (handles formats like "1.2.3.4/24 SBL123")
            let raw_ip = token_part.split_whitespace().next().unwrap_or("").trim();
            if raw_ip.is_empty() {
                continue;
            }

            if let Ok(net) = IpNet::from_str(raw_ip) {
                match net {
                    IpNet::V4(_) => v4.push(net),
                    IpNet::V6(_) => v6.push(net),
                }
            } else if let Ok(addr) = raw_ip.parse::<IpAddr>() {
                let net = IpNet::from(addr);
                match net {
                    IpNet::V4(_) => v4.push(net),
                    IpNet::V6(_) => v6.push(net),
                }
            } else {
                warnings.push(format!(
                    "Line {}: Unrecognized IP/CIDR token '{}'",
                    line_num + 1,
                    raw_ip
                ));
            }
        }

        (v4, v6, warnings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_spamhaus_format() {
        let sample = r#"
; Spamhaus DROP List 2026/09/13
; https://www.spamhaus.org/drop/drop.txt
;
198.51.100.0/24 ; SBL123456
203.0.113.0/23 ; SBL654321
# Some comment
192.0.2.1 ; SBL999999 single IP
"#;
        let (v4, v6, warns) = FeedParser::parse_feed_content(sample);
        assert!(warns.is_empty());
        assert_eq!(v4.len(), 3);
        assert_eq!(v6.len(), 0);
        assert_eq!(v4[0], "198.51.100.0/24".parse::<IpNet>().unwrap());
        assert_eq!(v4[1], "203.0.113.0/23".parse::<IpNet>().unwrap());
        assert_eq!(v4[2], "192.0.2.1/32".parse::<IpNet>().unwrap());
    }

    #[test]
    fn test_parse_mixed_ipv4_and_ipv6() {
        let sample = r#"
198.51.100.0/24
2001:db8::/32 # Documentation IPv6
203.0.113.5
invalid_token_here
"#;
        let (v4, v6, warns) = FeedParser::parse_feed_content(sample);
        assert_eq!(v4.len(), 2);
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0], "2001:db8::/32".parse::<IpNet>().unwrap());
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains("invalid_token_here"));
    }
}
