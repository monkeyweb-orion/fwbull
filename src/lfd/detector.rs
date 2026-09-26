/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::CustomRuleConfig;
use regex::Regex;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailureEvent {
    pub service: String,
    pub ip: IpAddr,
    pub ports: Vec<u16>,
    pub reason: String,
}

pub struct AuthLogDetector {
    rules: Vec<AuthRule>,
}

struct AuthRule {
    service: String,
    regex: Regex,
    ports: Vec<u16>,
}

impl AuthLogDetector {
    pub fn new() -> Self {
        let rules = vec![
            // OpenSSH: Failed password for [invalid user] <username> from <ip> port <port> ssh2
            AuthRule {
                service: "sshd".to_string(),
                regex: Regex::new(r#"sshd(?:\[\d+\])?: Failed password for (?:invalid user )?\S+ from (?P<ip>\S+) port \d+"#)
                    .expect("Valid regex"),
                ports: vec![22],
            },
            // OpenSSH: Invalid user <username> from <ip> port <port>
            AuthRule {
                service: "sshd".to_string(),
                regex: Regex::new(r#"sshd(?:\[\d+\])?: Invalid user \S+ from (?P<ip>\S+) port \d+"#)
                    .expect("Valid regex"),
                ports: vec![22],
            },
            // OpenSSH: Connection closed/reset by authenticating user <username> <ip> port <port> [preauth]
            AuthRule {
                service: "sshd".to_string(),
                regex: Regex::new(r#"sshd(?:\[\d+\])?: (?:Connection closed|Connection reset|Received disconnect) by (?:authenticating |invalid )?user \S* (?P<ip>\S+) port \d+ \[preauth\]"#)
                    .expect("Valid regex"),
                ports: vec![22],
            },
            // OpenSSH: error: maximum authentication attempts exceeded for [invalid user] <username> from <ip>
            AuthRule {
                service: "sshd".to_string(),
                regex: Regex::new(r#"sshd(?:\[\d+\])?: error: maximum authentication attempts exceeded for (?:invalid user )?\S+ from (?P<ip>\S+) port \d+"#)
                    .expect("Valid regex"),
                ports: vec![22],
            },
            // Dovecot/Mail: auth failed: user=..., client=<ip>
            AuthRule {
                service: "dovecot".to_string(),
                regex: Regex::new(r#"dovecot: (?:pop3-login|imap-login): (?:Disconnected|Aborted login|Authentication failure):.*(?:rip|client)=(?P<ip>[0-9a-fA-F\.\:]+)"#)
                    .expect("Valid regex"),
                ports: vec![110, 143, 993, 995],
            },
            // Postfix: sasl authentication failure: client=...[<ip>]
            AuthRule {
                service: "postfix".to_string(),
                regex: Regex::new(r#"postfix\/smtpd(?:\[\d+\])?: warning: \S+\[(?P<ip>[0-9a-fA-F\.\:]+)\]: SASL \S+ authentication failed"#)
                    .expect("Valid regex"),
                ports: vec![25, 465, 587],
            },
            // Nginx / Apache 404 scanning or exploit probes (direct client IP)
            AuthRule {
                service: "web".to_string(),
                regex: Regex::new(r#"(?P<ip>[0-9a-fA-F\.\:]+) - - \[.*?\] "(?:GET|POST|HEAD) \S+ HTTP\/[0-9\.]+" (?:404|403) "#)
                    .expect("Valid regex"),
                ports: vec![80, 443],
            },
        ];

        Self { rules }
    }

    /// Create a detector configured specifically with custom rules for a watcher
    pub fn from_custom_rules(
        service_name: &str,
        default_ports: &[crate::config::PortRange],
        custom_rules: &[CustomRuleConfig],
    ) -> Result<Self, regex::Error> {
        let mut rules = Vec::new();
        let fallback_ports: Vec<u16> = default_ports.iter().flat_map(|p| p.ports()).collect();

        for rule in custom_rules {
            let re = Regex::new(&rule.regex)?;
            let ports: Vec<u16> = if !rule.ports.is_empty() {
                rule.ports.iter().flat_map(|p| p.ports()).collect()
            } else {
                fallback_ports.clone()
            };

            rules.push(AuthRule {
                service: format!("{}:{}", service_name, rule.name),
                regex: re,
                ports,
            });
        }
        Ok(Self { rules })
    }

    /// Process a single log line. Returns an `AuthFailureEvent` if a failure pattern is detected.
    /// Handles standard syslog/plain text lines as well as Docker JSON formatted log records.
    pub fn detect(&self, line: &str) -> Option<AuthFailureEvent> {
        let line_to_check: std::borrow::Cow<str> =
            if line.starts_with('{') && line.contains(r#""log""#) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    if let Some(log_str) = v.get("log").and_then(|l| l.as_str()) {
                        std::borrow::Cow::Owned(log_str.to_string())
                    } else {
                        std::borrow::Cow::Borrowed(line)
                    }
                } else {
                    std::borrow::Cow::Borrowed(line)
                }
            } else {
                std::borrow::Cow::Borrowed(line)
            };

        for rule in &self.rules {
            if let Some(caps) = rule.regex.captures(&line_to_check) {
                if let Some(ip_match) = caps.name("ip") {
                    if let Ok(ip) = IpAddr::from_str(ip_match.as_str()) {
                        return Some(AuthFailureEvent {
                            service: rule.service.clone(),
                            ip,
                            ports: rule.ports.clone(),
                            reason: line_to_check.trim().to_string(),
                        });
                    }
                }
            }
        }
        None
    }
}

impl Default for AuthLogDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_failed_password() {
        let detector = AuthLogDetector::new();
        let log = "Sep 10 20:15:32 server sshd[12345]: Failed password for root from 192.0.2.15 port 54321 ssh2";
        let event = detector.detect(log).unwrap();
        assert_eq!(event.service, "sshd");
        assert_eq!(event.ip, IpAddr::from_str("192.0.2.15").unwrap());
    }

    #[test]
    fn test_detect_invalid_user() {
        let detector = AuthLogDetector::new();
        let log =
            "Sep 10 20:15:35 server sshd[12346]: Invalid user admin from 203.0.113.88 port 43210";
        let event = detector.detect(log).unwrap();
        assert_eq!(event.service, "sshd");
        assert_eq!(event.ip, IpAddr::from_str("203.0.113.88").unwrap());
    }

    #[test]
    fn test_detect_connection_closed_preauth() {
        let detector = AuthLogDetector::new();
        let log = "Sep 10 20:15:40 server sshd[12347]: Connection closed by authenticating user root 198.51.100.99 port 60000 [preauth]";
        let event = detector.detect(log).unwrap();
        assert_eq!(event.service, "sshd");
        assert_eq!(event.ip, IpAddr::from_str("198.51.100.99").unwrap());
    }

    #[test]
    fn test_ignore_normal_log() {
        let detector = AuthLogDetector::new();
        let log = "Sep 10 20:15:50 server sshd[12348]: Accepted publickey for ubuntu from 192.168.1.10 port 52222 ssh2";
        assert!(detector.detect(log).is_none());
    }

    #[test]
    fn test_custom_rules_detection() {
        let custom_rules = vec![
            CustomRuleConfig {
                name: "wp-login".to_string(),
                regex: r#"(?P<ip>\S+) - - \[.*?\] "POST /wp-login\.php"#.to_string(),
                ports: vec![crate::config::PortRange::single(80)],
            },
            CustomRuleConfig {
                name: "ftp-auth".to_string(),
                regex: r#"USER \S+ \(Login failed\): .* \[(?P<ip>[0-9\.]+)\]"#.to_string(),
                ports: vec![crate::config::PortRange::single(21)],
            },
        ];

        let default_ports = vec![
            crate::config::PortRange::single(80),
            crate::config::PortRange::single(443),
        ];
        let detector =
            AuthLogDetector::from_custom_rules("custom-watcher", &default_ports, &custom_rules)
                .unwrap();

        let nginx_log = r#"198.51.100.77 - - [11/Sep/2026:20:00:00 +0000] "POST /wp-login.php HTTP/1.1" 200 4524"#;
        let event = detector.detect(nginx_log).unwrap();
        assert_eq!(event.service, "custom-watcher:wp-login");
        assert_eq!(event.ip, IpAddr::from_str("198.51.100.77").unwrap());
        assert_eq!(event.ports, vec![80]);

        let ftp_log = r#"Sep 11 20:01:00 server proftpd[5432]: USER testuser (Login failed): Incorrect password. [203.0.113.55]"#;
        let event = detector.detect(ftp_log).unwrap();
        assert_eq!(event.service, "custom-watcher:ftp-auth");
        assert_eq!(event.ip, IpAddr::from_str("203.0.113.55").unwrap());
        assert_eq!(event.ports, vec![21]);
    }

    #[test]
    fn test_docker_json_log_detection() {
        let detector = AuthLogDetector::new();
        let docker_json_log = r#"{"log":"Sep 10 20:15:32 server sshd[12345]: Failed password for root from 198.51.100.42 port 54321 ssh2\n","stream":"stdout","time":"2026-09-10T20:15:32.123456789Z"}"#;
        let event = detector.detect(docker_json_log).unwrap();
        assert_eq!(event.service, "sshd");
        assert_eq!(event.ip, IpAddr::from_str("198.51.100.42").unwrap());
    }

    #[test]
    fn test_unauthenticated_proxy_headers_ignored() {
        let detector = AuthLogDetector::new();
        let proxy_log = r#"traefik: X-Forwarded-For: "198.51.100.99" - GET /admin 403"#;
        // Default detector MUST NOT extract untrusted X-Forwarded-For headers to prevent IP spoofing DoS
        assert!(detector.detect(proxy_log).is_none());
    }

    #[test]
    fn test_direct_web_log_detection() {
        let detector = AuthLogDetector::new();
        let web_log = r#"198.51.100.99 - - [10/Sep/2026:20:15:32 +0000] "GET /wp-admin.php HTTP/1.1" 404 1234"#;
        let event = detector.detect(web_log).unwrap();
        assert_eq!(event.service, "web");
        assert_eq!(event.ip, IpAddr::from_str("198.51.100.99").unwrap());
        assert_eq!(event.ports, vec![80, 443]);
    }
}
