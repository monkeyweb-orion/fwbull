use regex::Regex;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailureEvent {
    pub service: &'static str,
    pub ip: IpAddr,
    pub reason: String,
}

pub struct AuthLogDetector {
    rules: Vec<AuthRule>,
}

struct AuthRule {
    service: &'static str,
    regex: Regex,
}

impl AuthLogDetector {
    pub fn new() -> Self {
        let rules = vec![
            // OpenSSH: Failed password for [invalid user] <username> from <ip> port <port> ssh2
            AuthRule {
                service: "sshd",
                regex: Regex::new(r#"sshd(?:\[\d+\])?: Failed password for (?:invalid user )?\S+ from (?P<ip>\S+) port \d+"#)
                    .expect("Valid regex"),
            },
            // OpenSSH: Invalid user <username> from <ip> port <port>
            AuthRule {
                service: "sshd",
                regex: Regex::new(r#"sshd(?:\[\d+\])?: Invalid user \S+ from (?P<ip>\S+) port \d+"#)
                    .expect("Valid regex"),
            },
            // OpenSSH: Connection closed/reset by authenticating user <username> <ip> port <port> [preauth]
            AuthRule {
                service: "sshd",
                regex: Regex::new(r#"sshd(?:\[\d+\])?: (?:Connection closed|Connection reset|Received disconnect) by (?:authenticating |invalid )?user \S* (?P<ip>\S+) port \d+ \[preauth\]"#)
                    .expect("Valid regex"),
            },
            // OpenSSH: error: maximum authentication attempts exceeded for [invalid user] <username> from <ip>
            AuthRule {
                service: "sshd",
                regex: Regex::new(r#"sshd(?:\[\d+\])?: error: maximum authentication attempts exceeded for (?:invalid user )?\S+ from (?P<ip>\S+) port \d+"#)
                    .expect("Valid regex"),
            },
            // Dovecot/Mail: auth failed: user=..., client=<ip>
            AuthRule {
                service: "dovecot",
                regex: Regex::new(r#"dovecot: (?:pop3-login|imap-login): (?:Disconnected|Aborted login|Authentication failure):.*(?:rip|client)=(?P<ip>[0-9a-fA-F\.\:]+)"#)
                    .expect("Valid regex"),
            },
            // Postfix: sasl authentication failure: client=...[<ip>]
            AuthRule {
                service: "postfix",
                regex: Regex::new(r#"postfix\/smtpd(?:\[\d+\])?: warning: \S+\[(?P<ip>[0-9a-fA-F\.\:]+)\]: SASL \S+ authentication failed"#)
                    .expect("Valid regex"),
            },
            // Nginx / Apache 404 scanning or exploit probes
            AuthRule {
                service: "web",
                regex: Regex::new(r#"(?P<ip>[0-9a-fA-F\.\:]+) - - \[.*?\] "(?:GET|POST|HEAD) \S+ HTTP\/[0-9\.]+" (?:404|403) "#)
                    .expect("Valid regex"),
            },
        ];

        Self { rules }
    }

    /// Process a single log line. Returns an `AuthFailureEvent` if a failure pattern is detected.
    pub fn detect(&self, line: &str) -> Option<AuthFailureEvent> {
        for rule in &self.rules {
            if let Some(caps) = rule.regex.captures(line) {
                if let Some(ip_match) = caps.name("ip") {
                    if let Ok(ip) = IpAddr::from_str(ip_match.as_str()) {
                        return Some(AuthFailureEvent {
                            service: rule.service,
                            ip,
                            reason: line.trim().to_string(),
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
        let log = "Sep 10 20:15:35 server sshd[12346]: Invalid user admin from 203.0.113.88 port 43210";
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
}
