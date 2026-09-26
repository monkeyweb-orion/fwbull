/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use regex::Regex;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortscanEvent {
    pub src_ip: IpAddr,
    pub dst_port: u16,
    pub proto: &'static str,
}

pub struct PortscanDetector {
    prefix: String,
    regex: Regex,
}

impl PortscanDetector {
    pub fn new(prefix: &str) -> Self {
        // Kernel log typical format:
        // "fwbull-scan: IN=eth0 OUT= MAC=... SRC=192.0.2.45 DST=192.168.1.10 ... PROTO=TCP SPT=54321 DPT=3389 ..."
        let pattern = format!(
            r#"{}.*SRC=(?P<src>\S+).*PROTO=(?P<proto>\S+).*DPT=(?P<dpt>\d+)"#,
            regex::escape(prefix)
        );
        let regex = Regex::new(&pattern).expect("Valid portscan regex");

        Self {
            prefix: prefix.to_string(),
            regex,
        }
    }

    /// Detect a portscan event from a kernel/syslog line
    pub fn detect(&self, line: &str) -> Option<PortscanEvent> {
        if !line.contains(&self.prefix) {
            return None;
        }

        if let Some(caps) = self.regex.captures(line) {
            let src_str = caps.name("src")?.as_str();
            let dpt_str = caps.name("dpt")?.as_str();
            let proto_str = caps.name("proto")?.as_str();

            if let (Ok(src_ip), Ok(dst_port)) = (IpAddr::from_str(src_str), dpt_str.parse::<u16>())
            {
                let proto = if proto_str.eq_ignore_ascii_case("TCP") {
                    "TCP"
                } else {
                    "UDP"
                };

                return Some(PortscanEvent {
                    src_ip,
                    dst_port,
                    proto,
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_portscan_event() {
        let detector = PortscanDetector::new("fwbull-scan: ");
        let log = "Sep 10 21:00:10 host kernel: [ 123.456] fwbull-scan: IN=eth0 OUT= MAC=52:54:00:12:34:56 SRC=198.51.100.77 DST=192.168.1.200 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=12345 DF PROTO=TCP SPT=43210 DPT=3389 WINDOW=64240 SYN URGP=0";

        let event = detector.detect(log).unwrap();
        assert_eq!(event.src_ip, IpAddr::from_str("198.51.100.77").unwrap());
        assert_eq!(event.dst_port, 3389);
        assert_eq!(event.proto, "TCP");
    }

    #[test]
    fn test_ignore_other_drops() {
        let detector = PortscanDetector::new("fwbull-scan: ");
        let log = "Sep 10 21:00:12 host kernel: fwbull-drop: IN=eth0 OUT= SRC=192.0.2.1 DST=192.168.1.200 PROTO=ICMP";
        assert!(detector.detect(log).is_none());
    }
}
