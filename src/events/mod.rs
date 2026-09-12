pub mod bus;
pub mod webhook;
pub mod script;
pub mod ipc;

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SecurityEvent {
    TempBan {
        ip: IpAddr,
        service: String,
        #[serde(default)]
        ports: Vec<u16>,
        duration_secs: u64,
        reason: String,
        timestamp: u64,
    },
    PermanentBan {
        ip: IpAddr,
        service: String,
        #[serde(default)]
        ports: Vec<u16>,
        ban_count: usize,
        reason: String,
        timestamp: u64,
    },
    Unban {
        ip: IpAddr,
        reason: String,
        timestamp: u64,
    },
    Portscan {
        ip: IpAddr,
        ports: Vec<u16>,
        duration_secs: u64,
        reason: String,
        timestamp: u64,
    },
    DynDnsUpdated {
        host: String,
        added_ips: Vec<IpAddr>,
        removed_ips: Vec<IpAddr>,
        active_ips: Vec<IpAddr>,
        timestamp: u64,
    },
    ExploitDetected {
        path: String,
        file_type: String,
        quarantined: bool,
        reason: String,
        timestamp: u64,
    },
}

impl SecurityEvent {
    pub fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn exploit_detected(
        path: impl Into<String>,
        file_type: impl Into<String>,
        quarantined: bool,
        reason: impl Into<String>,
    ) -> Self {
        Self::ExploitDetected {
            path: path.into(),
            file_type: file_type.into(),
            quarantined,
            reason: reason.into(),
            timestamp: Self::current_timestamp(),
        }
    }

    pub fn temp_ban(ip: IpAddr, service: impl Into<String>, duration_secs: u64, reason: impl Into<String>) -> Self {
        Self::temp_ban_with_ports(ip, service, Vec::new(), duration_secs, reason)
    }

    pub fn temp_ban_with_ports(
        ip: IpAddr,
        service: impl Into<String>,
        ports: Vec<u16>,
        duration_secs: u64,
        reason: impl Into<String>,
    ) -> Self {
        Self::TempBan {
            ip,
            service: service.into(),
            ports,
            duration_secs,
            reason: reason.into(),
            timestamp: Self::current_timestamp(),
        }
    }

    pub fn permanent_ban(ip: IpAddr, service: impl Into<String>, ban_count: usize, reason: impl Into<String>) -> Self {
        Self::permanent_ban_with_ports(ip, service, Vec::new(), ban_count, reason)
    }

    pub fn permanent_ban_with_ports(
        ip: IpAddr,
        service: impl Into<String>,
        ports: Vec<u16>,
        ban_count: usize,
        reason: impl Into<String>,
    ) -> Self {
        Self::PermanentBan {
            ip,
            service: service.into(),
            ports,
            ban_count,
            reason: reason.into(),
            timestamp: Self::current_timestamp(),
        }
    }

    pub fn unban(ip: IpAddr, reason: impl Into<String>) -> Self {
        Self::Unban {
            ip,
            reason: reason.into(),
            timestamp: Self::current_timestamp(),
        }
    }

    pub fn portscan(ip: IpAddr, ports: Vec<u16>, duration_secs: u64, reason: impl Into<String>) -> Self {
        Self::Portscan {
            ip,
            ports,
            duration_secs,
            reason: reason.into(),
            timestamp: Self::current_timestamp(),
        }
    }

    pub fn dyndns_updated(
        host: impl Into<String>,
        added_ips: Vec<IpAddr>,
        removed_ips: Vec<IpAddr>,
        active_ips: Vec<IpAddr>,
    ) -> Self {
        Self::DynDnsUpdated {
            host: host.into(),
            added_ips,
            removed_ips,
            active_ips,
            timestamp: Self::current_timestamp(),
        }
    }

    pub fn action_name(&self) -> &'static str {
        match self {
            Self::TempBan { .. } => "temp_ban",
            Self::PermanentBan { .. } => "permanent_ban",
            Self::Unban { .. } => "unban",
            Self::Portscan { .. } => "portscan",
            Self::DynDnsUpdated { .. } => "dyndns_updated",
            Self::ExploitDetected { .. } => "exploit_detected",
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::TempBan { ip, .. }
            | Self::PermanentBan { ip, .. }
            | Self::Unban { ip, .. }
            | Self::Portscan { ip, .. } => Some(*ip),
            Self::DynDnsUpdated { .. } | Self::ExploitDetected { .. } => None,
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            Self::TempBan { reason, .. }
            | Self::PermanentBan { reason, .. }
            | Self::Unban { reason, .. }
            | Self::Portscan { reason, .. }
            | Self::ExploitDetected { reason, .. } => reason,
            Self::DynDnsUpdated { host, .. } => host,
        }
    }

    pub fn service(&self) -> &str {
        match self {
            Self::TempBan { service, .. } | Self::PermanentBan { service, .. } => service,
            Self::Portscan { .. } => "portscan",
            Self::Unban { .. } => "general",
            Self::DynDnsUpdated { .. } => "dyndns",
            Self::ExploitDetected { .. } => "dirwatch",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_security_event_serialization() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 25));
        let event = SecurityEvent::temp_ban(ip, "sshd", 3600, "Brute force attack");

        let json_str = serde_json::to_string(&event).unwrap();
        assert!(json_str.contains("\"action\":\"temp_ban\""));
        assert!(json_str.contains("\"ip\":\"198.51.100.25\""));
        assert!(json_str.contains("\"service\":\"sshd\""));
        assert!(json_str.contains("\"duration_secs\":3600"));

        let deserialized: SecurityEvent = serde_json::from_str(&json_str).unwrap();
        assert_eq!(deserialized, event);
    }

    #[tokio::test]
    async fn test_event_bus_broadcast() {
        let bus = bus::EventBus::new(10);
        let mut sub1 = bus.subscribe();
        let mut sub2 = bus.subscribe();

        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        let event = SecurityEvent::permanent_ban(ip, "wp-login", 3, "Repeated offender");

        bus.publish(event.clone());

        let ev1 = sub1.recv().await.unwrap();
        let ev2 = sub2.recv().await.unwrap();

        assert_eq!(ev1, event);
        assert_eq!(ev2, event);
    }

    #[test]
    fn test_script_dispatcher_formatting() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let event = SecurityEvent::temp_ban(ip, "dovecot", 1800, "IMAP auth fail");

        let dispatcher = script::ScriptDispatcher::new(
            Some("/usr/local/bin/alert.sh --ip {ip} --service {service} --reason '{reason}'".to_string()),
            None,
            None,
            5,
            10,
        );

        let template = dispatcher.get_command_template(&event).unwrap();
        let formatted = dispatcher.format_command(template, &event);

        assert_eq!(
            formatted,
            "/usr/local/bin/alert.sh --ip 192.0.2.1 --service dovecot --reason 'IMAP auth fail'"
        );
    }

    #[test]
    fn test_webhook_dispatcher_filter() {
        let dispatcher = webhook::WebhookDispatcher::new(
            "https://example.com/webhook".to_string(),
            vec!["permanent_ban".to_string(), "portscan".to_string()],
            5,
        );

        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let temp_event = SecurityEvent::temp_ban(ip, "ssh", 3600, "fail");
        let perm_event = SecurityEvent::permanent_ban(ip, "ssh", 4, "escalated");

        assert!(!dispatcher.should_dispatch(&temp_event));
        assert!(dispatcher.should_dispatch(&perm_event));
    }
}

