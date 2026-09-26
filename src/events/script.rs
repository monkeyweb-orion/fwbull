/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::events::SecurityEvent;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

pub const DEFAULT_MAX_CONCURRENT_SCRIPTS: usize = 5;
pub const DEFAULT_SCRIPT_TIMEOUT_SECS: u64 = 10;

#[derive(Clone)]
pub struct ScriptDispatcher {
    on_ban: Option<String>,
    on_unban: Option<String>,
    on_portscan: Option<String>,
    on_process: Option<String>,
    semaphore: Arc<Semaphore>,
    timeout_secs: u64,
}

impl ScriptDispatcher {
    pub fn new(
        on_ban: Option<String>,
        on_unban: Option<String>,
        on_portscan: Option<String>,
        on_process: Option<String>,
        max_concurrent: usize,
        timeout_secs: u64,
    ) -> Self {
        let max_concurrent = if max_concurrent == 0 {
            DEFAULT_MAX_CONCURRENT_SCRIPTS
        } else {
            max_concurrent
        };
        let timeout_secs = if timeout_secs == 0 {
            DEFAULT_SCRIPT_TIMEOUT_SECS
        } else {
            timeout_secs
        };

        Self {
            on_ban,
            on_unban,
            on_portscan,
            on_process,
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            timeout_secs,
        }
    }

    pub fn get_command_template(&self, event: &SecurityEvent) -> Option<&str> {
        match event {
            SecurityEvent::TempBan { .. } | SecurityEvent::PermanentBan { .. } => {
                self.on_ban.as_deref()
            }
            SecurityEvent::Unban { .. } => self.on_unban.as_deref(),
            SecurityEvent::Portscan { .. } => self.on_portscan.as_deref(),
            SecurityEvent::ProcessAlert { .. } => self.on_process.as_deref(),
            SecurityEvent::DynDnsUpdated { .. }
            | SecurityEvent::ExploitDetected { .. }
            | SecurityEvent::ClusterSync { .. }
            | SecurityEvent::PortKnock { .. } => None,
        }
    }

    pub fn sanitize_placeholder_value(val: &str) -> String {
        let mut out = String::with_capacity(val.len() * 2);
        for c in val.chars() {
            match c {
                ';' | '&' | '|' | '`' | '$' | '(' | ')' | '<' | '>' | '\\' | '"' | '\'' | '\n'
                | '\r' => {
                    out.push('\\');
                    out.push(c);
                }
                '\0' => {} // Strip null bytes
                _ => out.push(c),
            }
        }
        out
    }

    pub fn format_command(&self, template: &str, event: &SecurityEvent) -> String {
        let ip_str = Self::sanitize_placeholder_value(
            &event.ip().map(|i| i.to_string()).unwrap_or_default(),
        );
        let service_str = Self::sanitize_placeholder_value(event.service());
        let reason_str = Self::sanitize_placeholder_value(event.reason());
        let action_str = Self::sanitize_placeholder_value(event.action_name());
        let ports_str = Self::sanitize_placeholder_value(&event.ports_string());
        let timestamp_str = Self::sanitize_placeholder_value(&event.timestamp().to_string());

        let mut formatted = template
            .replace("{ip}", &ip_str)
            .replace("{service}", &service_str)
            .replace("{reason}", &reason_str)
            .replace("{action}", &action_str)
            .replace("{ports}", &ports_str)
            .replace("{timestamp}", &timestamp_str);

        if let SecurityEvent::ProcessAlert {
            pid,
            name,
            exe_path,
            username,
            killed,
            ..
        } = event
        {
            let pid_str = Self::sanitize_placeholder_value(&pid.to_string());
            let name_str = Self::sanitize_placeholder_value(name);
            let exe_str = Self::sanitize_placeholder_value(exe_path);
            let user_str = Self::sanitize_placeholder_value(username);
            let killed_str = Self::sanitize_placeholder_value(&killed.to_string());

            formatted = formatted
                .replace("{pid}", &pid_str)
                .replace("{name}", &name_str)
                .replace("{exe}", &exe_str)
                .replace("{exe_path}", &exe_str)
                .replace("{user}", &user_str)
                .replace("{username}", &user_str)
                .replace("{killed}", &killed_str);
        }

        formatted
    }

    pub async fn dispatch(&self, event: SecurityEvent) {
        let template = match self.get_command_template(&event) {
            Some(t) if !t.trim().is_empty() => t.to_string(),
            _ => return,
        };

        let cmd_str = self.format_command(&template, &event);
        let sem = self.semaphore.clone();
        let timeout_duration = Duration::from_secs(self.timeout_secs);

        tokio::spawn(async move {
            let permit = match sem.try_acquire() {
                Ok(p) => p,
                Err(_) => {
                    warn!(
                        "Script concurrency limit reached. Waiting for available permit to run: {}",
                        cmd_str
                    );
                    match sem.acquire().await {
                        Ok(p) => p,
                        Err(e) => {
                            error!("Failed to acquire script semaphore: {}", e);
                            return;
                        }
                    }
                }
            };

            let payload_json = serde_json::to_string(&event).unwrap_or_default();
            debug!("Executing script hook: {}", cmd_str);

            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(&cmd_str);
            cmd.env("FWBULL_EVENT_ACTION", event.action_name());
            cmd.env(
                "FWBULL_EVENT_IP",
                event.ip().map(|i| i.to_string()).unwrap_or_default(),
            );
            cmd.env("FWBULL_EVENT_SERVICE", event.service());
            cmd.env("FWBULL_EVENT_REASON", event.reason());
            cmd.env("FWBULL_EVENT_PORTS", event.ports_string());
            cmd.env("FWBULL_EVENT_TIMESTAMP", event.timestamp().to_string());
            cmd.env("FWBULL_EVENT_PAYLOAD", payload_json);

            if let SecurityEvent::ProcessAlert {
                pid,
                name,
                exe_path,
                username,
                killed,
                ..
            } = &event
            {
                cmd.env("FWBULL_EVENT_PID", pid.to_string());
                cmd.env("FWBULL_EVENT_PROCESS_NAME", name);
                cmd.env("FWBULL_EVENT_EXE_PATH", exe_path);
                cmd.env("FWBULL_EVENT_USERNAME", username);
                cmd.env("FWBULL_EVENT_KILLED", killed.to_string());
            }

            let child_fut = cmd.output();
            match timeout(timeout_duration, child_fut).await {
                Ok(Ok(output)) => {
                    if output.status.success() {
                        info!("Script hook executed successfully: {}", cmd_str);
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        if !stdout.trim().is_empty() {
                            debug!("Script hook stdout: {}", stdout.trim());
                        }
                    } else {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        warn!(
                            "Script hook '{}' exited with status {}: {}",
                            cmd_str, output.status, stderr
                        );
                    }
                }
                Ok(Err(e)) => {
                    error!("Failed to spawn script hook '{}': {}", cmd_str, e);
                }
                Err(_) => {
                    warn!(
                        "Script hook '{}' timed out after {:?}. Aborted.",
                        cmd_str, timeout_duration
                    );
                }
            }

            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_sanitize_placeholder_value() {
        assert_eq!(
            ScriptDispatcher::sanitize_placeholder_value("normal_service"),
            "normal_service"
        );
        assert_eq!(
            ScriptDispatcher::sanitize_placeholder_value("; rm -rf / ;"),
            "\\; rm -rf / \\;"
        );
        assert_eq!(
            ScriptDispatcher::sanitize_placeholder_value("$(whoami) `id` | &"),
            "\\$\\(whoami\\) \\`id\\` \\| \\&"
        );
        assert_eq!(
            ScriptDispatcher::sanitize_placeholder_value("user's \"test\" input\n"),
            "user\\'s \\\"test\\\" input\\\n"
        );
    }

    #[test]
    fn test_format_command_with_dangerous_reason() {
        let dispatcher = ScriptDispatcher::new(
            Some("python3 /etc/fwbull/plugins/alert.py --ip {ip} --reason '{reason}'".to_string()),
            None,
            None,
            None,
            5,
            10,
        );

        let event = SecurityEvent::TempBan {
            ip: std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            service: "sshd".to_string(),
            ports: vec![22],
            duration_secs: 3600,
            reason: "Brute-force; cat /etc/shadow > /tmp/pwned #".to_string(),
            timestamp: 1600000000,
        };

        let formatted = dispatcher.format_command(dispatcher.on_ban.as_ref().unwrap(), &event);
        assert!(formatted.contains("198.51.100.1"));
        assert!(formatted.contains("Brute-force\\; cat /etc/shadow \\> /tmp/pwned #"));
    }
}
