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
    semaphore: Arc<Semaphore>,
    timeout_secs: u64,
}

impl ScriptDispatcher {
    pub fn new(
        on_ban: Option<String>,
        on_unban: Option<String>,
        on_portscan: Option<String>,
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
            SecurityEvent::DynDnsUpdated { .. }
            | SecurityEvent::ExploitDetected { .. }
            | SecurityEvent::ProcessAlert { .. }
            | SecurityEvent::ClusterSync { .. }
            | SecurityEvent::PortKnock { .. } => None,
        }
    }

    pub fn format_command(&self, template: &str, event: &SecurityEvent) -> String {
        let ip_str = event.ip().map(|i| i.to_string()).unwrap_or_default();
        let service_str = event.service();
        let reason_str = event.reason();
        let action_str = event.action_name();
        let ports_str = event.ports_string();
        let timestamp_str = event.timestamp().to_string();

        template
            .replace("{ip}", &ip_str)
            .replace("{service}", service_str)
            .replace("{reason}", reason_str)
            .replace("{action}", action_str)
            .replace("{ports}", &ports_str)
            .replace("{timestamp}", &timestamp_str)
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
            cmd.env("FWBULL_EVENT_IP", event.ip().map(|i| i.to_string()).unwrap_or_default());
            cmd.env("FWBULL_EVENT_SERVICE", event.service());
            cmd.env("FWBULL_EVENT_REASON", event.reason());
            cmd.env("FWBULL_EVENT_PORTS", event.ports_string());
            cmd.env("FWBULL_EVENT_TIMESTAMP", event.timestamp().to_string());
            cmd.env("FWBULL_EVENT_PAYLOAD", payload_json);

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
