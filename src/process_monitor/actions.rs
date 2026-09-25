/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::inspector::ProcessAnomaly;
use crate::config::ProcessMonitorConfig;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use tracing::{error, info, warn};

pub struct ProcessActionHandler {
    event_bus: Option<EventBus>,
}

impl ProcessActionHandler {
    pub fn new(event_bus: Option<EventBus>) -> Self {
        Self { event_bus }
    }

    /// Execute configured action for a detected process anomaly
    pub fn handle_anomaly(&self, anomaly: &ProcessAnomaly, config: &ProcessMonitorConfig) -> bool {
        let action = config.action.to_lowercase();
        let should_kill = action == "kill";

        warn!(
            pid = anomaly.pid,
            exe = %anomaly.exe_path,
            user = %anomaly.username,
            reason = %anomaly.reason,
            action = %action,
            "🚨 [ProcessMonitor] Process anomaly detected: {} (PID: {}, User: {})",
            anomaly.reason,
            anomaly.pid,
            anomaly.username
        );

        let mut killed = false;

        if should_kill {
            #[cfg(unix)]
            {
                let res = unsafe { libc::kill(anomaly.pid as libc::pid_t, libc::SIGKILL) };
                if res == 0 {
                    info!(
                        pid = anomaly.pid,
                        exe = %anomaly.exe_path,
                        "🔪 [ProcessMonitor] Process terminated via SIGKILL successfully"
                    );
                    killed = true;
                } else {
                    let err = std::io::Error::last_os_error();
                    error!(
                        pid = anomaly.pid,
                        error = %err,
                        "Failed to terminate anomalous process via SIGKILL"
                    );
                }
            }
        }

        // Emit SecurityEvent if event bus is available and action is alert or kill
        if let Some(bus) = &self.event_bus {
            let event = SecurityEvent::ProcessAlert {
                pid: anomaly.pid,
                name: anomaly.name.clone(),
                exe_path: anomaly.exe_path.clone(),
                username: anomaly.username.clone(),
                runtime_secs: 0,
                rss_mb: 0,
                reason: anomaly.reason.clone(),
                killed,
                timestamp: SecurityEvent::current_timestamp(),
            };
            bus.publish(event);
        }

        killed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handle_anomaly_log() {
        let bus = EventBus::new(10);
        let mut rx = bus.subscribe();
        let handler = ProcessActionHandler::new(Some(bus));

        let config = ProcessMonitorConfig {
            enabled: true,
            action: "log".to_string(),
            ..Default::default()
        };

        let anomaly = ProcessAnomaly {
            pid: 99999,
            name: "malware".to_string(),
            exe_path: "/tmp/malware".to_string(),
            cmdline: "/tmp/malware --silent".to_string(),
            username: "nobody".to_string(),
            uid: 65534,
            reason: "Binary executed from forbidden directory '/tmp'".to_string(),
            is_deleted: false,
        };

        let killed = handler.handle_anomaly(&anomaly, &config);
        assert!(!killed);

        // EventBus receives ProcessAlert
        let event = rx.try_recv().expect("should receive event");
        if let SecurityEvent::ProcessAlert { pid, name, killed, reason, .. } = event {
            assert_eq!(pid, 99999);
            assert_eq!(name, "malware");
            assert!(!killed);
            assert_eq!(reason, "Binary executed from forbidden directory '/tmp'");
        } else {
            panic!("Expected ProcessAlert event");
        }
    }
}

