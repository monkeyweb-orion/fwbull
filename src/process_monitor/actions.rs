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
            if anomaly.pid <= 1 {
                error!(
                    pid = anomaly.pid,
                    "Refusing to kill reserved PID {} (safety guard)", anomaly.pid
                );
            } else {
                match crate::audit::procwatch::kill_process_safe(anomaly.pid, anomaly.starttime) {
                    Ok(()) => {
                        info!(
                            pid = anomaly.pid,
                            exe = %anomaly.exe_path,
                            "🔪 [ProcessMonitor] Process terminated via SIGKILL successfully"
                        );
                        killed = true;
                    }
                    Err(err) => {
                        error!(
                            pid = anomaly.pid,
                            error = %err,
                            "Failed to terminate anomalous process via SIGKILL"
                        );
                    }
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
            starttime: None,
        };

        let killed = handler.handle_anomaly(&anomaly, &config);
        assert!(!killed);

        // EventBus receives ProcessAlert
        let event = rx.try_recv().expect("should receive event");
        if let SecurityEvent::ProcessAlert {
            pid,
            name,
            killed,
            reason,
            ..
        } = event
        {
            assert_eq!(pid, 99999);
            assert_eq!(name, "malware");
            assert!(!killed);
            assert_eq!(reason, "Binary executed from forbidden directory '/tmp'");
        } else {
            panic!("Expected ProcessAlert event");
        }
    }

    #[test]
    fn test_refuse_kill_reserved_pid_0() {
        let handler = ProcessActionHandler::new(None);
        let config = ProcessMonitorConfig {
            enabled: true,
            action: "kill".to_string(),
            ..Default::default()
        };
        let anomaly = ProcessAnomaly {
            pid: 0,
            name: "kernel_or_group".to_string(),
            exe_path: "/proc/0".to_string(),
            cmdline: String::new(),
            username: "root".to_string(),
            uid: 0,
            reason: "Anomalous PID 0".to_string(),
            is_deleted: false,
            starttime: None,
        };

        let killed = handler.handle_anomaly(&anomaly, &config);
        assert!(!killed, "PID 0 must NEVER be killed");
    }

    #[test]
    fn test_refuse_kill_reserved_pid_1() {
        let handler = ProcessActionHandler::new(None);
        let config = ProcessMonitorConfig {
            enabled: true,
            action: "kill".to_string(),
            ..Default::default()
        };
        let anomaly = ProcessAnomaly {
            pid: 1,
            name: "init".to_string(),
            exe_path: "/sbin/init".to_string(),
            cmdline: "/sbin/init".to_string(),
            username: "root".to_string(),
            uid: 0,
            reason: "Anomalous init".to_string(),
            is_deleted: false,
            starttime: None,
        };

        let killed = handler.handle_anomaly(&anomaly, &config);
        assert!(!killed, "PID 1 must NEVER be killed");
    }

    #[test]
    fn test_refuse_kill_recycled_pid() {
        let handler = ProcessActionHandler::new(None);
        let config = ProcessMonitorConfig {
            enabled: true,
            action: "kill".to_string(),
            ..Default::default()
        };
        // Use current process ID with an impossible starttime
        let current_pid = std::process::id();
        let anomaly = ProcessAnomaly {
            pid: current_pid,
            name: "test_runner".to_string(),
            exe_path: "/target/debug/test".to_string(),
            cmdline: "test".to_string(),
            username: "user".to_string(),
            uid: 1000,
            reason: "Mock anomaly".to_string(),
            is_deleted: false,
            starttime: Some(999_999_999_999), // Impossible starttime
        };

        let killed = handler.handle_anomaly(&anomaly, &config);
        assert!(
            !killed,
            "Process with changed/mismatched starttime must not be killed"
        );
    }
}
