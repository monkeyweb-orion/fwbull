/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::{KnockServiceConfig, PortKnockingConfig};
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use crate::firewall::backend::NftablesBackend;
use crate::firewall::ipset::{IpSetManager, SetKind};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Mutex};
use tracing::{debug, info};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnockResult {
    /// Step progressed (step index 1-based, total steps)
    Progress(usize, usize),
    /// Completed entire sequence (target port, open seconds)
    Completed(u16, u64),
    /// Invalid port or sequence expired, reset to 0
    Reset,
    /// Unrelated port touch
    Ignored,
}

#[derive(Debug, Clone)]
pub struct KnockState {
    pub current_step: usize,
    pub last_knock: Instant,
}

#[derive(Debug, Clone)]
pub struct KnockTracker {
    pub service_name: String,
    pub target_port: u16,
    pub sequence: Vec<u16>,
    pub window: Duration,
    pub open_duration: Duration,
    states: HashMap<IpAddr, KnockState>,
}

impl KnockTracker {
    pub fn from_config(cfg: &KnockServiceConfig) -> Self {
        Self {
            service_name: cfg.name.clone(),
            target_port: cfg.target_port,
            sequence: cfg.sequence.clone(),
            window: Duration::from_secs(cfg.window_secs),
            open_duration: Duration::from_secs(cfg.open_secs),
            states: HashMap::new(),
        }
    }

    pub fn record_knock(&mut self, ip: IpAddr, port: u16) -> KnockResult {
        if self.sequence.is_empty() {
            return KnockResult::Ignored;
        }

        let now = Instant::now();
        self.cleanup_expired(now);

        let current_state = self.states.get(&ip).cloned();
        let expected_step = match current_state {
            Some(ref state) => {
                if now.duration_since(state.last_knock) > self.window {
                    0 // Expired, reset
                } else {
                    state.current_step
                }
            }
            None => 0,
        };

        if expected_step < self.sequence.len() && self.sequence[expected_step] == port {
            let next_step = expected_step + 1;
            if next_step == self.sequence.len() {
                // Completed!
                self.states.remove(&ip);
                KnockResult::Completed(self.target_port, self.open_duration.as_secs())
            } else {
                self.states.insert(
                    ip,
                    KnockState {
                        current_step: next_step,
                        last_knock: now,
                    },
                );
                KnockResult::Progress(next_step, self.sequence.len())
            }
        } else if self.sequence[0] == port {
            // First step restarted
            if self.sequence.len() == 1 {
                self.states.remove(&ip);
                KnockResult::Completed(self.target_port, self.open_duration.as_secs())
            } else {
                self.states.insert(
                    ip,
                    KnockState {
                        current_step: 1,
                        last_knock: now,
                    },
                );
                KnockResult::Progress(1, self.sequence.len())
            }
        } else {
            // Wrong knock, reset
            if self.states.remove(&ip).is_some() {
                KnockResult::Reset
            } else {
                KnockResult::Ignored
            }
        }
    }

    fn cleanup_expired(&mut self, now: Instant) {
        let window = self.window;
        self.states
            .retain(|_, state| now.duration_since(state.last_knock) <= window);
    }
}

pub struct PortKnockingWorker {
    config: PortKnockingConfig,
    event_bus: EventBus,
    backend: NftablesBackend,
    table_name: String,
}

impl PortKnockingWorker {
    pub fn new(
        config: PortKnockingConfig,
        event_bus: EventBus,
        backend: NftablesBackend,
        table_name: String,
    ) -> Self {
        Self {
            config,
            event_bus,
            backend,
            table_name,
        }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let mut trackers: Vec<Arc<Mutex<KnockTracker>>> = Vec::new();

        for service in &self.config.services {
            let tracker = Arc::new(Mutex::new(KnockTracker::from_config(service)));
            trackers.push(tracker.clone());

            let protocol = service.protocol.to_lowercase();
            let is_tcp = protocol == "tcp" || protocol == "any";
            let is_udp = protocol == "udp" || protocol == "any";

            info!(
                "Initializing Port Knocking rule '{}' protecting port {} (sequence: {:?}, proto: {}, window: {}s, open: {}s)",
                service.name, service.target_port, service.sequence, service.protocol, service.window_secs, service.open_secs
            );

            for &port in &service.sequence {
                if is_tcp {
                    let tracker_clone = tracker.clone();
                    let bus_clone = self.event_bus.clone();
                    let backend_clone = self.backend.clone();
                    let table_clone = self.table_name.clone();

                    tokio::spawn(async move {
                        let bind_addr: SocketAddr = format!("0.0.0.0:{}", port).parse().unwrap();
                        if let Ok(listener) = TcpListener::bind(bind_addr).await {
                            while let Ok((stream, peer_addr)) = listener.accept().await {
                                let ip = peer_addr.ip();
                                drop(stream); // Immediately terminate connection

                                let result = {
                                    let mut t = tracker_clone.lock().await;
                                    t.record_knock(ip, port)
                                };

                                Self::handle_knock_result(
                                    ip,
                                    port,
                                    result,
                                    &tracker_clone,
                                    &bus_clone,
                                    &backend_clone,
                                    &table_clone,
                                )
                                .await;
                            }
                        } else {
                            debug!("Port Knocking TCP listener could not bind to port {}", port);
                        }
                    });
                }

                if is_udp {
                    let tracker_clone = tracker.clone();
                    let bus_clone = self.event_bus.clone();
                    let backend_clone = self.backend.clone();
                    let table_clone = self.table_name.clone();

                    tokio::spawn(async move {
                        let bind_addr: SocketAddr = format!("0.0.0.0:{}", port).parse().unwrap();
                        if let Ok(socket) = UdpSocket::bind(bind_addr).await {
                            let mut buf = [0u8; 128];
                            while let Ok((_, peer_addr)) = socket.recv_from(&mut buf).await {
                                let ip = peer_addr.ip();
                                let result = {
                                    let mut t = tracker_clone.lock().await;
                                    t.record_knock(ip, port)
                                };

                                Self::handle_knock_result(
                                    ip,
                                    port,
                                    result,
                                    &tracker_clone,
                                    &bus_clone,
                                    &backend_clone,
                                    &table_clone,
                                )
                                .await;
                            }
                        } else {
                            debug!("Port Knocking UDP listener could not bind to port {}", port);
                        }
                    });
                }
            }
        }

        while !*shutdown.borrow_and_update() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        info!("Port Knocking background worker stopping");
        Ok(())
    }

    async fn handle_knock_result(
        ip: IpAddr,
        port: u16,
        result: KnockResult,
        tracker: &Arc<Mutex<KnockTracker>>,
        event_bus: &EventBus,
        backend: &NftablesBackend,
        table_name: &str,
    ) {
        let (service_name, target_port, total_steps) = {
            let t = tracker.lock().await;
            (t.service_name.clone(), t.target_port, t.sequence.len())
        };

        match result {
            KnockResult::Progress(step, total) => {
                debug!(
                    "Knock progress from {}: step {}/{} for service '{}' (port {})",
                    ip, step, total, service_name, port
                );
                event_bus.publish(SecurityEvent::port_knock(
                    ip,
                    &service_name,
                    target_port,
                    step,
                    total,
                    false,
                    0,
                ));
            }
            KnockResult::Completed(target_port, open_secs) => {
                info!(
                    "🔓 PORT KNOCK SUCCESS: IP {} completed sequence for service '{}' - dynamically opening port {} for {}s!",
                    ip, service_name, target_port, open_secs
                );

                let ip_str = ip.to_string();
                let comment = format!("Port Knocking dynamic allow ({})", service_name);
                let _ = IpSetManager::add_ip(
                    backend,
                    table_name,
                    &ip_str,
                    SetKind::Allow,
                    None,
                    Some(&comment),
                    None,
                )
                .await;

                event_bus.publish(SecurityEvent::port_knock(
                    ip,
                    &service_name,
                    target_port,
                    total_steps,
                    total_steps,
                    true,
                    open_secs,
                ));
            }
            KnockResult::Reset => {
                debug!(
                    "Knock sequence reset for {} on service '{}'",
                    ip, service_name
                );
            }
            KnockResult::Ignored => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_knock_tracker_state_transitions() {
        let cfg = KnockServiceConfig {
            name: "SSH-Secret".to_string(),
            target_port: 22,
            sequence: vec![7000, 8000, 9000],
            protocol: "tcp".to_string(),
            window_secs: 10,
            open_secs: 3600,
        };

        let mut tracker = KnockTracker::from_config(&cfg);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));

        // 1. First step
        assert_eq!(tracker.record_knock(ip, 7000), KnockResult::Progress(1, 3));

        // 2. Second step
        assert_eq!(tracker.record_knock(ip, 8000), KnockResult::Progress(2, 3));

        // 3. Final step
        assert_eq!(
            tracker.record_knock(ip, 9000),
            KnockResult::Completed(22, 3600)
        );
    }

    #[test]
    fn test_knock_tracker_wrong_port_reset() {
        let cfg = KnockServiceConfig {
            name: "SSH-Secret".to_string(),
            target_port: 22,
            sequence: vec![7000, 8000, 9000],
            protocol: "tcp".to_string(),
            window_secs: 10,
            open_secs: 3600,
        };

        let mut tracker = KnockTracker::from_config(&cfg);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));

        // Step 1
        assert_eq!(tracker.record_knock(ip, 7000), KnockResult::Progress(1, 3));

        // Wrong step (touches 8888 instead of 8000)
        assert_eq!(tracker.record_knock(ip, 8888), KnockResult::Reset);

        // Can start over
        assert_eq!(tracker.record_knock(ip, 7000), KnockResult::Progress(1, 3));
    }
}
