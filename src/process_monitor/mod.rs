/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod actions;
pub mod connector;
pub mod inspector;

use crate::audit::procwatch::UidResolver;
use crate::config::ProcessMonitorConfig;
use crate::events::bus::EventBus;
use actions::ProcessActionHandler;
use connector::ProcConnector;
use inspector::inspect_process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::watch;
use tracing::{debug, error, info};

pub struct ProcessMonitorService {
    config: ProcessMonitorConfig,
    action_handler: ProcessActionHandler,
}

impl ProcessMonitorService {
    pub fn new(config: ProcessMonitorConfig, event_bus: Option<EventBus>) -> Self {
        let action_handler = ProcessActionHandler::new(event_bus);
        Self {
            config,
            action_handler,
        }
    }

    /// Run the real-time event-driven process monitor loop
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> anyhow::Result<()> {
        if !self.config.enabled {
            debug!("ProcessMonitorService is disabled in configuration.");
            return Ok(());
        }

        info!(
            action = %self.config.action,
            detect_deleted = self.config.detect_deleted_binaries,
            forbidden_paths = ?self.config.forbidden_paths,
            "🚀 Starting Real-time Process Monitor Service (Netlink cn_proc)..."
        );

        let connector = match ProcConnector::open() {
            Ok(c) => c,
            Err(e) => {
                error!("Failed to open Netlink Proc Connector socket: {}", e);
                return Err(anyhow::anyhow!(
                    "Netlink Proc Connector initialization failed: {}",
                    e
                ));
            }
        };

        let is_running = Arc::new(AtomicBool::new(true));
        let is_running_thread = is_running.clone();
        let (tx, mut rx) = mpsc::channel::<u32>(1024);

        // Spawn a dedicated OS background thread for Netlink Proc Connector.
        // This isolates the raw Netlink kernel socket completely from Tokio's global epoll reactor,
        // preventing thread clone/context-switch storms from waking up Tokio runtime worker threads.
        let _thread_handle = std::thread::Builder::new()
            .name("fwbull-procmon".to_string())
            .spawn(move || {
                let mut exec_batch = Vec::with_capacity(32);
                while is_running_thread.load(Ordering::Relaxed) {
                    // Poll for up to 500ms so thread can check shutdown flag
                    match connector.poll_and_recv_exec_pids(&mut exec_batch, 500) {
                        Ok(()) => {
                            for &pid in &exec_batch {
                                if tx.blocking_send(pid).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(_e) => {
                            std::thread::sleep(std::time::Duration::from_millis(500));
                        }
                    }
                }
            });

        let mut uid_resolver = UidResolver::new();

        loop {
            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down Process Monitor Service.");
                        is_running.store(false, Ordering::Relaxed);
                        break;
                    }
                }
                res = rx.recv() => {
                    match res {
                        Some(pid) => {
                            if let Some(anomaly) = inspect_process(pid, &self.config, |uid| uid_resolver.resolve(uid)) {
                                self.action_handler.handle_anomaly(&anomaly, &self.config);
                            }
                        }
                        None => {
                            info!("Process Monitor channel closed. Exiting monitor loop.");
                            break;
                        }
                    }
                }
            }
        }

        Ok(())
    }
}
