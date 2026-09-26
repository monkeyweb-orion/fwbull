/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod crypto;
pub mod dedup;

use crate::config::ClusterConfig;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use crate::firewall::backend::NftablesBackend;
use crate::firewall::ipset::{IpSetManager, SetKind};
use crypto::{ClusterAction, ClusterMessage, SignedClusterPacket};
use dedup::MessageDeduplicator;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex};
use tracing::{debug, error, info, warn};

pub struct ClusterMeshWorker {
    config: ClusterConfig,
    event_bus: EventBus,
    backend: NftablesBackend,
    table_name: String,
    deny_file: Option<PathBuf>,
}

impl ClusterMeshWorker {
    pub fn new(
        config: ClusterConfig,
        event_bus: EventBus,
        backend: NftablesBackend,
        table_name: String,
        deny_file: Option<PathBuf>,
    ) -> Self {
        Self {
            config,
            event_bus,
            backend,
            table_name,
            deny_file,
        }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let socket = match UdpSocket::bind(&self.config.bind_addr).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                error!(
                    "Failed to bind Cluster Mesh UDP socket at {}: {}",
                    self.config.bind_addr, e
                );
                return Err(e.into());
            }
        };

        info!(
            "Cluster Mesh node '{}' active on UDP {} (peers: {:?})",
            self.config.node_id, self.config.bind_addr, self.config.peers
        );

        let dedup = Arc::new(Mutex::new(MessageDeduplicator::default()));
        let mut bus_rx = self.event_bus.subscribe();

        let socket_recv = socket.clone();
        let config_recv = self.config.clone();
        let dedup_recv = dedup.clone();
        let bus_recv = self.event_bus.clone();
        let backend_recv = self.backend.clone();
        let table_recv = self.table_name.clone();
        let deny_file_recv = self.deny_file.clone();

        // 1. Inbound UDP Receiver Task
        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match socket_recv.recv_from(&mut buf).await {
                    Ok((len, peer_addr)) => {
                        let packet_bytes = &buf[..len];
                        let packet = match SignedClusterPacket::decode(packet_bytes) {
                            Ok(p) => p,
                            Err(e) => {
                                debug!(
                                    "Received malformed cluster packet from {}: {}",
                                    peer_addr, e
                                );
                                continue;
                            }
                        };

                        let msg = match packet
                            .verify(&config_recv.cluster_secret, config_recv.clock_skew_secs)
                        {
                            Ok(m) => m,
                            Err(e) => {
                                warn!(
                                    "Rejected unauthorized cluster packet from {}: {}",
                                    peer_addr, e
                                );
                                continue;
                            }
                        };

                        // Discard self-originating messages
                        if msg.node_id == config_recv.node_id {
                            continue;
                        }

                        // Check deduplication / anti-replay
                        {
                            let mut d = dedup_recv.lock().await;
                            if !d.check_and_record(&msg.msg_id) {
                                debug!(
                                    "Discarded duplicate cluster message {} from {}",
                                    msg.msg_id, msg.node_id
                                );
                                continue;
                            }
                        }

                        info!(
                            "📥 Received valid cluster sync event from node '{}' (msg_id: {})",
                            msg.node_id, msg.msg_id
                        );

                        // Apply action to local nftables ruleset
                        match &msg.action {
                            ClusterAction::TempBan {
                                ip,
                                service,
                                ports,
                                duration_secs,
                                reason,
                            } => {
                                let ip_str = ip.to_string();
                                let comment =
                                    format!("Cluster sync from {} ({})", msg.node_id, reason);
                                if !ports.is_empty() {
                                    for &p in ports {
                                        let _ = IpSetManager::add_port_ban(
                                            &backend_recv,
                                            &table_recv,
                                            *ip,
                                            p,
                                            false,
                                            Some(*duration_secs),
                                            Some(&comment),
                                        )
                                        .await;
                                    }
                                } else {
                                    let _ = IpSetManager::add_ip(
                                        &backend_recv,
                                        &table_recv,
                                        &ip_str,
                                        SetKind::TempDeny,
                                        Some(*duration_secs),
                                        Some(&comment),
                                        None,
                                    )
                                    .await;
                                }

                                bus_recv.publish(SecurityEvent::cluster_sync(
                                    &msg.node_id,
                                    *ip,
                                    format!("temp_ban ({}s, service: {})", duration_secs, service),
                                ));
                            }
                            ClusterAction::PermanentBan {
                                ip,
                                service,
                                ports,
                                ban_count,
                                reason,
                            } => {
                                let ip_str = ip.to_string();
                                let comment = format!(
                                    "Cluster permanent ban from {} ({})",
                                    msg.node_id, reason
                                );
                                let _ = IpSetManager::remove_ip(
                                    &backend_recv,
                                    &table_recv,
                                    &ip_str,
                                    SetKind::TempDeny,
                                    None,
                                )
                                .await;
                                if !ports.is_empty() {
                                    for &p in ports {
                                        let _ = IpSetManager::remove_port_ban(
                                            &backend_recv,
                                            &table_recv,
                                            *ip,
                                            p,
                                            false,
                                        )
                                        .await;
                                    }
                                }
                                let _ = IpSetManager::add_ip(
                                    &backend_recv,
                                    &table_recv,
                                    &ip_str,
                                    SetKind::Deny,
                                    None,
                                    Some(&comment),
                                    deny_file_recv.as_deref(),
                                )
                                .await;

                                bus_recv.publish(SecurityEvent::cluster_sync(
                                    &msg.node_id,
                                    *ip,
                                    format!(
                                        "permanent_ban (count: {}, service: {})",
                                        ban_count, service
                                    ),
                                ));
                            }
                            ClusterAction::Unban { ip, reason } => {
                                let ip_str = ip.to_string();
                                let _ = IpSetManager::remove_ip(
                                    &backend_recv,
                                    &table_recv,
                                    &ip_str,
                                    SetKind::TempDeny,
                                    None,
                                )
                                .await;
                                let _ = IpSetManager::remove_ip(
                                    &backend_recv,
                                    &table_recv,
                                    &ip_str,
                                    SetKind::Deny,
                                    deny_file_recv.as_deref(),
                                )
                                .await;

                                bus_recv.publish(SecurityEvent::cluster_sync(
                                    &msg.node_id,
                                    *ip,
                                    format!("unban (reason: {})", reason),
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        debug!("Cluster UDP recv error: {}", e);
                    }
                }
            }
        });

        // 2. Outbound Broadcast Loop
        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        info!("Cluster Mesh worker stopping");
                        recv_task.abort();
                        break;
                    }
                }
                event_res = bus_rx.recv() => {
                    let event = match event_res {
                        Ok(e) => e,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    // Filter events to broadcast
                    let cluster_action = match event {
                        SecurityEvent::TempBan { ip, service, ports, duration_secs, reason, .. } if self.config.sync_temp_bans => {
                            Some(ClusterAction::TempBan { ip, service, ports, duration_secs, reason })
                        }
                        SecurityEvent::PermanentBan { ip, service, ports, ban_count, reason, .. } if self.config.sync_perm_bans => {
                            Some(ClusterAction::PermanentBan { ip, service, ports, ban_count, reason })
                        }
                        SecurityEvent::Unban { ip, reason, .. } => {
                            Some(ClusterAction::Unban { ip, reason })
                        }
                        _ => None,
                    };

                    if let Some(action) = cluster_action {
                        let msg = ClusterMessage::new(&self.config.node_id, action);
                        {
                            let mut d = dedup.lock().await;
                            d.check_and_record(&msg.msg_id);
                        }

                        let packet = SignedClusterPacket::sign(msg, &self.config.cluster_secret);
                        if let Ok(encoded) = packet.encode() {
                            for peer in &self.config.peers {
                                if let Ok(peer_addr) = peer.parse::<SocketAddr>() {
                                    let _ = socket.send_to(&encoded, peer_addr).await;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }
}
