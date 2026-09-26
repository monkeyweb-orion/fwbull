/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use fwbull::cluster::crypto::{
    ClusterAction, ClusterMessage, PacketVerifyError, SignedClusterPacket, CLUSTER_PROTOCOL_VERSION,
};
use fwbull::cluster::dedup::MessageDeduplicator;
use fwbull::events::bus::EventBus;
use fwbull::events::SecurityEvent;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex};

const TEST_SECRET: &str = "test_cluster_secret_key_32_bytes_super_secure!";

#[tokio::test]
async fn test_virtual_three_node_mesh_broadcast() -> anyhow::Result<()> {
    // 1. Setup 3 virtual UDP nodes
    let sock1 = UdpSocket::bind("127.0.0.1:0").await?;
    let _addr1 = sock1.local_addr()?;

    let sock2 = UdpSocket::bind("127.0.0.1:0").await?;
    let addr2 = sock2.local_addr()?;

    let sock3 = UdpSocket::bind("127.0.0.1:0").await?;
    let addr3 = sock3.local_addr()?;

    let event_bus2 = EventBus::default();
    let mut rx2 = event_bus2.subscribe();

    let event_bus3 = EventBus::default();
    let mut rx3 = event_bus3.subscribe();

    let dedup2 = Arc::new(Mutex::new(MessageDeduplicator::default()));
    let dedup3 = Arc::new(Mutex::new(MessageDeduplicator::default()));

    let (shutdown_tx, mut shutdown_rx2) = watch::channel(false);
    let mut shutdown_rx3 = shutdown_tx.subscribe();

    // Node 2 listener task
    let d2 = dedup2.clone();
    let bus2 = event_bus2.clone();
    let handle2 = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = shutdown_rx2.changed() => break,
                res = sock2.recv_from(&mut buf) => {
                    if let Ok((len, _)) = res {
                        if let Ok(packet) = SignedClusterPacket::decode(&buf[..len]) {
                            if let Ok(msg) = packet.verify(TEST_SECRET, 10) {
                                if !d2.lock().await.check_and_record(&msg.msg_id) {
                                    continue;
                                }
                                if let ClusterAction::TempBan { ip, service, ports, duration_secs, reason } = &msg.action {
                                    bus2.publish(SecurityEvent::TempBan {
                                        ip: *ip,
                                        service: service.clone(),
                                        ports: ports.clone(),
                                        duration_secs: *duration_secs,
                                        reason: reason.clone(),
                                        timestamp: msg.timestamp,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    // Node 3 listener task
    let d3 = dedup3.clone();
    let bus3 = event_bus3.clone();
    let handle3 = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = shutdown_rx3.changed() => break,
                res = sock3.recv_from(&mut buf) => {
                    if let Ok((len, _)) = res {
                        if let Ok(packet) = SignedClusterPacket::decode(&buf[..len]) {
                            if let Ok(msg) = packet.verify(TEST_SECRET, 10) {
                                if !d3.lock().await.check_and_record(&msg.msg_id) {
                                    continue;
                                }
                                if let ClusterAction::TempBan { ip, service, ports, duration_secs, reason } = &msg.action {
                                    bus3.publish(SecurityEvent::TempBan {
                                        ip: *ip,
                                        service: service.clone(),
                                        ports: ports.clone(),
                                        duration_secs: *duration_secs,
                                        reason: reason.clone(),
                                        timestamp: msg.timestamp,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    // Node 1 broadcasts a TempBan event
    let target_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let msg = ClusterMessage::new(
        "node-01",
        ClusterAction::TempBan {
            ip: target_ip,
            service: "sshd".to_string(),
            ports: vec![22],
            duration_secs: 3600,
            reason: "Simulated SSH brute-force attack".to_string(),
        },
    );
    let packet = SignedClusterPacket::sign(msg, TEST_SECRET);
    let bytes = packet.encode()?;

    sock1.send_to(&bytes, addr2).await?;
    sock1.send_to(&bytes, addr3).await?;

    // Verify Node 2 received and published to event bus
    let received_event2 = tokio::time::timeout(Duration::from_millis(1000), rx2.recv()).await??;
    match received_event2 {
        SecurityEvent::TempBan {
            ip,
            service,
            reason,
            ..
        } => {
            assert_eq!(ip, target_ip);
            assert_eq!(service, "sshd");
            assert_eq!(reason, "Simulated SSH brute-force attack");
        }
        other => panic!("Expected TempBan event on Node 2, got: {:?}", other),
    }

    // Verify Node 3 received and published to event bus
    let received_event3 = tokio::time::timeout(Duration::from_millis(1000), rx3.recv()).await??;
    match received_event3 {
        SecurityEvent::TempBan {
            ip,
            service,
            reason,
            ..
        } => {
            assert_eq!(ip, target_ip);
            assert_eq!(service, "sshd");
            assert_eq!(reason, "Simulated SSH brute-force attack");
        }
        other => panic!("Expected TempBan event on Node 3, got: {:?}", other),
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::join!(handle2, handle3);

    Ok(())
}

#[tokio::test]
async fn test_message_storm_and_deduplication() {
    let mut dedup = MessageDeduplicator::new(1000, 300);

    let msg = ClusterMessage::new(
        "node-01",
        ClusterAction::Unban {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            reason: "Manual admin unban".to_string(),
        },
    );

    // First arrival should be recorded as new (true)
    assert!(dedup.check_and_record(&msg.msg_id));

    // Next 100 arrivals of the same msg_id MUST return false (duplicate)
    for _ in 0..100 {
        assert!(!dedup.check_and_record(&msg.msg_id));
    }
}

#[tokio::test]
async fn test_clock_skew_and_replay_protection() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Valid timestamp (current time)
    let valid_msg = ClusterMessage {
        version: CLUSTER_PROTOCOL_VERSION,
        msg_id: "test-skew-valid".to_string(),
        node_id: "node-01".to_string(),
        timestamp: now,
        action: ClusterAction::Unban {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            reason: "test".to_string(),
        },
    };
    let valid_packet = SignedClusterPacket::sign(valid_msg, TEST_SECRET);
    assert!(valid_packet.verify(TEST_SECRET, 5).is_ok());

    // 2. Expired timestamp (30 seconds in the past, with 5s max skew)
    let past_msg = ClusterMessage {
        version: CLUSTER_PROTOCOL_VERSION,
        msg_id: "test-skew-past".to_string(),
        node_id: "node-01".to_string(),
        timestamp: now - 30,
        action: ClusterAction::Unban {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            reason: "test".to_string(),
        },
    };
    let past_packet = SignedClusterPacket::sign(past_msg, TEST_SECRET);
    match past_packet.verify(TEST_SECRET, 5) {
        Err(PacketVerifyError::ClockSkewExceeded {
            diff_secs,
            max_skew_secs,
            ..
        }) => {
            assert!(diff_secs >= 29);
            assert_eq!(max_skew_secs, 5);
        }
        other => panic!("Expected ClockSkewExceeded error, got: {:?}", other),
    }

    // 3. Future timestamp (30 seconds in the future)
    let future_msg = ClusterMessage {
        version: CLUSTER_PROTOCOL_VERSION,
        msg_id: "test-skew-future".to_string(),
        node_id: "node-01".to_string(),
        timestamp: now + 30,
        action: ClusterAction::Unban {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            reason: "test".to_string(),
        },
    };
    let future_packet = SignedClusterPacket::sign(future_msg, TEST_SECRET);
    match future_packet.verify(TEST_SECRET, 5) {
        Err(PacketVerifyError::ClockSkewExceeded {
            diff_secs,
            max_skew_secs,
            ..
        }) => {
            assert!(diff_secs >= 29);
            assert_eq!(max_skew_secs, 5);
        }
        other => panic!("Expected ClockSkewExceeded error, got: {:?}", other),
    }
}

#[tokio::test]
async fn test_tampered_packet_and_invalid_hmac_rejection() {
    let msg = ClusterMessage::new(
        "node-01",
        ClusterAction::TempBan {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100)),
            service: "sshd".to_string(),
            ports: vec![22],
            duration_secs: 600,
            reason: "Brute force".to_string(),
        },
    );

    // Signed with genuine secret
    let packet = SignedClusterPacket::sign(msg, TEST_SECRET);

    // Verification with wrong secret must fail
    match packet.verify("wrong_unauthorized_secret_key!", 10) {
        Err(PacketVerifyError::InvalidSignature) => (),
        other => panic!("Expected InvalidSignature error, got: {:?}", other),
    }

    // Tampered payload
    let mut tampered_packet = packet.clone();
    tampered_packet.message.node_id = "node-impersonator".to_string();
    match tampered_packet.verify(TEST_SECRET, 10) {
        Err(PacketVerifyError::InvalidSignature) => (),
        other => panic!(
            "Expected InvalidSignature on tampered packet, got: {:?}",
            other
        ),
    }
}
