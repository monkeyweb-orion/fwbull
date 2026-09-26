/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use fwbull::config::{FeedConfig, FwConfig};
use fwbull::firewall::backend::{CommandOutput, FirewallBackend};
use fwbull::threat_intel::{FeedSyncWorker, ThreatCache};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct MockBackend {
    pub apply_ruleset_called: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl FirewallBackend for MockBackend {
    async fn apply_ruleset(&self, _ruleset: &str) -> anyhow::Result<CommandOutput> {
        self.apply_ruleset_called.fetch_add(1, Ordering::SeqCst);
        Ok(CommandOutput {
            success: true,
            stdout: "threat sets applied".to_string(),
            stderr: String::new(),
            status_code: Some(0),
        })
    }
    async fn delete_table(&self, _f: &str, _t: &str) -> anyhow::Result<CommandOutput> {
        Ok(CommandOutput {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
            status_code: Some(0),
        })
    }
    async fn table_exists(&self, _f: &str, _t: &str) -> anyhow::Result<bool> {
        Ok(true)
    }
    async fn add_set_element(
        &self,
        _f: &str,
        _t: &str,
        _s: &str,
        _e: &str,
        _to: Option<u64>,
        _c: Option<&str>,
    ) -> anyhow::Result<CommandOutput> {
        Ok(CommandOutput {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
            status_code: Some(0),
        })
    }
    async fn delete_set_element(
        &self,
        _f: &str,
        _t: &str,
        _s: &str,
        _e: &str,
    ) -> anyhow::Result<CommandOutput> {
        Ok(CommandOutput {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
            status_code: Some(0),
        })
    }
    async fn list_set(&self, _f: &str, _t: &str, _s: &str) -> anyhow::Result<Vec<String>> {
        Ok(vec![])
    }
}

#[allow(dead_code)]
struct MockHttpServer {
    pub base_url: String,
    content: Arc<tokio::sync::RwLock<String>>,
    status_code: Arc<tokio::sync::RwLock<u16>>,
}

impl MockHttpServer {
    pub async fn start(initial_content: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{}", port);
        let content = Arc::new(tokio::sync::RwLock::new(initial_content));
        let status_code = Arc::new(tokio::sync::RwLock::new(200u16));

        let c_clone = content.clone();
        let s_clone = status_code.clone();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let current_content = c_clone.read().await.clone();
                let current_status = *s_clone.read().await;

                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;

                    let response = if current_status == 200 {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                            current_content.len(),
                            current_content
                        )
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    };

                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });

        Self {
            base_url,
            content,
            status_code,
        }
    }

    pub async fn set_status(&self, code: u16) {
        let mut w = self.status_code.write().await;
        *w = code;
    }
}

#[tokio::test]
async fn test_threat_intel_full_sync_and_disk_cache() {
    let mock_feed_data = r#"
; Test Threat Feed
198.51.100.0/24 ; Malicious range
203.0.113.0/24
2001:db8:beef::/48
# Comment line
invalid_token
"#;

    let server = MockHttpServer::start(mock_feed_data.to_string()).await;
    let cache_file = std::env::temp_dir().join(format!(
        "fwbull_test_threat_{}.cache",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let mut config = FwConfig::default();
    config.threat_intel.enabled = true;
    config.threat_intel.cache_path = cache_file.to_string_lossy().to_string();
    config.threat_intel.feeds = vec![FeedConfig {
        name: "test-feed".to_string(),
        url: format!("{}/feed.txt", server.base_url),
        enabled: true,
    }];

    let backend = MockBackend::default();
    let worker = FeedSyncWorker::new(
        config.threat_intel.clone(),
        backend.clone(),
        config.network.table_name.clone(),
        config.lists.allow_ips.clone(),
        None,
    );

    let (v4_count, v6_count) = worker.sync_feeds().await.unwrap();
    assert_eq!(v4_count, 2);
    assert_eq!(v6_count, 1);
    assert_eq!(backend.apply_ruleset_called.load(Ordering::SeqCst), 1);

    // Verify disk cache
    assert!(cache_file.exists());
    let (cached_v4, cached_v6, _ts) = ThreatCache::load_from_cache(&cache_file).unwrap();
    assert_eq!(cached_v4.len(), 2);
    assert_eq!(cached_v6.len(), 1);

    // Test cold boot load
    let (boot_v4, boot_v6) = worker.load_cache_and_apply().await.unwrap();
    assert_eq!(boot_v4, 2);
    assert_eq!(boot_v6, 1);
    assert_eq!(backend.apply_ruleset_called.load(Ordering::SeqCst), 2);

    let _ = fs::remove_file(&cache_file);
}

#[tokio::test]
async fn test_threat_intel_circuit_breaker_preserves_cache_on_error() {
    let mock_feed_data = "192.0.2.0/24\n";
    let server = MockHttpServer::start(mock_feed_data.to_string()).await;
    let cache_file = std::env::temp_dir().join(format!(
        "fwbull_test_threat_cb_{}.cache",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let mut config = FwConfig::default();
    config.threat_intel.enabled = true;
    config.threat_intel.cache_path = cache_file.to_string_lossy().to_string();
    config.threat_intel.feeds = vec![FeedConfig {
        name: "cb-feed".to_string(),
        url: format!("{}/feed.txt", server.base_url),
        enabled: true,
    }];

    let backend = MockBackend::default();
    let worker = FeedSyncWorker::new(
        config.threat_intel.clone(),
        backend.clone(),
        config.network.table_name.clone(),
        config.lists.allow_ips.clone(),
        None,
    );

    // Initial successful sync creates cache
    worker.sync_feeds().await.unwrap();
    assert!(cache_file.exists());

    // Server goes down (500 Error)
    server.set_status(500).await;

    // Next sync should trigger circuit breaker and fail rather than zeroing out cache/rules
    let res = worker.sync_feeds().await;
    assert!(res.is_err());
    assert!(cache_file.exists());

    let _ = fs::remove_file(&cache_file);
}

#[tokio::test]
async fn test_cli_threat_status_and_sync() {
    let mut config = FwConfig::default();
    config.threat_intel.enabled = true;
    let cache_file = std::env::temp_dir().join(format!(
        "fwbull_test_cli_threat_{}.cache",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    config.threat_intel.cache_path = cache_file.to_string_lossy().to_string();

    let server = MockHttpServer::start("198.51.100.128/25\n".to_string()).await;
    config.threat_intel.feeds = vec![FeedConfig {
        name: "mock-cli-feed".to_string(),
        url: format!("{}/feed.txt", server.base_url),
        enabled: true,
    }];

    let backend = MockBackend::default();

    // Test CLI status before sync
    fwbull::cli::threat::handle_threat_status(&config).unwrap();

    // Test CLI sync
    fwbull::cli::threat::handle_threat_sync(&backend, &config)
        .await
        .unwrap();

    // Test CLI status after sync
    fwbull::cli::threat::handle_threat_status(&config).unwrap();

    assert!(cache_file.exists());
    let _ = fs::remove_file(&cache_file);
}

#[tokio::test]
async fn test_threat_intel_discards_bogons_and_allowlist() {
    let mock_feed_data = r#"
# Malicious feed containing dangerous bogons and default routes
0.0.0.0/0
::/0
127.0.0.1/32
127.0.0.0/8
169.254.10.20/32
::1/128
fe80::1/64
10.0.0.1/32
198.51.100.0/24
"#;

    let server = MockHttpServer::start(mock_feed_data.to_string()).await;
    let cache_file = std::env::temp_dir().join(format!(
        "fwbull_test_threat_bogon_{}.cache",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let mut config = FwConfig::default();
    config.threat_intel.enabled = true;
    config.threat_intel.cache_path = cache_file.to_string_lossy().to_string();
    config.lists.allow_ips = vec!["10.0.0.1/32".parse().unwrap()];
    config.threat_intel.feeds = vec![FeedConfig {
        name: "bogon-feed".to_string(),
        url: format!("{}/feed.txt", server.base_url),
        enabled: true,
    }];

    let backend = MockBackend::default();
    let worker = FeedSyncWorker::new(
        config.threat_intel.clone(),
        backend.clone(),
        config.network.table_name.clone(),
        config.lists.allow_ips.clone(),
        None,
    );

    let (v4_count, v6_count) = worker.sync_feeds().await.unwrap();
    // Only 198.51.100.0/24 should be accepted. All bogons, default routes, loopback, link-local, and 10.0.0.1/32 are discarded.
    assert_eq!(v4_count, 1);
    assert_eq!(v6_count, 0);

    let (cached_v4, cached_v6, _) = ThreatCache::load_from_cache(&cache_file).unwrap();
    assert_eq!(cached_v4.len(), 1);
    assert_eq!(
        cached_v4[0],
        "198.51.100.0/24".parse::<ipnet::IpNet>().unwrap()
    );
    assert_eq!(cached_v6.len(), 0);

    let _ = fs::remove_file(&cache_file);
}

#[tokio::test]
async fn test_threat_intel_feed_size_limit_exceeded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let oversized_url = format!("http://127.0.0.1:{}/oversized.txt", port);

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                // Return Content-Length of 25MB (exceeding 20MB limit)
                let header = "HTTP/1.1 200 OK\r\nContent-Length: 26214400\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
                let _ = socket.write_all(header.as_bytes()).await;
            });
        }
    });

    let mut config = FwConfig::default();
    config.threat_intel.enabled = true;
    let cache_file = std::env::temp_dir().join(format!(
        "fwbull_test_oversized_{}.cache",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    config.threat_intel.cache_path = cache_file.to_string_lossy().to_string();
    config.threat_intel.feeds = vec![FeedConfig {
        name: "oversized-feed".to_string(),
        url: oversized_url,
        enabled: true,
    }];

    let backend = MockBackend::default();
    let worker = FeedSyncWorker::new(
        config.threat_intel.clone(),
        backend.clone(),
        config.network.table_name.clone(),
        config.lists.allow_ips.clone(),
        None,
    );

    // Should abort download due to oversized header, circuit breaker trips with 0 subnets downloaded
    let res = worker.sync_feeds().await;
    assert!(res.is_err());
}
