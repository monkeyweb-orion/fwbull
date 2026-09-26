/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use fwbull::config::FwConfig;
use fwbull::firewall::backend::{CommandOutput, FirewallBackend};
use fwbull::firewall::geoip::{GeoIpDatabase, GeoIpSyncer};
use std::fs;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct MockBackend {
    pub reload_called: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl FirewallBackend for MockBackend {
    async fn apply_ruleset(&self, _ruleset: &str) -> anyhow::Result<CommandOutput> {
        self.reload_called.fetch_add(1, Ordering::SeqCst);
        Ok(CommandOutput {
            success: true,
            stdout: "ruleset applied".to_string(),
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
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            current_content.len(),
                            current_content
                        )
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 21\r\nConnection: close\r\n\r\nInternal Server Error".to_string()
                    };

                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.flush().await;
                });
            }
        });

        Self {
            base_url,
            content,
            status_code,
        }
    }

    pub async fn set_content(&self, new_content: String) {
        let mut guard = self.content.write().await;
        *guard = new_content;
    }

    pub async fn set_status(&self, status: u16) {
        let mut guard = self.status_code.write().await;
        *guard = status;
    }
}

#[tokio::test]
async fn test_geoip_full_update_lifecycle_and_disk_replacement() {
    let initial_zone = "177.16.0.0/12\n186.192.0.0/11\n";
    let server = MockHttpServer::start(initial_zone.to_string()).await;

    let test_dir =
        std::env::temp_dir().join(format!("fwbull_test_update_cycle_{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    fs::create_dir_all(&test_dir).unwrap();

    let syncer = GeoIpSyncer::new();
    let v4_template = format!("{}/countries/{{cc}}.zone", server.base_url);

    // 1. Initial Download
    let res1 = syncer
        .sync_country("BR", &v4_template, None, &test_dir)
        .await;
    assert!(res1.success);
    assert_eq!(res1.cidrs_v4_count, 2);

    let zone_file = test_dir.join("br.zone");
    assert!(zone_file.exists());
    let disk_content1 = fs::read_to_string(&zone_file).unwrap();
    assert!(disk_content1.contains("177.16.0.0/12"));
    assert!(disk_content1.contains("186.192.0.0/11"));

    let mut db = GeoIpDatabase::new();
    assert_eq!(db.load_from_dir(&test_dir).unwrap(), 2);
    let ip1: IpAddr = "177.20.1.1".parse().unwrap();
    assert!(db.contains_ip("BR", &ip1));
    let ip_new: IpAddr = "200.100.5.1".parse().unwrap();
    assert!(!db.contains_ip("BR", &ip_new));

    // 2. Server updates zone file with 2 additional subnets (total 4)
    let updated_zone = "177.16.0.0/12\n186.192.0.0/11\n189.0.0.0/12\n200.100.0.0/16\n";
    server.set_content(updated_zone.to_string()).await;

    // 3. Trigger progressive update
    let res2 = syncer
        .sync_country("BR", &v4_template, None, &test_dir)
        .await;
    assert!(res2.success);
    assert_eq!(res2.cidrs_v4_count, 4);

    // 4. Verify disk file was atomically replaced with new content
    let disk_content2 = fs::read_to_string(&zone_file).unwrap();
    assert!(disk_content2.contains("200.100.0.0/16"));
    assert!(disk_content2.contains("189.0.0.0/12"));

    // 5. Reload database and verify new IP matching
    let mut db_updated = GeoIpDatabase::new();
    assert_eq!(db_updated.load_from_dir(&test_dir).unwrap(), 4);
    assert!(db_updated.contains_ip("BR", &ip_new));

    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn test_geoip_resilience_preserves_disk_file_on_server_error() {
    let valid_zone = "177.16.0.0/12\n186.192.0.0/11\n";
    let server = MockHttpServer::start(valid_zone.to_string()).await;

    let test_dir =
        std::env::temp_dir().join(format!("fwbull_test_resilience_{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    fs::create_dir_all(&test_dir).unwrap();

    let syncer = GeoIpSyncer::new();
    let v4_template = format!("{}/countries/{{cc}}.zone", server.base_url);

    // 1. Initial valid download
    let res = syncer
        .sync_country("BR", &v4_template, None, &test_dir)
        .await;
    assert!(res.success);

    let zone_file = test_dir.join("br.zone");
    let original_content = fs::read_to_string(&zone_file).unwrap();
    assert!(original_content.contains("177.16.0.0/12"));

    // 2. Server triggers HTTP 500 error
    server.set_status(500).await;
    let res_err = syncer
        .sync_country("BR", &v4_template, None, &test_dir)
        .await;
    assert!(!res_err.success);
    assert!(res_err.error.unwrap().contains("returned status 500"));

    // Verify original file is strictly preserved
    let after_err_content = fs::read_to_string(&zone_file).unwrap();
    assert_eq!(after_err_content, original_content);

    // 3. Server returns 200 but corrupted HTML
    server.set_status(200).await;
    server
        .set_content("<html><body>403 Forbidden - Cloudflare</body></html>".to_string())
        .await;
    let res_corrupt = syncer
        .sync_country("BR", &v4_template, None, &test_dir)
        .await;
    assert!(!res_corrupt.success);
    assert!(res_corrupt.error.unwrap().contains("Invalid IPv4 CIDRs"));

    // Verify original file is STILL strictly preserved
    let after_corrupt_content = fs::read_to_string(&zone_file).unwrap();
    assert_eq!(after_corrupt_content, original_content);

    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn test_cli_geoip_update_and_status_handlers() {
    let initial_zone = "1.0.1.0/24\n14.1.0.0/16\n";
    let server = MockHttpServer::start(initial_zone.to_string()).await;

    let test_dir = std::env::temp_dir().join(format!("fwbull_test_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    fs::create_dir_all(&test_dir).unwrap();

    let mut cfg = FwConfig::default();
    cfg.geoip.enabled = true;
    cfg.geoip.cc_deny = vec!["CN".to_string()];
    cfg.geoip.db_path = Some(test_dir.clone());
    cfg.geoip.source_url_v4 = format!("{}/countries/{{cc}}.zone", server.base_url);

    let backend = MockBackend::default();

    // 1. Run update via CLI handler with reload = true
    let update_res = fwbull::cli::geoip::handle_geoip_update(&backend, &cfg, None, true).await;
    assert!(update_res.is_ok());
    assert_eq!(backend.reload_called.load(Ordering::SeqCst), 1);

    // Verify file created on disk
    let zone_file = test_dir.join("cn.zone");
    assert!(zone_file.exists());

    // 2. Run status handler via CLI handler
    let status_res = fwbull::cli::geoip::handle_geoip_status(&cfg);
    assert!(status_res.is_ok());

    let _ = fs::remove_dir_all(&test_dir);
}
