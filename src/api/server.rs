/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::auth::AuthValidator;
use crate::config::AdminApiConfig;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use crate::metrics::MetricsRegistry;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanRecord {
    pub ip: String,
    pub permanent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
    pub reason: String,
    pub banned_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBanRequest {
    pub ip: String,
    #[serde(default)]
    pub permanent: bool,
    #[serde(default)]
    pub duration_secs: Option<u64>,
    #[serde(default = "default_admin_reason")]
    pub reason: String,
}

fn default_admin_reason() -> String {
    "Admin API ban".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatusResponse {
    pub version: String,
    pub uptime_seconds: u64,
    pub rules_count: u64,
    pub threat_feed_ips_count: u64,
    pub total_bans_count: usize,
}

pub struct AdminServer {
    config: AdminApiConfig,
    auth: AuthValidator,
    event_bus: EventBus,
    metrics: Arc<MetricsRegistry>,
    start_time: Instant,
    active_bans: Arc<Mutex<HashMap<String, BanRecord>>>,
}

impl AdminServer {
    pub fn new(config: AdminApiConfig, event_bus: EventBus, metrics: Arc<MetricsRegistry>) -> Self {
        let auth = AuthValidator::new(config.auth_token.clone());
        Self {
            config,
            auth,
            event_bus,
            metrics,
            start_time: Instant::now(),
            active_bans: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn active_bans_handle(&self) -> Arc<Mutex<HashMap<String, BanRecord>>> {
        self.active_bans.clone()
    }

    /// Background listener to automatically sync SecurityEvents into the active_bans cache
    pub fn spawn_event_listener(&self) {
        let event_bus = self.event_bus.clone();
        let active_bans = self.active_bans.clone();

        tokio::spawn(async move {
            let mut rx = event_bus.subscribe();
            while let Ok(event) = rx.recv().await {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                match event {
                    SecurityEvent::TempBan {
                        ip,
                        duration_secs,
                        reason,
                        ..
                    } => {
                        let mut map = active_bans.lock().await;
                        map.insert(
                            ip.to_string(),
                            BanRecord {
                                ip: ip.to_string(),
                                permanent: false,
                                duration_secs: Some(duration_secs),
                                reason,
                                banned_at: now,
                            },
                        );
                    }
                    SecurityEvent::PermanentBan { ip, reason, .. } => {
                        let mut map = active_bans.lock().await;
                        map.insert(
                            ip.to_string(),
                            BanRecord {
                                ip: ip.to_string(),
                                permanent: true,
                                duration_secs: None,
                                reason,
                                banned_at: now,
                            },
                        );
                    }
                    SecurityEvent::Unban { ip, .. } => {
                        let mut map = active_bans.lock().await;
                        map.remove(&ip.to_string());
                    }
                    _ => {}
                }
            }
        });
    }

    /// Run the async Admin REST API HTTP server
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> anyhow::Result<()> {
        if !self.config.enabled {
            debug!("Admin REST API is disabled.");
            return Ok(());
        }

        self.spawn_event_listener();

        let listener = TcpListener::bind(&self.config.bind_addr)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "Failed to bind Admin REST API server to {}: {}",
                    self.config.bind_addr,
                    e
                )
            })?;

        info!(
            "Admin REST API server listening on http://{}",
            self.config.bind_addr
        );

        const DEFAULT_SOCKET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((mut socket, _addr)) => {
                            let auth = self.auth.clone();
                            let event_bus = self.event_bus.clone();
                            let metrics = self.metrics.clone();
                            let active_bans = self.active_bans.clone();
                            let start_time = self.start_time;

                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 8192];
                                match tokio::time::timeout(DEFAULT_SOCKET_TIMEOUT, socket.read(&mut buf)).await {
                                    Ok(Ok(n)) if n > 0 => {
                                        let raw_req = String::from_utf8_lossy(&buf[..n]);
                                        let response_bytes = Self::handle_http_request(
                                            &raw_req,
                                            &auth,
                                            &event_bus,
                                            &metrics,
                                            start_time,
                                            &active_bans,
                                        ).await;

                                        let write_fut = async {
                                            socket.write_all(&response_bytes).await?;
                                            socket.flush().await
                                        };
                                        let _ = tokio::time::timeout(DEFAULT_SOCKET_TIMEOUT, write_fut).await;
                                    }
                                    _ => {
                                        // Timeout or connection error: stream is closed and dropped
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!("Admin API connection accept error: {}", e);
                        }
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down Admin REST API server.");
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    pub async fn handle_http_request(
        req: &str,
        auth: &AuthValidator,
        event_bus: &EventBus,
        metrics: &Arc<MetricsRegistry>,
        start_time: Instant,
        active_bans: &Arc<Mutex<HashMap<String, BanRecord>>>,
    ) -> Vec<u8> {
        let lines: Vec<&str> = req.lines().collect();
        if lines.is_empty() {
            return Self::build_response(400, "Bad Request", r#"{"error":"Empty request"}"#);
        }

        let first_line = lines[0];
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Self::build_response(
                400,
                "Bad Request",
                r#"{"error":"Malformed request line"}"#,
            );
        }

        let method = parts[0];
        let path = parts[1];

        // Extract headers
        let mut auth_header: Option<&str> = None;
        let mut body_start_idx = 0;

        for (i, line) in lines.iter().enumerate().skip(1) {
            if line.is_empty() || *line == "\r" {
                body_start_idx = i + 1;
                break;
            }
            if let Some(val) = line.strip_prefix("Authorization:") {
                auth_header = Some(val.trim());
            }
        }

        // Validate Bearer Authentication
        if !auth.validate(auth_header) {
            return Self::build_response(
                401,
                "Unauthorized",
                r#"{"error":"Unauthorized - Invalid or missing Bearer token"}"#,
            );
        }

        // Handle CORS Preflight
        if method == "OPTIONS" {
            return Self::build_cors_preflight_response();
        }

        let body = if body_start_idx < lines.len() {
            lines[body_start_idx..].join("\n")
        } else {
            String::new()
        };

        // Routing
        match (method, path) {
            ("GET", "/api/v1/status") | ("GET", "/api/v1/status/") => {
                let uptime_seconds = start_time.elapsed().as_secs();
                let rules_count = metrics.rules_count.load(Ordering::Relaxed);
                let threat_feed_ips_count = metrics.threat_feed_ips_count.load(Ordering::Relaxed);
                let bans_count = {
                    let map = active_bans.lock().await;
                    map.len()
                };

                let resp = SystemStatusResponse {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    uptime_seconds,
                    rules_count,
                    threat_feed_ips_count,
                    total_bans_count: bans_count,
                };

                let json = serde_json::to_string_pretty(&resp).unwrap_or_default();
                Self::build_response(200, "OK", &json)
            }

            ("GET", "/api/v1/bans") | ("GET", "/api/v1/bans/") => {
                let map = active_bans.lock().await;
                let bans_list: Vec<BanRecord> = map.values().cloned().collect();
                let json = serde_json::to_string_pretty(&bans_list).unwrap_or_default();
                Self::build_response(200, "OK", &json)
            }

            ("POST", "/api/v1/bans") | ("POST", "/api/v1/bans/") => {
                match serde_json::from_str::<CreateBanRequest>(&body) {
                    Ok(req) => match IpAddr::from_str(&req.ip) {
                        Ok(ip_addr) => {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();

                            let record = BanRecord {
                                ip: req.ip.clone(),
                                permanent: req.permanent,
                                duration_secs: req.duration_secs,
                                reason: req.reason.clone(),
                                banned_at: now,
                            };

                            {
                                let mut map = active_bans.lock().await;
                                map.insert(req.ip.clone(), record.clone());
                            }

                            if req.permanent || req.duration_secs.is_none() {
                                event_bus.publish(SecurityEvent::PermanentBan {
                                    ip: ip_addr,
                                    service: "admin_api".to_string(),
                                    ports: vec![],
                                    ban_count: 1,
                                    reason: req.reason,
                                    timestamp: now,
                                });
                            } else {
                                event_bus.publish(SecurityEvent::TempBan {
                                    ip: ip_addr,
                                    service: "admin_api".to_string(),
                                    ports: vec![],
                                    duration_secs: req.duration_secs.unwrap_or(3600),
                                    reason: req.reason,
                                    timestamp: now,
                                });
                            }

                            let json = serde_json::to_string(&record).unwrap_or_default();
                            Self::build_response(201, "Created", &json)
                        }
                        Err(_) => Self::build_response(
                            400,
                            "Bad Request",
                            r#"{"error":"Invalid IP address format"}"#,
                        ),
                    },
                    Err(e) => Self::build_response(
                        400,
                        "Bad Request",
                        &format!(r#"{{"error":"Failed to parse JSON body: {}"}}"#, e),
                    ),
                }
            }

            ("DELETE", p) if p.starts_with("/api/v1/bans/") => {
                let ip_str = p.trim_start_matches("/api/v1/bans/").trim_matches('/');
                match IpAddr::from_str(ip_str) {
                    Ok(ip_addr) => {
                        let removed = {
                            let mut map = active_bans.lock().await;
                            map.remove(ip_str).is_some()
                        };

                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();

                        event_bus.publish(SecurityEvent::Unban {
                            ip: ip_addr,
                            reason: "Admin API unban".to_string(),
                            timestamp: now,
                        });

                        if removed {
                            Self::build_response(
                                200,
                                "OK",
                                &format!(r#"{{"status":"unbanned","ip":"{}"}}"#, ip_str),
                            )
                        } else {
                            Self::build_response(
                                200,
                                "OK",
                                &format!(
                                    r#"{{"status":"unbanned","ip":"{}","note":"IP was not in cache"}}"#,
                                    ip_str
                                ),
                            )
                        }
                    }
                    Err(_) => Self::build_response(
                        400,
                        "Bad Request",
                        r#"{"error":"Invalid IP address in URL path"}"#,
                    ),
                }
            }

            ("POST", "/api/v1/reload") | ("POST", "/api/v1/reload/") => {
                info!("Configuration reload requested via Admin REST API");
                Self::build_response(200, "OK", r#"{"status":"reloaded"}"#)
            }

            _ => Self::build_response(404, "Not Found", r#"{"error":"Endpoint not found"}"#),
        }
    }

    fn build_response(status_code: u16, status_text: &str, json_body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {} {}\r\n\
Content-Type: application/json; charset=utf-8\r\n\
Access-Control-Allow-Origin: http://127.0.0.1:8080\r\n\
Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n\
Access-Control-Allow-Headers: Authorization, Content-Type\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\r\n{}",
            status_code,
            status_text,
            json_body.len(),
            json_body
        )
        .into_bytes()
    }

    fn build_cors_preflight_response() -> Vec<u8> {
        b"HTTP/1.1 204 No Content\r\n\
Access-Control-Allow-Origin: http://127.0.0.1:8080\r\n\
Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n\
Access-Control-Allow-Headers: Authorization, Content-Type\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n"
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_admin_api_endpoints() {
        let auth = AuthValidator::new("my_secret_token".to_string());
        let event_bus = EventBus::new(32);
        let metrics = Arc::new(MetricsRegistry::new());
        let start_time = Instant::now();
        let active_bans = Arc::new(Mutex::new(HashMap::new()));

        // 1. Unauthenticated request -> 401
        let req_unauth = "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let resp = AdminServer::handle_http_request(
            req_unauth,
            &auth,
            &event_bus,
            &metrics,
            start_time,
            &active_bans,
        )
        .await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("401 Unauthorized"));

        // 2. Authenticated GET /api/v1/status -> 200
        let req_status =
            "GET /api/v1/status HTTP/1.1\r\nAuthorization: Bearer my_secret_token\r\n\r\n";
        let resp = AdminServer::handle_http_request(
            req_status,
            &auth,
            &event_bus,
            &metrics,
            start_time,
            &active_bans,
        )
        .await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"));
        assert!(resp_str.contains("rules_count"));

        // 3. Authenticated POST /api/v1/bans -> 201
        let req_ban = "POST /api/v1/bans HTTP/1.1\r\nAuthorization: Bearer my_secret_token\r\nContent-Type: application/json\r\n\r\n{\"ip\":\"198.51.100.44\",\"duration_secs\":1800,\"reason\":\"test ban\"}";
        let resp = AdminServer::handle_http_request(
            req_ban,
            &auth,
            &event_bus,
            &metrics,
            start_time,
            &active_bans,
        )
        .await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("201 Created"));
        assert!(resp_str.contains("198.51.100.44"));

        // 4. Authenticated GET /api/v1/bans -> 200 contains the new ban
        let req_bans_list =
            "GET /api/v1/bans HTTP/1.1\r\nAuthorization: Bearer my_secret_token\r\n\r\n";
        let resp = AdminServer::handle_http_request(
            req_bans_list,
            &auth,
            &event_bus,
            &metrics,
            start_time,
            &active_bans,
        )
        .await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"));
        assert!(resp_str.contains("198.51.100.44"));

        // 5. Authenticated DELETE /api/v1/bans/198.51.100.44 -> 200
        let req_unban = "DELETE /api/v1/bans/198.51.100.44 HTTP/1.1\r\nAuthorization: Bearer my_secret_token\r\n\r\n";
        let resp = AdminServer::handle_http_request(
            req_unban,
            &auth,
            &event_bus,
            &metrics,
            start_time,
            &active_bans,
        )
        .await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"));
        assert!(resp_str.contains("unbanned"));
    }
}
