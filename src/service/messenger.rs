/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::MessengerConfig;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, error, info};

/// Embedded HTTP Messenger Service for delivering friendly block pages to banned IPs
pub struct MessengerService {
    config: MessengerConfig,
}

impl MessengerService {
    pub fn new(config: MessengerConfig) -> Self {
        Self { config }
    }

    /// Generates the modern HTML block notification page
    pub fn render_html_page(config: &MessengerConfig, client_ip: Option<IpAddr>) -> String {
        let ip_display = client_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "Unknown / Proxied".to_string());

        format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title} - fwbull</title>
    <style>
        :root {{
            --bg-color: #0d1117;
            --card-bg: #161b22;
            --border-color: #30363d;
            --text-main: #c9d1d9;
            --text-muted: #8b949e;
            --accent-red: #f85149;
            --accent-blue: #58a6ff;
            --font-stack: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background-color: var(--bg-color);
            color: var(--text-main);
            font-family: var(--font-stack);
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
            padding: 20px;
        }}
        .card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            max-width: 580px;
            width: 100%;
            padding: 32px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5);
        }}
        .badge {{
            display: inline-block;
            background-color: rgba(248, 81, 73, 0.15);
            color: var(--accent-red);
            border: 1px solid rgba(248, 81, 73, 0.4);
            font-size: 0.85rem;
            font-weight: 600;
            padding: 4px 10px;
            border-radius: 20px;
            margin-bottom: 16px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        h1 {{
            font-size: 1.5rem;
            font-weight: 700;
            color: #ffffff;
            margin-bottom: 12px;
        }}
        p {{
            font-size: 0.95rem;
            line-height: 1.6;
            color: var(--text-main);
            margin-bottom: 20px;
        }}
        .details {{
            background-color: rgba(0, 0, 0, 0.25);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 20px;
        }}
        .detail-item {{
            display: flex;
            justify-content: space-between;
            font-size: 0.9rem;
            padding: 4px 0;
        }}
        .detail-label {{
            color: var(--text-muted);
        }}
        .detail-value {{
            font-family: monospace;
            font-weight: 600;
            color: var(--accent-blue);
        }}
        .footer {{
            border-top: 1px solid var(--border-color);
            padding-top: 16px;
            font-size: 0.85rem;
            color: var(--text-muted);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .footer a {{
            color: var(--accent-blue);
            text-decoration: none;
        }}
        .footer a:hover {{
            text-decoration: underline;
        }}
    </style>
</head>
<body>
    <div class="card">
        <div class="badge">Security Protection Active</div>
        <h1>{title}</h1>
        <p>{message}</p>
        
        <div class="details">
            <div class="detail-item">
                <span class="detail-label">Your IP Address:</span>
                <span class="detail-value">{client_ip}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">Protection System:</span>
                <span class="detail-value">fwbull High-Performance Firewall</span>
            </div>
        </div>

        <div class="footer">
            <span>Support: <a href="mailto:{email}">{email}</a></span>
            <span>fwbull Enterprise</span>
        </div>
    </div>
</body>
</html>"#,
            title = html_escape(&config.title),
            message = html_escape(&config.custom_message),
            client_ip = ip_display,
            email = html_escape(&config.support_email),
        )
    }

    /// Asynchronous runner for the Messenger TCP / HTTP server
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let addr = SocketAddr::from(([0, 0, 0, 0], self.config.port));
        let listener = match TcpListener::bind(addr).await {
            Ok(l) => {
                info!(
                    "Messenger HTTP notification service listening on http://0.0.0.0:{}",
                    self.config.port
                );
                l
            }
            Err(e) => {
                error!(
                    "Failed to bind Messenger service on port {}: {}",
                    self.config.port, e
                );
                return Err(e.into());
            }
        };

        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        info!("Messenger HTTP service stopping");
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((mut socket, peer_addr)) => {
                            let config_clone = self.config.clone();
                            tokio::spawn(async move {
                                let mut buf = [0u8; 1024];
                                let _ = socket.read(&mut buf).await;

                                let html = Self::render_html_page(&config_clone, Some(peer_addr.ip()));
                                let response = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    html.len(),
                                    html
                                );

                                let _ = socket.write_all(response.as_bytes()).await;
                                let _ = socket.flush().await;
                                let _ = socket.shutdown().await;
                            });
                        }
                        Err(e) => {
                            debug!("Messenger accept error: {}", e);
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_html_page_content() {
        let cfg = MessengerConfig {
            title: "Blocked Client".to_string(),
            custom_message: "Your IP broke rules.".to_string(),
            support_email: "noc@corp.com".to_string(),
            ..Default::default()
        };

        let client_ip: IpAddr = "192.168.10.55".parse().unwrap();
        let html = MessengerService::render_html_page(&cfg, Some(client_ip));

        assert!(html.contains("Blocked Client"));
        assert!(html.contains("Your IP broke rules."));
        assert!(html.contains("192.168.10.55"));
        assert!(html.contains("noc@corp.com"));
    }

    #[tokio::test]
    async fn test_messenger_service_http_response() {
        // Pick an available ephemeral port
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            listener.local_addr().unwrap().port()
        };

        let cfg = MessengerConfig {
            port,
            title: "Test Block Notice".to_string(),
            ..Default::default()
        };

        let service = MessengerService::new(cfg);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(async move {
            let _ = service.run(shutdown_rx).await;
        });

        // Perform HTTP GET with retry loop to account for async listener startup under load
        let client = reqwest::Client::new();
        let url = format!("http://127.0.0.1:{}/", port);
        let mut response = None;

        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            if let Ok(res) = client.get(&url).send().await {
                response = Some(res);
                break;
            }
        }

        let response = response.expect("failed to connect to messenger service within timeout");
        assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
        let body = response.text().await.unwrap();
        assert!(body.contains("Test Block Notice"));

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }
}
