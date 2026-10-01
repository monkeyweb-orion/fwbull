/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use super::registry::MetricsRegistry;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

pub struct MetricsServer {
    bind_addr: String,
    path: String,
    registry: Arc<MetricsRegistry>,
}

impl MetricsServer {
    pub fn new(bind_addr: String, path: String, registry: Arc<MetricsRegistry>) -> Self {
        Self {
            bind_addr,
            path,
            registry,
        }
    }

    /// Run the async HTTP metrics server until shutdown is received.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> anyhow::Result<()> {
        let listener = TcpListener::bind(&self.bind_addr).await.map_err(|e| {
            anyhow::anyhow!(
                "Failed to bind Metrics HTTP server to {}: {}",
                self.bind_addr,
                e
            )
        })?;

        info!(
            "Prometheus metrics exporter listening on http://{}{}",
            self.bind_addr, self.path
        );

        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((mut socket, _addr)) => {
                            let registry = self.registry.clone();
                            let expected_path = self.path.clone();

                            tokio::spawn(async move {
                                let mut buf = [0u8; 1024];
                                if let Ok(n) = socket.read(&mut buf).await {
                                    if n > 0 {
                                        let req = String::from_utf8_lossy(&buf[..n]);
                                        let first_line = req.lines().next().unwrap_or("");
                                        let parts: Vec<&str> = first_line.split_whitespace().collect();

                                        if parts.len() >= 2 && parts[0] == "GET" && (parts[1] == expected_path || parts[1] == "/" || parts[1] == "/metrics") {
                                            let body = registry.render_prometheus().await;
                                            let response = format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                                body.len(),
                                                body
                                            );
                                            let _ = socket.write_all(response.as_bytes()).await;
                                        } else {
                                            let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                                            let _ = socket.write_all(not_found.as_bytes()).await;
                                        }
                                        let _ = socket.flush().await;
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!("Metrics server connection accept error: {}", e);
                        }
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        info!("Shutting down Prometheus metrics server.");
                        break;
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn test_metrics_server_http_get() {
        let registry = Arc::new(MetricsRegistry::new());
        registry.rules_count.store(99, Ordering::Relaxed);

        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            listener.local_addr().unwrap().port()
        };

        let bind_addr = format!("127.0.0.1:{}", port);
        let path = "/metrics".to_string();
        let server = MetricsServer::new(bind_addr.clone(), path.clone(), registry.clone());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_handle = tokio::spawn(async move {
            server.run(shutdown_rx).await.unwrap();
        });

        // Perform HTTP request with retry loop to allow async server to bind
        let mut stream = None;
        for _ in 0..50 {
            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
            if let Ok(s) = tokio::net::TcpStream::connect(&bind_addr).await {
                stream = Some(s);
                break;
            }
        }
        let mut stream = stream.expect("connect succeeds within timeout");
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut resp_buf = vec![0u8; 4096];
        let n = stream.read(&mut resp_buf).await.unwrap();
        let response = String::from_utf8_lossy(&resp_buf[..n]);

        assert!(response.contains("HTTP/1.1 200 OK"));
        assert!(response.contains("fwbull_rules_count 99"));

        // Shutdown server
        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
    }
}
