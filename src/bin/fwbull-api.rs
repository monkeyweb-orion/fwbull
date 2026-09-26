/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use clap::Parser;
use fwbull::config::FwConfig;
use fwbull::events::ipc::{ControlCommand, IpcClient};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

#[cfg(not(debug_assertions))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser, Debug)]
#[command(
    name = "fwbull-api",
    author = "fwbull team",
    version = env!("CARGO_PKG_VERSION"),
    about = "Standalone Admin REST API gateway for fwbull Linux firewall"
)]
struct CliArgs {
    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/fwbull/fwbull.toml")]
    config: PathBuf,

    /// Path to modular configuration directory (default: conf.d adjacent to config file or /etc/fwbull/conf.d)
    #[arg(short = 'D', long = "conf-dir")]
    conf_dir: Option<PathBuf>,

    /// Bind address and port for the HTTP REST API (e.g. 127.0.0.1:8080 or 0.0.0.0:8080)
    #[arg(short, long)]
    bind: Option<String>,

    /// Override TCP port for the HTTP REST API (e.g. 8088, 9090)
    #[arg(short, long)]
    port: Option<u16>,

    /// Bearer authentication token
    #[arg(short, long)]
    token: Option<String>,

    /// Path to fwbull daemon IPC control socket
    #[arg(short, long)]
    socket: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBanPayload {
    pub ip: String,
    #[serde(default)]
    pub permanent: bool,
    #[serde(default)]
    pub duration_secs: Option<u64>,
    #[serde(default = "default_api_reason")]
    pub reason: String,
}

fn default_api_reason() -> String {
    "Admin API ban".to_string()
}

#[derive(Clone)]
struct AppState {
    ipc: Arc<IpcClient>,
    auth_token: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();

    // Load configuration if available (with conf.d support)
    let config = FwConfig::load(
        if args.config.exists() {
            Some(&args.config)
        } else {
            None
        },
        args.conf_dir.as_deref(),
    )
    .unwrap_or_default();

    let env_bind = std::env::var("FWBULL_API_BIND").ok();
    let env_port = std::env::var("FWBULL_API_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok());
    let env_token = std::env::var("FWBULL_API_TOKEN").ok();
    let env_socket = std::env::var("FWBULL_API_SOCKET").ok().map(PathBuf::from);

    let bind_str = args
        .bind
        .or(env_bind)
        .unwrap_or_else(|| config.api.bind_addr.clone());

    let mut bind_addr: SocketAddr = bind_str.parse().unwrap_or_else(|_| {
        "127.0.0.1:8080"
            .parse()
            .expect("Valid default bind address")
    });

    if let Some(port) = args.port.or(env_port) {
        bind_addr.set_port(port);
    }

    let auth_token = args.token.or(env_token).or_else(|| {
        if config.api.auth_token.is_empty() {
            None
        } else {
            Some(config.api.auth_token.clone())
        }
    });

    let socket_path = args
        .socket
        .or(env_socket)
        .or_else(|| config.plugins.control_socket.clone())
        .unwrap_or_else(|| {
            if Path::new("/var/run/fwbull/control.sock").exists() {
                PathBuf::from("/var/run/fwbull/control.sock")
            } else {
                PathBuf::from("/run/fwbull/control.sock")
            }
        });

    info!(
        "Starting fwbull-api standalone gateway v{}",
        env!("CARGO_PKG_VERSION")
    );
    info!("HTTP Server binding to: http://{}", bind_addr);
    info!("Connecting to daemon IPC socket at: {:?}", socket_path);

    if auth_token.is_some() {
        info!("Bearer token authentication enabled");
    } else {
        warn!("Bearer token authentication disabled (unauthenticated mode)");
    }

    let state = AppState {
        ipc: Arc::new(IpcClient::new(socket_path)),
        auth_token,
    };

    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to bind to {}: {}", bind_addr, e))?;

    info!("fwbull-api ready and listening on http://{}", bind_addr);

    loop {
        match listener.accept().await {
            Ok((stream, _peer_addr)) => {
                let state = state.clone();
                tokio::spawn(async move {
                    handle_connection(stream, state).await;
                });
            }
            Err(e) => {
                error!("Error accepting TCP connection: {}", e);
            }
        }
    }
}

async fn handle_connection(mut stream: tokio::net::TcpStream, state: AppState) {
    const SOCKET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let mut buffer = [0u8; 8192];
    let bytes_read = match tokio::time::timeout(SOCKET_TIMEOUT, stream.read(&mut buffer)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };

    let raw_request = String::from_utf8_lossy(&buffer[..bytes_read]);
    let response = process_http_request(&raw_request, &state).await;

    let write_fut = async {
        stream.write_all(&response).await?;
        stream.flush().await
    };
    let _ = tokio::time::timeout(SOCKET_TIMEOUT, write_fut).await;
}

async fn process_http_request(raw_request: &str, state: &AppState) -> Vec<u8> {
    let lines: Vec<&str> = raw_request.lines().collect();
    if lines.is_empty() {
        return build_response(400, "Bad Request", r#"{"error":"Empty request"}"#);
    }

    let request_line = lines[0];
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return build_response(400, "Bad Request", r#"{"error":"Malformed HTTP request"}"#);
    }

    let method = parts[0];
    let path = parts[1];

    if method == "OPTIONS" {
        return build_cors_preflight_response();
    }

    // Extract authorization header
    let mut auth_header = None;
    let mut body_start_idx = lines.len();

    for (i, line) in lines.iter().enumerate().skip(1) {
        if line.is_empty() || *line == "\r" {
            body_start_idx = i + 1;
            break;
        }
        let lower = line.to_lowercase();
        if lower.starts_with("authorization:") {
            auth_header = Some(
                line.trim_start_matches(|c| c != ':')
                    .trim_start_matches(':')
                    .trim(),
            );
        }
    }

    // Validate Authentication
    if let Some(ref required_token) = state.auth_token {
        let is_valid = match auth_header {
            Some(hdr) => {
                let trimmed = hdr.trim();
                if let Some(token) = trimmed
                    .strip_prefix("Bearer ")
                    .or_else(|| trimmed.strip_prefix("bearer "))
                {
                    fwbull::api::auth::constant_time_compare(
                        token.trim().as_bytes(),
                        required_token.as_bytes(),
                    )
                } else {
                    false
                }
            }
            None => false,
        };

        if !is_valid {
            return build_response(
                401,
                "Unauthorized",
                r#"{"error":"Unauthorized: Missing or invalid Bearer token"}"#,
            );
        }
    }

    let body = if body_start_idx < lines.len() {
        lines[body_start_idx..].join("\n")
    } else {
        String::new()
    };

    // Routing
    match (method, path) {
        ("GET", "/api/v1/status") | ("GET", "/api/v1/status/") => {
            match state.ipc.send_command(&ControlCommand::GetStatus).await {
                Ok(resp) => {
                    if resp.status == "ok" {
                        let json = resp
                            .data
                            .map(|d| serde_json::to_string_pretty(&d).unwrap_or_default())
                            .unwrap_or_else(|| r#"{"status":"ok"}"#.to_string());
                        build_response(200, "OK", &json)
                    } else {
                        let err = resp
                            .error
                            .unwrap_or_else(|| "Unknown daemon error".to_string());
                        build_response(
                            500,
                            "Internal Server Error",
                            &format!(r#"{{"error":"{}"}}"#, err),
                        )
                    }
                }
                Err(e) => build_response(
                    503,
                    "Service Unavailable",
                    &format!(r#"{{"error":"Daemon socket unreachable: {}"}}"#, e),
                ),
            }
        }

        ("GET", "/api/v1/bans") | ("GET", "/api/v1/bans/") => {
            match state.ipc.send_command(&ControlCommand::ListBans).await {
                Ok(resp) => {
                    if resp.status == "ok" {
                        let json = resp
                            .data
                            .map(|d| serde_json::to_string_pretty(&d).unwrap_or_default())
                            .unwrap_or_else(|| "[]".to_string());
                        build_response(200, "OK", &json)
                    } else {
                        let err = resp
                            .error
                            .unwrap_or_else(|| "Failed to fetch bans".to_string());
                        build_response(
                            500,
                            "Internal Server Error",
                            &format!(r#"{{"error":"{}"}}"#, err),
                        )
                    }
                }
                Err(e) => build_response(
                    503,
                    "Service Unavailable",
                    &format!(r#"{{"error":"Daemon socket unreachable: {}"}}"#, e),
                ),
            }
        }

        ("POST", "/api/v1/bans") | ("POST", "/api/v1/bans/") => {
            match serde_json::from_str::<CreateBanPayload>(&body) {
                Ok(payload) => match IpAddr::from_str(&payload.ip) {
                    Ok(ip) => {
                        let cmd = ControlCommand::AddBan {
                            ip,
                            permanent: payload.permanent,
                            duration_secs: payload.duration_secs,
                            reason: payload.reason.clone(),
                        };
                        match state.ipc.send_command(&cmd).await {
                            Ok(resp) => {
                                if resp.status == "ok" {
                                    let json = serde_json::to_string(&payload).unwrap_or_default();
                                    build_response(201, "Created", &json)
                                } else {
                                    let err = resp
                                        .error
                                        .unwrap_or_else(|| "Failed to add ban".to_string());
                                    build_response(
                                        500,
                                        "Internal Server Error",
                                        &format!(r#"{{"error":"{}"}}"#, err),
                                    )
                                }
                            }
                            Err(e) => build_response(
                                503,
                                "Service Unavailable",
                                &format!(r#"{{"error":"Daemon socket unreachable: {}"}}"#, e),
                            ),
                        }
                    }
                    Err(_) => build_response(
                        400,
                        "Bad Request",
                        r#"{"error":"Invalid IP address format"}"#,
                    ),
                },
                Err(e) => build_response(
                    400,
                    "Bad Request",
                    &format!(r#"{{"error":"Failed to parse JSON body: {}"}}"#, e),
                ),
            }
        }

        ("DELETE", p) if p.starts_with("/api/v1/bans/") => {
            let ip_str = p.trim_start_matches("/api/v1/bans/").trim_matches('/');
            match IpAddr::from_str(ip_str) {
                Ok(ip) => {
                    let cmd = ControlCommand::RemoveBan { ip };
                    match state.ipc.send_command(&cmd).await {
                        Ok(resp) => {
                            if resp.status == "ok" {
                                build_response(
                                    200,
                                    "OK",
                                    &format!(r#"{{"status":"unbanned","ip":"{}"}}"#, ip_str),
                                )
                            } else {
                                let err = resp
                                    .error
                                    .unwrap_or_else(|| "Failed to unban IP".to_string());
                                build_response(
                                    500,
                                    "Internal Server Error",
                                    &format!(r#"{{"error":"{}"}}"#, err),
                                )
                            }
                        }
                        Err(e) => build_response(
                            503,
                            "Service Unavailable",
                            &format!(r#"{{"error":"Daemon socket unreachable: {}"}}"#, e),
                        ),
                    }
                }
                Err(_) => build_response(
                    400,
                    "Bad Request",
                    r#"{"error":"Invalid IP address format in URL path"}"#,
                ),
            }
        }

        ("POST", "/api/v1/reload") | ("POST", "/api/v1/reload/") => {
            match state.ipc.send_command(&ControlCommand::Reload).await {
                Ok(resp) => {
                    if resp.status == "ok" {
                        build_response(200, "OK", r#"{"status":"reloaded"}"#)
                    } else {
                        let err = resp.error.unwrap_or_else(|| "Failed to reload".to_string());
                        build_response(
                            500,
                            "Internal Server Error",
                            &format!(r#"{{"error":"{}"}}"#, err),
                        )
                    }
                }
                Err(e) => build_response(
                    503,
                    "Service Unavailable",
                    &format!(r#"{{"error":"Daemon socket unreachable: {}"}}"#, e),
                ),
            }
        }

        _ => build_response(404, "Not Found", r#"{"error":"Endpoint not found"}"#),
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
Access-Control-Max-Age: 86400\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n"
        .to_vec()
}
