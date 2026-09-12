use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use crate::firewall::backend::NftablesBackend;
use crate::firewall::ipset::{IpSetManager, SetKind};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ControlCommand {
    TempBan {
        ip: IpAddr,
        #[serde(default = "default_temp_ban_secs")]
        seconds: u64,
        comment: Option<String>,
    },
    PermanentBan {
        ip: IpAddr,
        comment: Option<String>,
    },
    Unban {
        ip: IpAddr,
    },
    Ping,
}

fn default_temp_ban_secs() -> u64 {
    3600
}

#[derive(Debug, Serialize)]
pub struct ControlResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ControlResponse {
    pub fn ok(msg: impl Into<String>) -> Self {
        Self {
            status: "ok".to_string(),
            message: Some(msg.into()),
            error: None,
        }
    }

    pub fn err(err: impl Into<String>) -> Self {
        Self {
            status: "error".to_string(),
            message: None,
            error: Some(err.into()),
        }
    }
}

pub struct IpcServer {
    events_sock_path: Option<PathBuf>,
    control_sock_path: Option<PathBuf>,
    event_bus: EventBus,
    backend: NftablesBackend,
    table_name: String,
    deny_file: Option<PathBuf>,
}

impl IpcServer {
    pub fn new(
        events_sock_path: Option<PathBuf>,
        control_sock_path: Option<PathBuf>,
        event_bus: EventBus,
        backend: NftablesBackend,
        table_name: String,
        deny_file: Option<PathBuf>,
    ) -> Self {
        Self {
            events_sock_path,
            control_sock_path,
            event_bus,
            backend,
            table_name,
            deny_file,
        }
    }

    fn prepare_socket_dir(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
    }

    pub async fn start(self: Arc<Self>) {
        if let Some(ref events_path) = self.events_sock_path {
            let path = events_path.clone();
            let bus = self.event_bus.clone();
            tokio::spawn(async move {
                Self::run_events_server(path, bus).await;
            });
        }

        if let Some(ref control_path) = self.control_sock_path {
            let server = self.clone();
            let path = control_path.clone();
            tokio::spawn(async move {
                server.run_control_server(path).await;
            });
        }
    }

    async fn run_events_server(path: PathBuf, bus: EventBus) {
        Self::prepare_socket_dir(&path);
        let listener = match UnixListener::bind(&path) {
            Ok(l) => {
                info!("IPC Events socket listening on {:?}", path);
                l
            }
            Err(e) => {
                error!("Failed to bind IPC events socket at {:?}: {}", path, e);
                return;
            }
        };

        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let mut rx = bus.subscribe();
                    tokio::spawn(async move {
                        let mut stream = stream;
                        while let Ok(event) = rx.recv().await {
                            if let Ok(mut json) = serde_json::to_string(&event) {
                                json.push('\n');
                                if stream.write_all(json.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    warn!("Error accepting IPC events connection: {}", e);
                }
            }
        }
    }

    async fn run_control_server(self: Arc<Self>, path: PathBuf) {
        Self::prepare_socket_dir(&path);
        let listener = match UnixListener::bind(&path) {
            Ok(l) => {
                info!("IPC Control socket listening on {:?}", path);
                l
            }
            Err(e) => {
                error!("Failed to bind IPC control socket at {:?}: {}", path, e);
                return;
            }
        };

        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let server = self.clone();
                    tokio::spawn(async move {
                        server.handle_control_client(stream).await;
                    });
                }
                Err(e) => {
                    warn!("Error accepting IPC control connection: {}", e);
                }
            }
        }
    }

    async fn handle_control_client(&self, stream: UnixStream) {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();

        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            let resp = match serde_json::from_str::<ControlCommand>(line) {
                Ok(cmd) => self.execute_control_command(cmd).await,
                Err(e) => ControlResponse::err(format!("Invalid JSON command: {}", e)),
            };

            if let Ok(mut resp_json) = serde_json::to_string(&resp) {
                resp_json.push('\n');
                if writer.write_all(resp_json.as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    }

    async fn execute_control_command(&self, cmd: ControlCommand) -> ControlResponse {
        match cmd {
            ControlCommand::Ping => ControlResponse::ok("pong"),
            ControlCommand::TempBan { ip, seconds, comment } => {
                let ip_str = ip.to_string();
                let comment_ref = comment.as_deref().unwrap_or("IPC dynamic temp ban");
                match IpSetManager::add_ip(
                    &self.backend,
                    &self.table_name,
                    &ip_str,
                    SetKind::TempDeny,
                    Some(seconds),
                    Some(comment_ref),
                    None,
                )
                .await
                {
                    Ok(_) => {
                        let event = SecurityEvent::temp_ban(ip, "ipc-control", seconds, comment_ref);
                        self.event_bus.publish(event);
                        ControlResponse::ok(format!("Temporarily banned {} for {}s", ip, seconds))
                    }
                    Err(e) => ControlResponse::err(format!("Failed to apply temp ban: {}", e)),
                }
            }
            ControlCommand::PermanentBan { ip, comment } => {
                let ip_str = ip.to_string();
                let comment_ref = comment.as_deref().unwrap_or("IPC dynamic permanent ban");
                let _ = IpSetManager::remove_ip(&self.backend, &self.table_name, &ip_str, SetKind::TempDeny, None).await;
                match IpSetManager::add_ip(
                    &self.backend,
                    &self.table_name,
                    &ip_str,
                    SetKind::Deny,
                    None,
                    Some(comment_ref),
                    self.deny_file.as_deref(),
                )
                .await
                {
                    Ok(_) => {
                        let event = SecurityEvent::permanent_ban(ip, "ipc-control", 1, comment_ref);
                        self.event_bus.publish(event);
                        ControlResponse::ok(format!("Permanently banned {}", ip))
                    }
                    Err(e) => ControlResponse::err(format!("Failed to apply permanent ban: {}", e)),
                }
            }
            ControlCommand::Unban { ip } => {
                let ip_str = ip.to_string();
                let _ = IpSetManager::remove_ip(&self.backend, &self.table_name, &ip_str, SetKind::TempDeny, None).await;
                let res = IpSetManager::remove_ip(
                    &self.backend,
                    &self.table_name,
                    &ip_str,
                    SetKind::Deny,
                    self.deny_file.as_deref(),
                )
                .await;
                match res {
                    Ok(_) => {
                        let event = SecurityEvent::unban(ip, "IPC unban request");
                        self.event_bus.publish(event);
                        ControlResponse::ok(format!("Unbanned {}", ip))
                    }
                    Err(e) => ControlResponse::err(format!("Failed to remove ban: {}", e)),
                }
            }
        }
    }
}
