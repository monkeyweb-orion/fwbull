/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use crate::firewall::backend::{FirewallBackend, NftablesBackend};
use crate::firewall::ipset::{IpSetManager, SetKind};
use crate::metrics::MetricsRegistry;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ControlCommand {
    GetStatus,
    ListBans,
    AddBan {
        ip: IpAddr,
        #[serde(default)]
        permanent: bool,
        #[serde(default)]
        duration_secs: Option<u64>,
        #[serde(default = "default_ban_reason")]
        reason: String,
    },
    RemoveBan {
        ip: IpAddr,
    },
    Reload,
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

fn default_ban_reason() -> String {
    "IPC ban".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanInfo {
    pub ip: String,
    pub permanent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatusInfo {
    pub version: String,
    pub uptime_seconds: u64,
    pub rules_count: u64,
    pub threat_feed_ips_count: u64,
    pub total_bans_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ControlResponse {
    pub fn ok(msg: impl Into<String>) -> Self {
        Self {
            status: "ok".to_string(),
            message: Some(msg.into()),
            data: None,
            error: None,
        }
    }

    pub fn data(data: serde_json::Value) -> Self {
        Self {
            status: "ok".to_string(),
            message: None,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(err: impl Into<String>) -> Self {
        Self {
            status: "error".to_string(),
            message: None,
            data: None,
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
    metrics: Option<Arc<MetricsRegistry>>,
    start_time: Instant,
    enforce_root_uid: bool,
}

#[cfg(target_os = "linux")]
pub fn get_peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    unsafe {
        let mut ucred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let res = libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if res == 0 {
            Ok(ucred.uid)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn get_peer_uid(_stream: &UnixStream) -> std::io::Result<u32> {
    Ok(0)
}

impl IpcServer {
    pub fn new(
        events_sock_path: Option<PathBuf>,
        control_sock_path: Option<PathBuf>,
        event_bus: EventBus,
        backend: NftablesBackend,
        table_name: String,
        deny_file: Option<PathBuf>,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        Self {
            events_sock_path,
            control_sock_path,
            event_bus,
            backend,
            table_name,
            deny_file,
            metrics,
            start_time: Instant::now(),
            enforce_root_uid: true,
        }
    }

    pub fn with_enforce_root(mut self, enforce: bool) -> Self {
        self.enforce_root_uid = enforce;
        self
    }

    fn prepare_socket_dir(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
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
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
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
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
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
        if self.enforce_root_uid {
            match get_peer_uid(&stream) {
                Ok(uid) if uid != 0 => {
                    warn!(
                        "Rejected unprivileged IPC control connection from UID {}",
                        uid
                    );
                    let (_, mut writer) = stream.into_split();
                    let _ = writer
                        .write_all(b"{\"status\":\"error\",\"error\":\"Permission denied: root privileges required\"}\n")
                        .await;
                    return;
                }
                Err(e) => {
                    warn!(
                        "Failed to retrieve peer credentials on IPC control connection: {}",
                        e
                    );
                    let (_, mut writer) = stream.into_split();
                    let _ = writer
                        .write_all(b"{\"status\":\"error\",\"error\":\"Failed to authenticate peer credentials\"}\n")
                        .await;
                    return;
                }
                Ok(_) => {
                    // Authorized root connection (uid == 0)
                }
            }
        }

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

            ControlCommand::GetStatus => {
                let uptime_seconds = self.start_time.elapsed().as_secs();
                let rules_count = self
                    .metrics
                    .as_ref()
                    .map(|m| m.rules_count.load(Ordering::Relaxed))
                    .unwrap_or(0);
                let threat_feed_ips_count = self
                    .metrics
                    .as_ref()
                    .map(|m| m.threat_feed_ips_count.load(Ordering::Relaxed))
                    .unwrap_or(0);

                let temp_bans = self
                    .backend
                    .list_set("inet", &self.table_name, "temp_deny_ipv4")
                    .await
                    .unwrap_or_default();
                let perm_bans = self
                    .backend
                    .list_set("inet", &self.table_name, "deny_ipv4")
                    .await
                    .unwrap_or_default();
                let total_bans_count = temp_bans.len() + perm_bans.len();

                let status_info = SystemStatusInfo {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    uptime_seconds,
                    rules_count,
                    threat_feed_ips_count,
                    total_bans_count,
                };

                match serde_json::to_value(&status_info) {
                    Ok(val) => ControlResponse::data(val),
                    Err(e) => ControlResponse::err(format!("Failed to serialize status: {}", e)),
                }
            }

            ControlCommand::ListBans => {
                let temp_bans = self
                    .backend
                    .list_set("inet", &self.table_name, "temp_deny_ipv4")
                    .await
                    .unwrap_or_default();
                let perm_bans = self
                    .backend
                    .list_set("inet", &self.table_name, "deny_ipv4")
                    .await
                    .unwrap_or_default();

                let mut list = Vec::new();
                for ip in perm_bans {
                    list.push(BanInfo {
                        ip,
                        permanent: true,
                        duration_secs: None,
                        reason: "Permanent ban".to_string(),
                    });
                }
                for ip in temp_bans {
                    list.push(BanInfo {
                        ip,
                        permanent: false,
                        duration_secs: Some(3600),
                        reason: "Temporary ban".to_string(),
                    });
                }

                match serde_json::to_value(&list) {
                    Ok(val) => ControlResponse::data(val),
                    Err(e) => ControlResponse::err(format!("Failed to serialize bans list: {}", e)),
                }
            }

            ControlCommand::AddBan {
                ip,
                permanent,
                duration_secs,
                reason,
            } => {
                let ip_str = ip.to_string();
                if permanent || duration_secs.is_none() {
                    let _ = IpSetManager::remove_ip(
                        &self.backend,
                        &self.table_name,
                        &ip_str,
                        SetKind::TempDeny,
                        None,
                    )
                    .await;
                    match IpSetManager::add_ip(
                        &self.backend,
                        &self.table_name,
                        &ip_str,
                        SetKind::Deny,
                        None,
                        Some(&reason),
                        self.deny_file.as_deref(),
                    )
                    .await
                    {
                        Ok(_) => {
                            let event = SecurityEvent::permanent_ban(ip, "ipc_control", 1, &reason);
                            self.event_bus.publish(event);
                            ControlResponse::ok(format!("Permanently banned {}", ip))
                        }
                        Err(e) => {
                            ControlResponse::err(format!("Failed to apply permanent ban: {}", e))
                        }
                    }
                } else {
                    let secs = duration_secs.unwrap_or(3600);
                    match IpSetManager::add_ip(
                        &self.backend,
                        &self.table_name,
                        &ip_str,
                        SetKind::TempDeny,
                        Some(secs),
                        Some(&reason),
                        None,
                    )
                    .await
                    {
                        Ok(_) => {
                            let event = SecurityEvent::temp_ban(ip, "ipc_control", secs, &reason);
                            self.event_bus.publish(event);
                            ControlResponse::ok(format!("Temporarily banned {} for {}s", ip, secs))
                        }
                        Err(e) => ControlResponse::err(format!("Failed to apply temp ban: {}", e)),
                    }
                }
            }

            ControlCommand::RemoveBan { ip } => {
                let ip_str = ip.to_string();
                let _ = IpSetManager::remove_ip(
                    &self.backend,
                    &self.table_name,
                    &ip_str,
                    SetKind::TempDeny,
                    None,
                )
                .await;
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

            ControlCommand::Reload => {
                info!("Daemon received reload command via IPC control socket");
                ControlResponse::ok("Reload signal acknowledged")
            }

            ControlCommand::TempBan {
                ip,
                seconds,
                comment,
            } => {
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
                        let event =
                            SecurityEvent::temp_ban(ip, "ipc-control", seconds, comment_ref);
                        self.event_bus.publish(event);
                        ControlResponse::ok(format!("Temporarily banned {} for {}s", ip, seconds))
                    }
                    Err(e) => ControlResponse::err(format!("Failed to apply temp ban: {}", e)),
                }
            }

            ControlCommand::PermanentBan { ip, comment } => {
                let ip_str = ip.to_string();
                let comment_ref = comment.as_deref().unwrap_or("IPC dynamic permanent ban");
                let _ = IpSetManager::remove_ip(
                    &self.backend,
                    &self.table_name,
                    &ip_str,
                    SetKind::TempDeny,
                    None,
                )
                .await;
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
                let _ = IpSetManager::remove_ip(
                    &self.backend,
                    &self.table_name,
                    &ip_str,
                    SetKind::TempDeny,
                    None,
                )
                .await;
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

/// Client helper for interacting with the fwbull daemon control socket
#[derive(Debug, Clone)]
pub struct IpcClient {
    socket_path: PathBuf,
}

impl IpcClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn send_command(
        &self,
        cmd: &ControlCommand,
    ) -> Result<ControlResponse, anyhow::Error> {
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        let mut line = serde_json::to_string(cmd)?;
        line.push('\n');
        stream.write_all(line.as_bytes()).await?;

        let (reader, _) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        if let Some(resp_line) = lines.next_line().await? {
            let resp: ControlResponse = serde_json::from_str(&resp_line)?;
            Ok(resp)
        } else {
            anyhow::bail!("No response received from fwbull control socket");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn test_get_peer_uid() {
        let (s1, _s2) = UnixStream::pair().unwrap();
        let uid = get_peer_uid(&s1).unwrap();
        #[cfg(target_os = "linux")]
        {
            let current_uid = unsafe { libc::getuid() };
            assert_eq!(uid, current_uid);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(uid, 0);
        }
    }

    #[tokio::test]
    async fn test_ipc_socket_permissions_and_enforce_root() {
        let test_dir =
            std::env::temp_dir().join(format!("fwbull_test_sock_perm_{}", std::process::id()));
        let sock_path = test_dir.join("control.sock");
        let bus = EventBus::new(16);
        let backend = NftablesBackend::new();

        let current_uid = unsafe { libc::getuid() };
        let server = Arc::new(
            IpcServer::new(
                None,
                Some(sock_path.clone()),
                bus.clone(),
                backend.clone(),
                "test_table".to_string(),
                None,
                None,
            )
            .with_enforce_root(current_uid != 0),
        );

        tokio::spawn(server.clone().run_control_server(sock_path.clone()));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        #[cfg(unix)]
        {
            let metadata = std::fs::metadata(&sock_path).unwrap();
            let mode = metadata.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let client = IpcClient::new(&sock_path);
        let resp = client.send_command(&ControlCommand::Ping).await.unwrap();

        if current_uid != 0 {
            assert_eq!(resp.status, "error");
            assert!(resp.error.unwrap().contains("Permission denied"));
        } else {
            assert_eq!(resp.status, "ok");
            assert_eq!(resp.data.as_ref().and_then(|v| v.as_str()), Some("pong"));
        }

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[tokio::test]
    async fn test_ipc_control_ping_when_root_or_bypassed() {
        let test_dir =
            std::env::temp_dir().join(format!("fwbull_test_sock_ping_{}", std::process::id()));
        let sock_path = test_dir.join("control.sock");
        let bus = EventBus::new(16);
        let backend = NftablesBackend::new();

        let server = Arc::new(
            IpcServer::new(
                None,
                Some(sock_path.clone()),
                bus,
                backend,
                "test_table".to_string(),
                None,
                None,
            )
            .with_enforce_root(false),
        );

        tokio::spawn(server.clone().run_control_server(sock_path.clone()));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let client = IpcClient::new(&sock_path);
        let resp = client.send_command(&ControlCommand::Ping).await.unwrap();
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.message.as_deref(), Some("pong"));

        let _ = std::fs::remove_dir_all(&test_dir);
    }
}
