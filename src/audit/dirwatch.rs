/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::DirwatchConfig;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

/// ELF magic header bytes: 0x7F 'E' 'L' 'F'
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// Checks if a file starts with the standard Linux ELF magic header.
pub fn is_elf_file<P: AsRef<Path>>(path: P) -> bool {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };

    let mut header = [0u8; 4];
    if file.read_exact(&mut header).is_ok() {
        header == ELF_MAGIC
    } else {
        false
    }
}

/// Neutralizes execution and read permissions on a suspicious file (chmod 0000).
pub fn quarantine_file<P: AsRef<Path>>(path: P) -> std::io::Result<()> {
    let p = path.as_ref();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(p, perms)?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = std::fs::metadata(p)?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(p, perms)?;
    }
    Ok(())
}

/// Inspects a file against configured extension rules and ELF magic headers.
/// Returns `Some((file_type, reason))` if deemed suspicious, or `None` if benign.
pub fn inspect_file(
    path: &Path,
    scan_extensions: &[String],
    check_elf: bool,
) -> Option<(String, String)> {
    if !path.is_file() {
        return None;
    }

    // 1. Check file extension against configured suspicious extensions
    if let Some(ext_os) = path.extension() {
        if let Some(ext) = ext_os.to_str() {
            let ext_lower = ext.to_ascii_lowercase();
            if scan_extensions
                .iter()
                .any(|e| e.to_ascii_lowercase() == ext_lower)
            {
                let file_type = match ext_lower.as_str() {
                    "php" => "PHP Script",
                    "py" => "Python Script",
                    "sh" => "Shell Script",
                    "pl" => "Perl Script",
                    "cgi" => "CGI Script",
                    "so" => "Shared Object Library",
                    "exe" => "Windows Executable",
                    _ => "Suspicious Script",
                };
                return Some((
                    file_type.to_string(),
                    format!(
                        "Suspicious script file (.{}) in watched directory",
                        ext_lower
                    ),
                ));
            }
        }
    }

    // 2. Check for ELF magic header (stealth dropper binary without standard extension)
    if check_elf && is_elf_file(path) {
        return Some((
            "ELF Executable".to_string(),
            "ELF binary executable detected in temporary/volatile directory".to_string(),
        ));
    }

    None
}

/// Asynchronous Directory Watcher for real-time exploit and webshell detection.
pub struct Dirwatcher {
    config: DirwatchConfig,
    event_bus: EventBus,
}

impl Dirwatcher {
    pub fn new(config: DirwatchConfig, event_bus: EventBus) -> Self {
        Self { config, event_bus }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let (tx, mut rx) = mpsc::unbounded_channel::<Event>();

        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                if let Ok(event) = res {
                    let _ = tx.send(event);
                }
            },
            Config::default(),
        )?;

        for path in &self.config.paths {
            if path.exists() {
                match watcher.watch(path, RecursiveMode::Recursive) {
                    Ok(_) => info!("Dirwatch monitoring directory: {}", path.display()),
                    Err(e) => warn!("Failed to watch directory {}: {}", path.display(), e),
                }
            } else {
                debug!(
                    "Dirwatch skipping non-existent directory: {}",
                    path.display()
                );
            }
        }

        info!("Dirwatcher background service started");

        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        info!("Dirwatcher background service stopping");
                        break;
                    }
                }
                res = rx.recv() => {
                    match res {
                        Some(event) => self.handle_event(event),
                        None => {
                            info!("Dirwatcher channel closed. Exiting service.");
                            break;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn handle_event(&self, event: Event) {
        match event.kind {
            EventKind::Create(_) | EventKind::Modify(_) => {
                for path in event.paths {
                    if let Some((file_type, reason)) =
                        inspect_file(&path, &self.config.scan_extensions, self.config.check_elf)
                    {
                        let path_str = path.display().to_string();
                        let mut quarantined = false;

                        if self.config.quarantine {
                            match quarantine_file(&path) {
                                Ok(_) => {
                                    quarantined = true;
                                    warn!(
                                        "QUARANTINE: Neutralized permissions (chmod 0000) on suspicious file {} ({})",
                                        path_str, file_type
                                    );
                                }
                                Err(e) => {
                                    error!(
                                        "Failed to quarantine suspicious file {}: {}",
                                        path_str, e
                                    );
                                }
                            }
                        } else {
                            warn!(
                                "ALERT: Detected suspicious file {} ({}) - quarantine disabled",
                                path_str, file_type
                            );
                        }

                        let sec_event = SecurityEvent::exploit_detected(
                            path_str,
                            file_type,
                            quarantined,
                            reason,
                        );

                        self.event_bus.publish(sec_event);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_elf_header_detection() {
        let temp_dir = std::env::temp_dir();
        let elf_path = temp_dir.join("fwbull_test_elf.bin");
        let non_elf_path = temp_dir.join("fwbull_test_plain.txt");

        // Write pseudo ELF file
        {
            let mut f = File::create(&elf_path).unwrap();
            f.write_all(&[0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00])
                .unwrap();
        }

        // Write plain text file
        {
            let mut f = File::create(&non_elf_path).unwrap();
            f.write_all(b"Hello world\n").unwrap();
        }

        assert!(is_elf_file(&elf_path));
        assert!(!is_elf_file(&non_elf_path));

        let _ = std::fs::remove_file(elf_path);
        let _ = std::fs::remove_file(non_elf_path);
    }

    #[test]
    fn test_inspect_file_extension_and_elf() {
        let temp_dir = std::env::temp_dir();
        let php_path = temp_dir.join("shell.php");
        let txt_path = temp_dir.join("notes.txt");
        let hidden_elf = temp_dir.join(".stealth_dropper");

        {
            let mut f = File::create(&php_path).unwrap();
            f.write_all(b"<?php system($_GET['c']); ?>").unwrap();
        }
        {
            let mut f = File::create(&txt_path).unwrap();
            f.write_all(b"Benign note").unwrap();
        }
        {
            let mut f = File::create(&hidden_elf).unwrap();
            f.write_all(&[0x7f, b'E', b'L', b'F', 0x01]).unwrap();
        }

        let extensions = vec!["php".to_string(), "sh".to_string(), "py".to_string()];

        let php_res = inspect_file(&php_path, &extensions, true);
        assert!(php_res.is_some());
        assert_eq!(php_res.unwrap().0, "PHP Script");

        let txt_res = inspect_file(&txt_path, &extensions, true);
        assert!(txt_res.is_none());

        let elf_res = inspect_file(&hidden_elf, &extensions, true);
        assert!(elf_res.is_some());
        assert_eq!(elf_res.unwrap().0, "ELF Executable");

        let _ = std::fs::remove_file(php_path);
        let _ = std::fs::remove_file(txt_path);
        let _ = std::fs::remove_file(hidden_elf);
    }

    #[cfg(unix)]
    #[test]
    fn test_quarantine_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir.join("quarantine_test.sh");

        {
            let mut f = File::create(&file_path).unwrap();
            f.write_all(b"#!/bin/sh\necho pwned\n").unwrap();
            let perms = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&file_path, perms).unwrap();
        }

        assert!(quarantine_file(&file_path).is_ok());

        let meta = std::fs::metadata(&file_path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o000);

        let _ = std::fs::remove_file(file_path);
    }

    #[tokio::test]
    async fn test_dirwatch_async_event_handling() {
        let temp_dir = std::env::temp_dir().join(format!(
            "fwbull_test_dir_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);

        let bus = EventBus::default();
        let mut sub = bus.subscribe();

        let config = DirwatchConfig {
            enabled: true,
            paths: vec![temp_dir.clone()],
            quarantine: true,
            scan_extensions: vec!["php".to_string(), "sh".to_string()],
            check_elf: true,
        };

        let watcher = Dirwatcher::new(config, bus);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(async move {
            let _ = watcher.run(shutdown_rx).await;
        });

        // Small delay to ensure inotify watch registered
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Create suspicious file in watched dir
        let exploit_file = temp_dir.join("webshell.php");
        {
            let mut f = File::create(&exploit_file).unwrap();
            f.write_all(b"<?php passthru($_GET['cmd']); ?>").unwrap();
        }

        // Wait for event on bus
        let mut found = None;
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(tokio::time::Duration::from_millis(300), sub.recv()).await {
                Ok(Ok(ev)) => {
                    if matches!(ev, SecurityEvent::ExploitDetected { .. }) {
                        found = Some(ev);
                        break;
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
                _ => {}
            }
        }

        assert!(
            found.is_some(),
            "Timed out waiting for ExploitDetected event"
        );
        let event = found.unwrap();

        match event {
            SecurityEvent::ExploitDetected {
                path,
                file_type,
                quarantined,
                ..
            } => {
                assert!(path.contains("webshell.php"));
                assert_eq!(file_type, "PHP Script");
                assert!(quarantined);
            }
            _ => panic!("Expected ExploitDetected event, got {:?}", event),
        }

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&exploit_file, std::fs::Permissions::from_mode(0o644));
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
