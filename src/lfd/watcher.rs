/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader, SeekFrom};
use tokio::process::Command;
use tracing::{info, warn};

pub struct LogWatcher {
    path: PathBuf,
    poll_interval: Duration,
}

impl LogWatcher {
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            poll_interval: Duration::from_millis(500),
        }
    }

    /// Continuously watch the log file and invoke `callback` for every new line.
    /// Handles logrotate (truncation or replacement of inode) automatically.
    pub async fn watch<F>(&self, mut callback: F) -> Result<()>
    where
        F: FnMut(&str),
    {
        info!("Starting log watcher on {:?}", self.path);

        // Wait for log file if it does not exist yet
        while !self.path.exists() {
            warn!("Log file {:?} does not exist yet. Waiting...", self.path);
            tokio::time::sleep(Duration::from_secs(5)).await;
        }

        let mut file = File::open(&self.path)
            .await
            .with_context(|| format!("Failed to open log file {:?}", self.path))?;

        // Seek to the end of the file on startup so we only process new events
        let mut pos = file.seek(SeekFrom::End(0)).await?;
        let mut reader = BufReader::new(file);
        let mut line = String::with_capacity(512);

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => {
                    // EOF reached, check if file was rotated or truncated
                    if let Ok(metadata) = tokio::fs::metadata(&self.path).await {
                        let current_len = metadata.len();
                        if current_len < pos {
                            // File was truncated (e.g. logrotate copytruncate)
                            info!("Log file {:?} truncated. Resetting position.", self.path);
                            let new_file = File::open(&self.path).await?;
                            reader = BufReader::new(new_file);
                            pos = 0;
                        }
                    }

                    tokio::time::sleep(self.poll_interval).await;
                }
                Ok(bytes_read) => {
                    pos += bytes_read as u64;
                    let trimmed = line.trim_end();
                    if !trimmed.is_empty() {
                        callback(trimmed);
                    }
                }
                Err(e) => {
                    warn!(
                        "Error reading log file {:?}: {}. Re-opening...",
                        self.path, e
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if let Ok(new_file) = File::open(&self.path).await {
                        reader = BufReader::new(new_file);
                        pos = 0;
                    }
                }
            }
        }
    }
}

/// Streams real-time log events directly from systemd-journald
pub struct JournaldWatcher {
    units: Vec<String>,
}

impl JournaldWatcher {
    pub fn new(units: &[String]) -> Self {
        Self {
            units: units.to_vec(),
        }
    }

    pub fn build_journalctl_args(&self) -> Vec<String> {
        let mut args = vec![
            "-f".to_string(),
            "-n".to_string(),
            "0".to_string(),
            "-o".to_string(),
            "short-iso".to_string(),
        ];
        for unit in &self.units {
            args.push("-u".to_string());
            args.push(unit.clone());
            args.push(format!("_COMM={}", unit));
        }
        args
    }

    /// Continuously stream events from systemd-journald and invoke `callback` for every new line.
    /// Auto-reconnects if the journalctl process is terminated or restarts.
    pub async fn watch<F>(&self, mut callback: F) -> Result<()>
    where
        F: FnMut(&str),
    {
        let args = self.build_journalctl_args();
        info!(
            "Starting systemd-journald log streamer with units: {:?}",
            self.units
        );

        loop {
            let mut child = match Command::new("journalctl")
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    warn!(
                        "Failed to spawn journalctl process: {}. Retrying in 5 seconds...",
                        e
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };

            let stdout = match child.stdout.take() {
                Some(s) => s,
                None => {
                    warn!("Failed to capture journalctl stdout. Retrying in 5 seconds...");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };

            let mut reader = BufReader::new(stdout);
            let mut line = String::with_capacity(512);

            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => {
                        // Process exited or closed stdout
                        warn!("journalctl stream ended. Re-spawning in 2 seconds...");
                        break;
                    }
                    Ok(_) => {
                        let trimmed = line.trim_end();
                        if !trimmed.is_empty() {
                            callback(trimmed);
                        }
                    }
                    Err(e) => {
                        warn!("Error reading journalctl stream: {}. Re-spawning...", e);
                        break;
                    }
                }
            }

            let _ = child.kill().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_journald_watcher_args_generation() {
        let units = vec!["ssh".to_string(), "sshd".to_string(), "dovecot".to_string()];
        let watcher = JournaldWatcher::new(&units);
        let args = watcher.build_journalctl_args();

        assert!(args.contains(&"-f".to_string()));
        assert!(args.contains(&"-o".to_string()));
        assert!(args.contains(&"short-iso".to_string()));
        assert!(args.contains(&"-u".to_string()));
        assert!(args.contains(&"ssh".to_string()));
        assert!(args.contains(&"_COMM=sshd".to_string()));
        assert!(args.contains(&"_COMM=dovecot".to_string()));
    }
}
