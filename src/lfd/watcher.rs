use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader, SeekFrom};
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
                    warn!("Error reading log file {:?}: {}. Re-opening...", self.path, e);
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
