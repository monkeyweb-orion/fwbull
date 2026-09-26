/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::ProcessWatchdogConfig;
use crate::events::bus::EventBus;
use crate::events::SecurityEvent;
use std::collections::{HashMap, HashSet};
use std::fs;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

/// Structured representation of an active Linux process
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub cmdline: String,
    pub username: String,
    pub uid: u32,
    pub runtime_secs: u64,
    pub rss_mb: u64,
}

/// In-memory cache for mapping Unix UIDs to usernames
#[derive(Debug, Clone)]
pub struct UidResolver {
    cache: HashMap<u32, String>,
}

impl UidResolver {
    pub fn new() -> Self {
        let mut resolver = Self {
            cache: HashMap::new(),
        };
        resolver.load_passwd("/etc/passwd");
        resolver
            .cache
            .entry(0)
            .or_insert_with(|| "root".to_string());
        resolver
    }

    pub fn load_passwd(&mut self, path: &str) {
        if let Ok(content) = fs::read_to_string(path) {
            self.load_from_str(&content);
        }
    }

    pub fn load_from_str(&mut self, content: &str) {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 {
                if let Ok(uid) = parts[2].parse::<u32>() {
                    self.cache.insert(uid, parts[0].to_string());
                }
            }
        }
    }

    pub fn resolve(&mut self, uid: u32) -> String {
        if let Some(name) = self.cache.get(&uid) {
            return name.clone();
        }
        // Lazy lookup fallback on cache miss
        self.load_passwd("/etc/passwd");
        if let Some(name) = self.cache.get(&uid) {
            return name.clone();
        }
        let fallback = uid.to_string();
        self.cache.insert(uid, fallback.clone());
        fallback
    }

    pub fn get_cached(&self, uid: u32) -> Option<&String> {
        self.cache.get(&uid)
    }
}

impl Default for UidResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// System page size in bytes for RSS calculation
pub fn get_page_size() -> u64 {
    #[cfg(unix)]
    unsafe {
        let sz = libc::sysconf(libc::_SC_PAGESIZE);
        if sz > 0 {
            sz as u64
        } else {
            4096
        }
    }
    #[cfg(not(unix))]
    {
        4096
    }
}

/// Lightweight parser for /proc/[pid]/statm resident set size (RSS)
pub fn parse_statm_rss_mb(pid: u32, page_size: u64) -> Option<u64> {
    let mut buf = [0u8; 128];
    let path = format!("/proc/{}/statm", pid);
    let mut file = fs::File::open(path).ok()?;
    use std::io::Read;
    let n = file.read(&mut buf).ok()?;
    let text = std::str::from_utf8(&buf[..n]).ok()?;
    let mut iter = text.split_whitespace();
    let _size = iter.next()?;
    let resident_pages: u64 = iter.next()?.parse().ok()?;
    let rss_bytes = resident_pages.saturating_mul(page_size);
    Some(rss_bytes / (1024 * 1024))
}

/// Parse /proc/[pid]/stat for runtime (seconds) and starttime (ticks)
pub fn read_stat_runtime_and_starttime(pid: u32, uptime_secs: u64) -> Option<(u64, u64)> {
    let mut buf = [0u8; 512];
    let path = format!("/proc/{}/stat", pid);
    let mut file = fs::File::open(path).ok()?;
    use std::io::Read;
    let n = file.read(&mut buf).ok()?;
    let content = std::str::from_utf8(&buf[..n]).ok()?;
    let rparen = content.rfind(')')?;
    let rest = &content[rparen + 1..];
    // starttime is field 22 in /proc/[pid]/stat (index 19 in 0-indexed slice after comm)
    let starttime_str = rest.split_whitespace().nth(19)?;
    let starttime_ticks: u64 = starttime_str.parse().ok()?;
    let starttime_secs = starttime_ticks / 100; // Standard Linux 100Hz ticks
    let runtime_secs = uptime_secs.saturating_sub(starttime_secs);
    Some((runtime_secs, starttime_ticks))
}

pub struct ProcScanner;

impl ProcScanner {
    /// Read process UID directly from directory metadata without opening files
    pub fn read_pid_uid(pid: u32) -> Option<u32> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(format!("/proc/{}", pid)).ok().map(|m| m.uid())
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            None
        }
    }

    /// Fast hierarchical inspection of a single PID:
    /// 1. readlink(/proc/<pid>/exe): fast exit on kernel threads and ignored binaries
    /// 2. metadata.st_uid(): fast exit on ignored users
    /// 3. statm (if check_rss) / stat (if check_runtime)
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_pid_fast(
        pid: u32,
        uptime_secs: u64,
        page_size: u64,
        filter: &ProcessIgnoreFilter,
        resolver: &mut UidResolver,
        check_temp_dirs: bool,
        max_runtime_secs: u64,
        max_rss_mb: u64,
    ) -> Option<(ProcessInfo, Option<u64>)> {
        // Step 1: readlink /proc/<pid>/exe
        // If this fails (ENOENT/permission/kernel thread), skip immediately!
        let exe_path_buf = fs::read_link(format!("/proc/{}/exe", pid)).ok()?;
        let exe_path = exe_path_buf.to_string_lossy().to_string();

        let is_volatile = check_temp_dirs && is_volatile_path(&exe_path);

        // If not volatile, check if it's ignored
        if !is_volatile && filter.is_exe_or_name_ignored(&exe_path) {
            return None;
        }

        let name = exe_path_buf
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".to_string());

        if !is_volatile && filter.ignored_names.contains(&name.to_lowercase()) {
            return None;
        }

        // Step 2: Read UID from directory metadata
        let uid = Self::read_pid_uid(pid).unwrap_or(0);
        let username = resolver.resolve(uid);

        if !is_volatile && filter.is_user_ignored(&username) {
            return None;
        }

        // Step 3: Parse RSS via statm if required
        let rss_mb = if max_rss_mb > 0 || is_volatile {
            parse_statm_rss_mb(pid, page_size).unwrap_or(0)
        } else {
            0
        };

        // Step 4: Parse runtime & starttime via stat
        let (runtime_secs, starttime_ticks) = if max_runtime_secs > 0 || is_volatile {
            read_stat_runtime_and_starttime(pid, uptime_secs)
                .map(|(rt, st)| (rt, Some(st)))
                .unwrap_or((0, None))
        } else {
            (0, None)
        };

        let cmdline = String::new();

        Some((
            ProcessInfo {
                pid,
                name,
                exe_path: Some(exe_path),
                cmdline,
                username,
                uid,
                runtime_secs,
                rss_mb,
            },
            starttime_ticks,
        ))
    }

    /// Read process details for a specific PID (backwards-compatible API)
    pub fn inspect_pid(pid: u32, uptime_secs: u64) -> Option<ProcessInfo> {
        let mut resolver = UidResolver::new();
        let filter = ProcessIgnoreFilter {
            ignored_names: HashSet::new(),
            ignored_users: HashSet::new(),
        };
        let page_size = get_page_size();
        let (mut proc, _) = Self::inspect_pid_fast(
            pid,
            uptime_secs,
            page_size,
            &filter,
            &mut resolver,
            true,
            1,
            1,
        )?;
        proc.cmdline = fs::read(format!("/proc/{}/cmdline", pid))
            .map(|b| {
                let s = String::from_utf8_lossy(&b);
                s.replace('\0', " ").trim().to_string()
            })
            .unwrap_or_default();
        Some(proc)
    }

    /// Collect all active processes by inspecting /proc
    pub fn scan_processes() -> Vec<ProcessInfo> {
        let mut resolver = UidResolver::new();
        let filter = ProcessIgnoreFilter {
            ignored_names: HashSet::new(),
            ignored_users: HashSet::new(),
        };
        let uptime_secs = Self::get_system_uptime();
        let page_size = get_page_size();
        let mut processes = Vec::new();

        let proc_dir = match fs::read_dir("/proc") {
            Ok(d) => d,
            Err(e) => {
                debug!("Failed to read /proc: {}", e);
                return processes;
            }
        };

        for entry in proc_dir.flatten() {
            let file_name = entry.file_name();
            let pid_str = file_name.to_string_lossy();
            if let Ok(pid) = pid_str.parse::<u32>() {
                if let Some((mut pinfo, _)) = Self::inspect_pid_fast(
                    pid,
                    uptime_secs,
                    page_size,
                    &filter,
                    &mut resolver,
                    true,
                    1,
                    1,
                ) {
                    pinfo.cmdline = fs::read(format!("/proc/{}/cmdline", pid))
                        .map(|b| {
                            let s = String::from_utf8_lossy(&b);
                            s.replace('\0', " ").trim().to_string()
                        })
                        .unwrap_or_default();
                    processes.push(pinfo);
                }
            }
        }

        processes
    }

    pub fn get_system_uptime() -> u64 {
        if let Ok(content) = fs::read_to_string("/proc/uptime") {
            if let Some(first) = content.split_whitespace().next() {
                if let Ok(secs) = first.parse::<f64>() {
                    return secs as u64;
                }
            }
        }
        0
    }
}

/// Checks if an executable path is running from a volatile/temporary directory
pub fn is_volatile_path(exe: &str) -> bool {
    let p = exe.trim();
    p.starts_with("/tmp/")
        || p.starts_with("/dev/shm/")
        || p.starts_with("/var/tmp/")
        || p.starts_with("/run/user/")
        || p.starts_with("/run/shm/")
}

/// Terminate a process via direct libc::kill syscall with starttime verification against PID recycling
pub fn kill_process_safe(pid: u32, expected_starttime: Option<u64>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if pid <= 1 {
            warn!("Refusing to kill reserved PID {}", pid);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing to kill reserved PID",
            ));
        }

        // 1. Verify consistency to avoid killing recycled PIDs
        if let Some(expected_ticks) = expected_starttime {
            if let Some((_, current_ticks)) = read_stat_runtime_and_starttime(pid, 0) {
                if current_ticks != expected_ticks {
                    warn!(
                        "Refusing to kill PID {}: process starttime changed (expected {}, found {}). Likely PID recycling.",
                        pid, expected_ticks, current_ticks
                    );
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "Process starttime changed, possible PID recycling",
                    ));
                }
            } else {
                // Process already terminated
                return Ok(());
            }
        }

        // 2. Direct syscall via libc::kill
        let res = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if res == 0 {
            info!("Successfully sent SIGKILL to PID {}", pid);
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                // Process already terminated
                Ok(())
            } else {
                Err(err)
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        let _ = expected_starttime;
        Ok(())
    }
}

/// Terminate a process via SIGKILL (backwards-compatible wrapper)
pub fn kill_process(pid: u32) -> std::io::Result<()> {
    kill_process_safe(pid, None)
}

/// Process ignore matcher
#[derive(Debug, Clone)]
pub struct ProcessIgnoreFilter {
    pub ignored_names: HashSet<String>,
    pub ignored_users: HashSet<String>,
}

impl ProcessIgnoreFilter {
    pub fn new(config: &ProcessWatchdogConfig) -> Self {
        let mut ignored_names = HashSet::new();
        let mut ignored_users = HashSet::new();

        for name in &config.ignore_processes {
            ignored_names.insert(name.trim().to_lowercase());
        }

        for user in &config.ignore_users {
            ignored_users.insert(user.trim().to_lowercase());
        }

        if let Some(ref file_path) = config.ignore_file {
            if let Ok(content) = fs::read_to_string(file_path) {
                for line in content.lines() {
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        ignored_names.insert(line.to_lowercase());
                    }
                }
            }
        }

        Self {
            ignored_names,
            ignored_users,
        }
    }

    pub fn is_exe_or_name_ignored(&self, exe: &str) -> bool {
        let exe_lower = exe.to_lowercase();
        if self.ignored_names.contains(&exe_lower) {
            return true;
        }
        if let Some(file_name) = std::path::Path::new(exe).file_name() {
            let fname_lower = file_name.to_string_lossy().to_lowercase();
            if self.ignored_names.contains(&fname_lower) {
                return true;
            }
        }
        self.ignored_names.iter().any(|ign| exe_lower.contains(ign))
    }

    pub fn is_user_ignored(&self, username: &str) -> bool {
        self.ignored_users.contains(&username.to_lowercase())
    }

    pub fn is_ignored(&self, proc: &ProcessInfo) -> bool {
        let name_lower = proc.name.to_lowercase();
        if self.ignored_names.contains(&name_lower) {
            return true;
        }

        if let Some(ref exe) = proc.exe_path {
            if self.is_exe_or_name_ignored(exe) {
                return true;
            }
        }

        let user_lower = proc.username.to_lowercase();
        if self.ignored_users.contains(&user_lower) {
            return true;
        }

        false
    }
}

/// Continuous background worker for Process Watchdog
#[derive(Clone)]
pub struct ProcessWatchdog {
    config: ProcessWatchdogConfig,
    event_bus: EventBus,
}

impl ProcessWatchdog {
    pub fn new(config: ProcessWatchdogConfig, event_bus: EventBus) -> Self {
        Self { config, event_bus }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let mut interval = tokio::time::interval(self.config.interval());
        info!(
            "Process Watchdog background service started (interval: {}s)",
            self.config.interval_secs
        );

        let filter = ProcessIgnoreFilter::new(&self.config);
        let mut uid_resolver = UidResolver::new();

        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        info!("Process Watchdog background service stopping");
                        break;
                    }
                }
                _ = interval.tick() => {
                    let watchdog = self.clone();
                    let filter_clone = filter.clone();
                    let resolver_clone = uid_resolver.clone();

                    match tokio::task::spawn_blocking(move || {
                        watchdog.scan_and_enforce_sync(&filter_clone, resolver_clone)
                    }).await {
                        Ok((_events, updated_resolver)) => {
                            uid_resolver = updated_resolver;
                        }
                        Err(e) => {
                            error!("Error in Process Watchdog blocking scan: {}", e);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub fn scan_and_enforce_sync(
        &self,
        filter: &ProcessIgnoreFilter,
        mut resolver: UidResolver,
    ) -> (Vec<SecurityEvent>, UidResolver) {
        let uptime_secs = ProcScanner::get_system_uptime();
        let page_size = get_page_size();
        let mut emitted_events = Vec::new();

        let proc_dir = match fs::read_dir("/proc") {
            Ok(d) => d,
            Err(e) => {
                debug!("Failed to read /proc: {}", e);
                return (emitted_events, resolver);
            }
        };

        for entry in proc_dir.flatten() {
            let file_name = entry.file_name();
            let pid_str = file_name.to_string_lossy();
            let pid = match pid_str.parse::<u32>() {
                Ok(p) => p,
                Err(_) => continue,
            };

            let (mut proc, starttime_ticks) = match ProcScanner::inspect_pid_fast(
                pid,
                uptime_secs,
                page_size,
                filter,
                &mut resolver,
                self.config.check_temp_dirs,
                self.config.max_runtime_secs,
                self.config.max_rss_mb,
            ) {
                Some(res) => res,
                None => continue,
            };

            let mut alert_reason = None;

            // 1. Check volatile directory execution
            if self.config.check_temp_dirs {
                if let Some(ref exe) = proc.exe_path {
                    if is_volatile_path(exe) {
                        alert_reason = Some(format!(
                            "Process executing from volatile/temporary directory: {}",
                            exe
                        ));
                    }
                }
            }

            // 2. Check maximum continuous runtime
            if alert_reason.is_none()
                && self.config.max_runtime_secs > 0
                && proc.runtime_secs > self.config.max_runtime_secs
            {
                alert_reason = Some(format!(
                    "Process exceeded maximum runtime ({}s > {}s limit)",
                    proc.runtime_secs, self.config.max_runtime_secs
                ));
            }

            // 3. Check maximum RSS memory
            if alert_reason.is_none()
                && self.config.max_rss_mb > 0
                && proc.rss_mb > self.config.max_rss_mb
            {
                alert_reason = Some(format!(
                    "Process exceeded maximum RSS memory ({}MB > {}MB limit)",
                    proc.rss_mb, self.config.max_rss_mb
                ));
            }

            if let Some(reason) = alert_reason {
                // Lazily fetch full cmdline only on alert
                proc.cmdline = fs::read(format!("/proc/{}/cmdline", pid))
                    .map(|b| {
                        let s = String::from_utf8_lossy(&b);
                        s.replace('\0', " ").trim().to_string()
                    })
                    .unwrap_or_default();

                let mut killed = false;
                if self.config.kill_process {
                    match kill_process_safe(proc.pid, starttime_ticks) {
                        Ok(_) => {
                            killed = true;
                            warn!(
                                "🚨 PROCESS WATCHDOG TERMINATED: PID {} ({}) - Reason: {}",
                                proc.pid, proc.name, reason
                            );
                        }
                        Err(e) => {
                            error!(
                                "Failed to terminate non-compliant PID {} ({}): {}",
                                proc.pid, proc.name, e
                            );
                        }
                    }
                } else {
                    warn!(
                        "⚠️  PROCESS WATCHDOG ALERT: PID {} ({}) by user '{}' - Reason: {}",
                        proc.pid, proc.name, proc.username, reason
                    );
                }

                let event = SecurityEvent::process_alert(
                    proc.pid,
                    proc.name.clone(),
                    proc.exe_path.clone().unwrap_or_default(),
                    proc.username.clone(),
                    proc.runtime_secs,
                    proc.rss_mb,
                    reason,
                    killed,
                );

                self.event_bus.publish(event.clone());
                emitted_events.push(event);
            }
        }

        (emitted_events, resolver)
    }

    pub fn scan_and_enforce(&self, filter: &ProcessIgnoreFilter) -> Vec<SecurityEvent> {
        let resolver = UidResolver::new();
        let (events, _) = self.scan_and_enforce_sync(filter, resolver);
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_volatile_path_detection() {
        assert!(is_volatile_path("/tmp/miner"));
        assert!(is_volatile_path("/dev/shm/.x"));
        assert!(is_volatile_path("/var/tmp/script.sh"));
        assert!(!is_volatile_path("/usr/bin/python3"));
        assert!(!is_volatile_path("/usr/sbin/nginx"));
    }

    #[test]
    fn test_uid_resolver_caching_and_lazy_load() {
        let mut resolver = UidResolver {
            cache: HashMap::new(),
        };
        let sample_passwd = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nalice:x:1001:1001::/home/alice:/bin/sh\n";
        resolver.load_from_str(sample_passwd);

        assert_eq!(resolver.resolve(0), "root");
        assert_eq!(resolver.resolve(33), "www-data");
        assert_eq!(resolver.resolve(1001), "alice");

        // Non-existent UID falls back to string and caches it
        let resolved = resolver.resolve(9999);
        assert_eq!(resolved, "9999");
        assert_eq!(resolver.get_cached(9999), Some(&"9999".to_string()));
    }

    #[test]
    fn test_process_ignore_filter() {
        let cfg = ProcessWatchdogConfig {
            ignore_processes: vec!["nginx".to_string(), "/usr/sbin/sshd".to_string()],
            ignore_users: vec!["root".to_string()],
            ..Default::default()
        };

        let filter = ProcessIgnoreFilter::new(&cfg);

        let proc_nginx = ProcessInfo {
            pid: 100,
            name: "nginx".to_string(),
            exe_path: Some("/usr/sbin/nginx".to_string()),
            cmdline: "nginx: master".to_string(),
            username: "www-data".to_string(),
            uid: 33,
            runtime_secs: 5000,
            rss_mb: 20,
        };

        let proc_root = ProcessInfo {
            pid: 1,
            name: "systemd".to_string(),
            exe_path: Some("/lib/systemd/systemd".to_string()),
            cmdline: "/sbin/init".to_string(),
            username: "root".to_string(),
            uid: 0,
            runtime_secs: 10000,
            rss_mb: 30,
        };

        let proc_malicious = ProcessInfo {
            pid: 666,
            name: "kworker_fake".to_string(),
            exe_path: Some("/tmp/kworker_fake".to_string()),
            cmdline: "./kworker_fake".to_string(),
            username: "guest".to_string(),
            uid: 1001,
            runtime_secs: 100,
            rss_mb: 5,
        };

        assert!(filter.is_ignored(&proc_nginx));
        assert!(filter.is_ignored(&proc_root));
        assert!(!filter.is_ignored(&proc_malicious));
    }

    #[test]
    fn test_statm_rss_calculation_logic() {
        let page_size = 4096u64;
        let sample_statm = "1000 256 100 50 0 20 0";
        let mut iter = sample_statm.split_whitespace();
        let _size = iter.next().unwrap();
        let resident_pages: u64 = iter.next().unwrap().parse().unwrap();
        let rss_bytes = resident_pages * page_size;
        let rss_mb = rss_bytes / (1024 * 1024);
        assert_eq!(resident_pages, 256);
        assert_eq!(rss_mb, 1); // 256 pages * 4096 = 1,048,576 bytes = 1 MB
    }

    #[test]
    fn test_pid_recycling_abort_on_starttime_mismatch() {
        // Test kill_process_safe aborts when expected_starttime != current_ticks
        let current_pid = std::process::id();
        let bogus_starttime = 99999999999u64; // Will definitely not match current process starttime

        let result = kill_process_safe(current_pid, Some(bogus_starttime));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
