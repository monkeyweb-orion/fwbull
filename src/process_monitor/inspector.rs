/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::config::ProcessMonitorConfig;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessAnomaly {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub cmdline: String,
    pub username: String,
    pub uid: u32,
    pub reason: String,
    pub is_deleted: bool,
    pub starttime: Option<u64>,
}

/// Helper to check if a path matches a wildcard pattern (e.g. `/usr/libexec/*`)
pub fn matches_glob_or_prefix(path: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        path.starts_with(prefix)
    } else {
        path == pattern
    }
}

/// Check if a path starts with any forbidden directory
pub fn is_in_forbidden_dir(path: &str, forbidden_paths: &[String]) -> Option<String> {
    for dir in forbidden_paths {
        let clean_dir = dir.trim_end_matches('/');
        if path == clean_dir || path.starts_with(&format!("{}/", clean_dir)) {
            return Some(dir.clone());
        }
    }
    None
}

/// Check if an exe, name or user is whitelisted
pub fn is_whitelisted(
    exe_path: &str,
    exe_name: &str,
    username: &str,
    uid: u32,
    config: &ProcessMonitorConfig,
) -> bool {
    // 1. Check ignore_users
    for user in &config.ignore_users {
        if user.eq_ignore_ascii_case(username) || user == &uid.to_string() {
            return true;
        }
    }

    // 2. Check ignore_executables
    for ign_exe in &config.ignore_executables {
        if ign_exe.eq_ignore_ascii_case(exe_name) {
            return true;
        }
    }

    // 3. Check ignore_paths
    for ign_path in &config.ignore_paths {
        if matches_glob_or_prefix(exe_path, ign_path) {
            return true;
        }
    }

    false
}

/// Read process commandline from /proc/<pid>/cmdline
pub fn read_cmdline(pid: u32) -> String {
    fs::read(format!("/proc/{}/cmdline", pid))
        .map(|bytes| {
            let s = String::from_utf8_lossy(&bytes);
            s.replace('\0', " ").trim().to_string()
        })
        .unwrap_or_default()
}

/// Inspect a PID to determine if it violates process security policy
pub fn inspect_process(
    pid: u32,
    config: &ProcessMonitorConfig,
    mut resolve_username: impl FnMut(u32) -> String,
) -> Option<ProcessAnomaly> {
    let link_path = format!("/proc/{}/exe", pid);
    let exe_symlink = match fs::read_link(&link_path) {
        Ok(path) => path,
        Err(_) => return None, // Kernel thread, process exited, or permission denied
    };

    let exe_path_str = exe_symlink.to_string_lossy().to_string();
    let is_deleted = exe_path_str.ends_with(" (deleted)") || exe_path_str.contains("(deleted)");

    let clean_exe_path = if is_deleted {
        exe_path_str.replace(" (deleted)", "").trim().to_string()
    } else {
        exe_path_str.clone()
    };

    let exe_name = Path::new(&clean_exe_path)
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let uid = fs::metadata(format!("/proc/{}", pid))
        .map(|m| m.uid())
        .unwrap_or(0);

    let username = resolve_username(uid);

    if is_whitelisted(&clean_exe_path, &exe_name, &username, uid, config) {
        return None;
    }

    // Read starttime from /proc/<pid>/stat for PID recycling verification
    let starttime =
        crate::audit::procwatch::read_stat_runtime_and_starttime(pid, 0).map(|(_, ticks)| ticks);

    // Check 1: Forbidden execution directory
    if let Some(forbidden) = is_in_forbidden_dir(&clean_exe_path, &config.forbidden_paths) {
        let cmdline = read_cmdline(pid);
        return Some(ProcessAnomaly {
            pid,
            name: exe_name,
            exe_path: exe_path_str,
            cmdline: if cmdline.is_empty() {
                clean_exe_path
            } else {
                cmdline
            },
            username,
            uid,
            reason: format!("Binary executed from forbidden directory '{}'", forbidden),
            is_deleted,
            starttime,
        });
    }

    // Check 2: Deleted binary execution
    if config.detect_deleted_binaries && is_deleted {
        let cmdline = read_cmdline(pid);
        return Some(ProcessAnomaly {
            pid,
            name: exe_name,
            exe_path: exe_path_str,
            cmdline: if cmdline.is_empty() {
                clean_exe_path
            } else {
                cmdline
            },
            username,
            uid,
            reason: "Process running from deleted executable on disk".to_string(),
            is_deleted: true,
            starttime,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matches_glob_or_prefix() {
        assert!(matches_glob_or_prefix(
            "/usr/libexec/myservice",
            "/usr/libexec/*"
        ));
        assert!(matches_glob_or_prefix(
            "/usr/libexec/myservice",
            "/usr/libexec/myservice"
        ));
        assert!(!matches_glob_or_prefix("/bin/myservice", "/usr/libexec/*"));
    }

    #[test]
    fn test_is_in_forbidden_dir() {
        let forbidden = vec![
            "/tmp".to_string(),
            "/var/tmp".to_string(),
            "/dev/shm".to_string(),
            "/run/user".to_string(),
        ];

        assert_eq!(
            is_in_forbidden_dir("/tmp/malware", &forbidden),
            Some("/tmp".to_string())
        );
        assert_eq!(
            is_in_forbidden_dir("/dev/shm/hidden", &forbidden),
            Some("/dev/shm".to_string())
        );
        assert_eq!(
            is_in_forbidden_dir("/var/tmp/script.sh", &forbidden),
            Some("/var/tmp".to_string())
        );
        assert_eq!(
            is_in_forbidden_dir("/run/user/1000/app", &forbidden),
            Some("/run/user".to_string())
        );

        assert_eq!(is_in_forbidden_dir("/usr/bin/nginx", &forbidden), None);
        assert_eq!(is_in_forbidden_dir("/usr/local/bin/app", &forbidden), None);
    }

    #[test]
    fn test_is_whitelisted() {
        let config = ProcessMonitorConfig {
            ignore_users: vec!["root".to_string(), "mysql".to_string()],
            ignore_executables: vec!["custom_daemon".to_string()],
            ignore_paths: vec!["/opt/custom/*".to_string()],
            ..Default::default()
        };

        // Whitelisted user
        assert!(is_whitelisted(
            "/tmp/anything",
            "anything",
            "root",
            0,
            &config
        ));
        assert!(is_whitelisted(
            "/tmp/anything",
            "anything",
            "mysql",
            999,
            &config
        ));

        // Whitelisted executable name
        assert!(is_whitelisted(
            "/tmp/custom_daemon",
            "custom_daemon",
            "nobody",
            65534,
            &config
        ));

        // Whitelisted path
        assert!(is_whitelisted(
            "/opt/custom/service",
            "service",
            "nobody",
            65534,
            &config
        ));

        // Not whitelisted
        assert!(!is_whitelisted(
            "/tmp/evil",
            "evil",
            "www-data",
            33,
            &config
        ));
    }
}
