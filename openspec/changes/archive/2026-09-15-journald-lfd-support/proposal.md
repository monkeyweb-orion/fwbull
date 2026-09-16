## Why

Modern Linux distributions (Ubuntu 24.04 LTS, Debian 12, RHEL 9 / AlmaLinux 9 / Rocky Linux 9) no longer install `rsyslog` by default, meaning `/var/log/auth.log` and `/var/log/secure` do not exist out-of-the-box. Firewalls relying exclusively on flat-file log monitoring fail to capture authentication events on modern hosts.

`fwbull` needs native `systemd-journald` log streaming support with automatic backend detection so LFD functions immediately out-of-the-box on both modern journald-only distributions and traditional syslog environments.

## What Changes

- **Journald Stream Backend**:
  - Implement `JournaldWatcher` / stream reader consuming authentication and service logs directly from systemd-journald via asynchronous subprocess streaming (`journalctl -f -o short-iso`).
  - Support unit and comm filtering (`ssh`, `sshd`, `dropbear`, `dovecot`, `postfix`, etc.) for zero-overhead event capture.
  - Automatically reconnect if journald or the stream encounters transient interruptions.
- **Unified Log Stream Abstraction & Auto-Detection**:
  - Add `backend = "auto" | "journald" | "file"` to `[lfd]` configuration in `fwbull.toml`.
  - In `auto` mode: auto-detect if physical auth log exists (`/var/log/auth.log`, `/var/log/secure`), falling back to `journald` if flat files are missing and systemd is present.
  - Support `journal_units` configuration list for customizable journal monitoring.

## Capabilities

### Modified Capabilities
- `lfd/watcher`: Add native systemd-journald stream monitoring, unified stream trait/runner, and automatic backend detection.

## Impact

- **Configuration**: New fields `backend` and `journal_units` in `[lfd]` within `fwbull.toml`.
- **LFD Watcher**: Enhanced `src/lfd/watcher.rs` to support both file watching and journald streaming.
- **Dependencies**: Uses Tokio async process capabilities already in dependencies; no external C libraries or `libsystemd` dev headers required.
