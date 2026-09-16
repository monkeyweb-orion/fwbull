## Context

See `proposal.md` for motivation. Currently, `fwbull` uses `LogWatcher` ([src/lfd/watcher.rs](file:///home/fernando/Projects/fwbull/src/lfd/watcher.rs)), which reads file streams by path. On modern Linux distributions (Ubuntu 24.04, Debian 12, RHEL 9), default syslog files like `/var/log/auth.log` are absent unless `rsyslog` is explicitly installed.

## Goals / Non-Goals

**Goals:**
- Provide `JournaldWatcher` in `src/lfd/watcher.rs` streaming logs from `journalctl -f -n 0 -o short-iso` using Tokio asynchronous process piping.
- Implement auto-detection logic in `LfdConfig` and `src/main.rs` that transparently chooses between file-based watching and journald streaming.
- Allow customizable unit/comm filters in `[lfd]` (`journal_units`).
- Ensure robust retry and auto-reconnect logic if the journald process or stream restarts.

**Non-Goals:**
- Compiling against C `libsystemd` headers (avoids C toolchain and cross-compilation baggage).
- Replacing systemd's journal configuration or managing journal retention policies.

## Decisions

### 1. Subprocess Streaming with `journalctl` vs FFI C bindings
- **Decision**: Stream via `tokio::process::Command` executing `journalctl -f -n 0 -o short-iso` with stdout piped to an async buffer reader.
- **Rationale**:
  - Zero FFI / C dependency: `fwbull` builds cleanly everywhere (including static musl targets).
  - Memory-safe, non-blocking, and leverages systemd's kernel-level socket filtering.
  - Formats output identically to syslog standard format (`short-iso`), making it 100% compatible with existing `AuthLogDetector` regexes.
- **Alternatives Considered**: Direct C FFI with `sd-journal`. Rejected because it requires `libsystemd-dev` during build and dynamically links to libsystemd on target hosts, breaking static distribution and alpine/musl setups.

### 2. Auto-Detection Precedence
- **Decision**:
  1. If `log_path` is explicitly configured and exists on filesystem $\rightarrow$ File Watcher.
  2. If default auth log exists (`/var/log/auth.log` or `/var/log/secure`) $\rightarrow$ File Watcher.
  3. If `/run/systemd/journal` exists or `journalctl` binary is found on PATH $\rightarrow$ Journald Watcher.
  4. Fallback: warn and wait for log file.
- **Rationale**: Completely seamless out-of-the-box operation on both legacy and next-gen Linux VPS servers.

## Risks / Trade-offs

- **[Risk]** Systems with heavily restricted sudo/capabilities where `journalctl` is restricted.
  → **Mitigation**: `fwbull` daemon runs as root (systemd service) with appropriate permissions to read journal sockets.
