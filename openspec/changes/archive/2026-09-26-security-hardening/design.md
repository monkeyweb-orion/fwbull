# Design: Security Hardening

## Context

`fwbull` operates with superuser (`root`) privileges on Linux hosts to manage `nftables` firewall tables, monitor kernel events, inspect `/proc`, and process security alerts. Because of these elevated privileges, any unvalidated input, insecure IPC channel, or permissive HTTP policy poses a critical security risk.

See `proposal.md` for problem background and motivation.

## Goals / Non-Goals

**Goals:**
- Eliminate command/syntax injection in `nftables` set manipulation.
- Guarantee that only superuser processes (`uid == 0`) can interact with the daemon's IPC control socket.
- Defend the REST API against timing side-channel attacks, browser drive-by exploits (CORS), and HTTP formatting incompatibilities.
- Eliminate IP spoofing ban triggers in LFD from untrusted HTTP headers.
- Prevent network isolation / blackholes caused by malicious or buggy threat intelligence feeds.
- Prevent dangerous signal delivery to PID 0/1 or recycled PIDs in process monitoring.

**Non-Goals:**
- Replacing the `nft` CLI invocations with low-level Netlink / `libnftnl` C bindings (this remains a future optimization).
- Implementing built-in TLS termination in `fwbull-api` (users should terminate TLS via reverse proxy if exposing the port publicly).
- Supporting unprivileged daemon administration.

## Decisions

### 1. Comment Whitelisting and Sanitization in `NftablesBackend`
- **Choice**: Implement a strict sanitization function `sanitize_nft_comment(&str) -> String` that permits only alphanumeric characters, spaces, and safe punctuation (`[a-zA-Z0-9 ._-]`), and caps the length to 128 characters. Any characters outside this set (including `"`, `'`, `\n`, `\r`, `;`, `{`, `}`) are stripped.
- **Rationale**: Escaping quotes in nested shell-like DSLs can still be fragile across different parser versions of `nft`. A whitelist eliminates injection by construction while preserving meaningful human-readable audit reasons.
- **Alternative considered**: Direct JSON syntax (`nft -j`). Rejected for this change to avoid disrupting existing CLI syntax execution while achieving identical security guarantees.

### 2. IPC Control Socket Hardening via `SO_PEERCRED`
- **Choice**:
  1. Inspect the caller's process credentials on incoming UNIX socket connections using Linux `libc::getsockopt` with `SOL_SOCKET` and `SO_PEERCRED` (yielding `libc::ucred`).
  2. Immediately drop any connection whose `uid != 0`.
  3. Ensure the socket directory `/run/fwbull` has permissions `0700` (`rwx------`) and the socket file has `0600` (`rw-------`).
  4. Remove `/tmp/fwbull_control.sock` fallback paths. If `/run/fwbull` cannot be used, fail loudly.
- **Rationale**: Local privilege escalation is prevented even if directory permissions are tampered with.
- **Alternative considered**: Token authentication over UNIX socket. Rejected because kernel-enforced `SO_PEERCRED` is tamper-proof and requires zero secret management between local root utilities.

### 3. REST API Constant-Time Comparison and CORS Tightening
- **Choice**:
  1. Use `subtle::ConstantTimeEq::ct_eq` to compare incoming Bearer tokens against the configured secret.
  2. Change `Access-Control-Allow-Origin` from wildcard `*` to strict loopback origins or omit it when requests lack valid CORS origins.
  3. Format HTTP responses with explicit `\r\n` line delimiters without indentation spaces.
- **Rationale**: Defends against timing attacks and prevents malicious websites visited by an admin from manipulating firewall state via `localhost:8080`.

### 4. LFD Untrusted Header Removal
- **Choice**: Remove the default rule matching `(?:X-Forwarded-For|X-Real-IP)` from `AuthLogDetector::new()`.
- **Rationale**: Any external client can forge HTTP request headers. Unless a reverse proxy is configured to strip untrusted headers, log files will contain attacker-controlled IPs in `X-Forwarded-For`, allowing an attacker to cause arbitrary victim IPs to be banned.

### 5. Threat Intelligence Bogon & Loopback Filtering and Byte Limits
- **Choice**:
  1. Filter out all CIDRs matching bogons: `0.0.0.0/0`, `::/0`, `127.0.0.0/8`, `::1/128`, `169.254.0.0/16`, `fe80::/10`, and subnets already present in `config.lists.allow_ips`.
  2. Wrap HTTP response streams with a maximum body size cap of 20MB.
- **Rationale**: Protects the server from total network loss if a threat list publisher makes an error or is compromised.

### 6. Process Watchdog Safe Kill Guard
- **Choice**:
  1. Add immediate guard: `if anomaly.pid <= 1 { error!("Refusing to kill reserved PID {}", anomaly.pid); return false; }`.
  2. Implement starttime verification from `/proc/<pid>/stat` before sending `libc::SIGKILL` in `ProcessMonitor` actions, mirroring `src/audit/procwatch.rs`.
- **Rationale**: Calling `libc::kill(0, SIGKILL)` terminates the process group of the caller. Calling `libc::kill(1, SIGKILL)` attacks init. Verifying starttime prevents killing newly spawned legitimate processes that re-use a dead process's PID.

## Risks / Trade-offs

- **[Risk]** Legacy custom scripts passing complex punctuation in ban comments might have those characters stripped.
  - **Mitigation**: Alphanumeric characters, spaces, dots, hyphens, and underscores remain supported, which covers all standard reasons.
- **[Risk]** Scripts running as non-root users that previously accessed `/tmp/fwbull_control.sock` will fail.
  - **Mitigation**: Local firewall control must require root privileges. Documentation and log messages will clearly explain the permission requirement.
- **[Risk]** Very large threat intelligence feeds exceeding 20MB will be truncated/rejected.
  - **Mitigation**: 20MB can hold hundreds of thousands of CIDRs, exceeding normal feeds; a warning log will clearly indicate when a feed exceeds this threshold.
