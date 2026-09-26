# Proposal: Security Hardening

## Why

A comprehensive security audit of `fwbull` revealed critical vulnerabilities and edge cases across privileged subsystems: command injection vectors in `nftables` set element comments, unprivileged access to the daemon IPC control socket, timing side-channels and permissive CORS in the admin REST API, IP spoofing denial-of-service via untrusted HTTP headers in LFD, unbounded memory consumption and missing bogon filters in threat intelligence feeds, and hazardous `SIGKILL` invocations on low PIDs in process monitoring.

Fixing these vulnerabilities now is crucial to ensure `fwbull` securely protects Linux hosts without introducing new local privilege escalation or remote denial-of-service attack surfaces.

## What Changes

- **Firewall Backend Comment Sanitization**: Strictly validate and sanitize comment strings before interpolating them into `nft` commands, stripping quotes, newlines, and nftables syntax delimiters (`{`, `}`, `;`).
- **IPC Unix Socket Privilege Verification**: Restrict IPC socket permissions (0600 in directory 0700), enforce `SO_PEERCRED` validation verifying caller is root (`uid == 0`), and remove insecure `/tmp` fallback paths.
- **REST API Gateway Hardening**: Implement constant-time comparison for Bearer tokens via `subtle::ConstantTimeEq`, restrict default CORS headers to prevent cross-origin drive-by attacks from local browsers, and eliminate obsolete HTTP header line-folding whitespace.
- **LFD IP Spoofing Mitigation**: Remove unverified `X-Forwarded-For` / `X-Real-IP` patterns from default log detection rules to prevent remote attackers from causing bans against innocent victim IPs (e.g. DNS resolvers, gateways, or admin workstations).
- **Threat Intelligence Bogon and Memory Protection**: Discard default routes (`0.0.0.0/0`, `::/0`), loopbacks (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), and configured allowlist ranges during feed parsing. Enforce a maximum response body size limit (e.g. 20MB) to prevent OOM denial-of-service.
- **Process Monitor Safe Kill Guards**: Add guard prohibiting signals to `pid <= 1` (preventing accidental self-kill of process group on PID 0 or init termination on PID 1) and verify process `starttime` prior to `libc::SIGKILL` to prevent killing recycled PIDs.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `firewall/ip-sets`: Require strict input validation and sanitization of comments and elements passed to nftables backend.
- `events/ipc`: Enforce local caller credential inspection (`SO_PEERCRED` / `uid == 0`) and secure socket directory permissions.
- `api/admin`: Mandate constant-time token comparison, restrict CORS defaults, and fix HTTP response formatting.
- `lfd/detector`: Eliminate unauthenticated proxy headers (`X-Forwarded-For`) as default ban triggers to prevent spoofed denial-of-service.
- `threat-intel/feeds`: Filter out bogons/critical default routes and enforce download byte limits.
- `process-monitor`: Enforce strict checks against `pid <= 1` and verify process start time before issuing termination signals.

## Impact

- **Security Posture**: Closes local privilege escalation and denial-of-service vectors.
- **Affected Subsystems**:
  - `src/firewall/backend.rs` & `src/firewall/ipset.rs`
  - `src/events/ipc.rs` & `src/bin/fwbull-api.rs`
  - `src/api/auth.rs` & `src/api/server.rs`
  - `src/lfd/detector.rs`
  - `src/threat_intel/sync.rs` & `src/threat_intel/parser.rs`
  - `src/process_monitor/actions.rs`
- **Dependencies**: Uses `subtle` crate (or equivalent constant-time comparison) and `libc::ucred` / `SO_PEERCRED` on Linux.
- **Breaking Changes**: None for legitimate usage. Any external tools relying on world-writable `/tmp/fwbull_control.sock` or unprivileged IPC access will now be required to run as root or access `/run/fwbull/control.sock`.
