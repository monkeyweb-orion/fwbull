## 1. Firewall Backend & Sets Sanitization

- [x] 1.1 Implement comment sanitization function in `src/firewall/backend.rs` restricting comments to safe characters `[a-zA-Z0-9 ._-]` and max length 128
- [x] 1.2 Apply comment sanitization in `add_set_element` and `add_port_ban` before building `nft` command strings
- [x] 1.3 Add unit tests verifying that quotes, semicolons, braces, and newlines are sanitized from set comments

## 2. IPC Unix Socket Hardening

- [x] 2.1 Implement `SO_PEERCRED` caller credential extraction on incoming UNIX domain socket connections in `src/events/ipc.rs`
- [x] 2.2 Reject incoming control socket connections whose UID is not root (`uid != 0`)
- [x] 2.3 Enforce `0700` directory permissions on `/run/fwbull` and `0600` on `/run/fwbull/control.sock`
- [x] 2.4 Remove insecure `/tmp/fwbull_control.sock` fallback from `src/bin/fwbull-api.rs` and daemon initialization
- [x] 2.5 Add unit/integration tests verifying socket permission constraints and peer credential checks

## 3. REST API Hardening

- [x] 3.1 Implement constant-time string comparison in `src/api/auth.rs` and `src/bin/fwbull-api.rs` for Bearer token validation
- [x] 3.2 Tighten CORS headers in `src/api/server.rs` and `src/bin/fwbull-api.rs` to restrict wildcard access
- [x] 3.3 Remove trailing spaces and line-folding indentation from HTTP response headers in `build_response`
- [x] 3.4 Add unit tests for constant-time token verification and response header compliance

## 4. LFD Detector IP Spoofing Mitigation

- [x] 4.1 Remove default unauthenticated `X-Forwarded-For` / `X-Real-IP` rule from `AuthLogDetector::new()` in `src/lfd/detector.rs`
- [x] 4.2 Ensure web detection only parses direct client connection IP addresses from web logs
- [x] 4.3 Update LFD detector unit tests to verify spoofed headers are not extracted as attacker IPs

## 5. Threat Intelligence Bogon & Resource Safeguards

- [x] 5.1 Implement bogon/critical subnet filter (`0.0.0.0/0`, `::/0`, loopback, link-local, allowlisted subnets) in `src/threat_intel/sync.rs`
- [x] 5.2 Implement download body size limit (20MB) on feed HTTP responses to prevent OOM denial-of-service
- [x] 5.3 Add unit tests verifying bogons and default routes are discarded during threat feed consolidation

## 6. Process Monitor Signal Hardening

- [x] 6.1 Add guard rejecting `kill` action for reserved PIDs (`pid <= 1`) in `src/process_monitor/actions.rs`
- [x] 6.2 Integrate `starttime` check from `/proc/<pid>/stat` before invoking `libc::kill` to prevent killing recycled PIDs
- [x] 6.3 Add unit tests verifying PID <= 1 cannot be targeted by process monitor actions

## 7. Verification & Regression Testing

- [x] 7.1 Run full project test suite (`cargo test`) to ensure zero regressions
- [x] 7.2 Run linter and formatting checks (`cargo clippy`, `cargo fmt --check`)
