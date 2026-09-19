## Why

A comprehensive security, memory, and resilience audit of fwbull identified critical vulnerabilities and operational edge cases:
1. **Command Injection**: `ScriptDispatcher` interpolates unescaped event metadata directly into shell command strings invoked via `sh -c`.
2. **Memory Leak / DoS via State Growth**: `FailureTracker::cleanup_expired` was never scheduled or invoked in the main daemon loop, allowing unbounded map expansion under distributed port scans or sustained attacks.
3. **Cryptographic Timing Side-Channel**: Cluster packet validation in `SignedClusterPacket::verify()` used standard non-constant-time string comparisons for HMAC signatures.
4. **Slowloris / Resource Hangs**: The internal Admin REST server read from raw TCP streams without connection read/write timeouts, leaving the daemon vulnerable to slowloris attacks and leaked file descriptors.
5. **Code Quality / Clippy Lints**: Several code paths contain unneeded clones, manual bounds assertions, and non-idiomatic error discards.

Fixing these issues hardens fwbull's security posture, guarantees stable long-running daemon memory usage, and eliminates attack vectors.

## What Changes

- **Harden Script Hook Execution**: Sanitize and escape placeholders or format execution arguments safely to prevent command injection when user scripts or shell commands execute on security events.
- **Enforce Failure Tracker Memory Bounding**: Schedule periodic invocation of `cleanup_expired()` in the daemon lifecycle loop and trigger inline garbage collection when tracked failure counts reach capacity thresholds.
- **Constant-Time HMAC Verification**: Replace standard equality checks with constant-time verification using `subtle::ConstantTimeEq` / `hmac::Mac::verify_slice` to eliminate timing attacks against cluster packet authentication.
- **Admin API Socket Timeouts**: Implement per-request read and write timeouts on incoming client connections in `AdminServer` to protect against slowloris attacks.
- **Codebase Clippy & Quality Cleanup**: Fix outstanding compiler and clippy warnings across the codebase.

## Capabilities

### New Capabilities

*(None)*

### Modified Capabilities

- `events/notifications`: Enforce safe parameter expansion and escaping for script hook execution to prevent shell injection.
- `lfd/tracker`: Ensure bounded memory retention and regular pruning of expired failure entries.
- `cluster/mesh`: Enforce constant-time HMAC signature verification for mesh packet authentication.
- `api/admin`: Implement connection read and write timeouts to prevent slowloris Denial-of-Service attacks.

## Impact

- **Affected Code**: `src/events/script.rs`, `src/lfd/tracker.rs`, `src/main.rs`, `src/cluster/crypto.rs`, `src/api/server.rs`, and minor clippy fixes across `src/`.
- **APIs & Compatibility**: 100% backward-compatible. Configuration syntax and event formats remain identical.
- **Dependencies**: No additional external dependencies required (existing crates `hmac`, `subtle`, `tokio` provide all necessary primitives).
