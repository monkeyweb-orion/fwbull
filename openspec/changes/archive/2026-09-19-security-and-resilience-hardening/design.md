## Context

See `proposal.md` for motivation and background.
The fwbull daemon runs with high privileges (typically root/CAP_NET_ADMIN) to manage Linux nftables firewall rules. Consequently, hardening script execution, memory retention in tracking tables, cryptographic authentication of cluster packets, and embedded API network I/O is critical.

## Goals / Non-Goals

**Goals:**
- Eliminate command injection vectors in `ScriptDispatcher` when expanding placeholders into shell commands.
- Guarantee bounded memory consumption in `FailureTracker` by ensuring expired failure events are consistently pruned periodically and upon reaching size thresholds.
- Eliminate timing side-channel leaks during cluster mesh HMAC packet verification.
- Prevent connection exhaustion / slowloris DoS on the embedded admin HTTP API server by applying per-request timeouts.
- Clean up compiler and clippy warnings to maintain clean, idiomatic Rust code.

**Non-Goals:**
- Redesigning the entire notification plugin system or changing configuration formats.
- Changing cluster packet binary wire format or encryption algorithms.

## Decisions

### 1. ScriptDispatcher Placeholder Sanitization & Escaping
- **Decision**: Sanitize placeholder replacement values to escape or strip unsafe shell metacharacters (e.g. quotes, command separators, backticks, subshell markers), while continuing to populate environment variables (`FWBULL_EVENT_*`) which are passed safely to the subprocess environment.
- **Alternative considered**: Requiring all script hooks to be arrays of arguments instead of string commands. *Rejected* because it breaks backward compatibility with existing configuration files like `on_ban = "python3 /path/alert.py --ip {ip}"`.

### 2. FailureTracker Periodic & Capacity Cleanup
- **Decision**: Add periodic calls to `tracker.write().cleanup_expired()` in the daemon main loop (e.g., in a background maintenance ticker every 60s) and add an inline trigger in `FailureTracker::record_failure` if the map exceeds 1,000 entries.
- **Alternative considered**: Using an external time-wheel cache crate. *Rejected* because adding new dependencies is unnecessary; `HashMap<IpAddr, Vec<Instant>>` with periodic pruning is lightweight and already implemented.

### 3. Constant-Time HMAC Verification
- **Decision**: Use `subtle::ConstantTimeEq` to compare HMAC hex strings or use `hmac::Mac::verify_slice` directly on decoded bytes.
- **Alternative considered**: Custom byte-by-byte XOR loop. *Rejected* because `subtle` and `hmac` are already in `Cargo.lock`/`Cargo.toml` and provide battle-tested, compiler-optimization-resistant constant-time comparisons.

### 4. Admin API I/O Read/Write Timeouts
- **Decision**: Wrap stream reads in `AdminServer::run` with `tokio::time::timeout` (e.g. 10 seconds for initial header read and response write).
- **Alternative considered**: Relying on OS TCP keepalive settings. *Rejected* because TCP keepalive does not protect against slow application-layer HTTP reads/hangs.

## Risks / Trade-offs

- [Escaping shell arguments might affect complex user script hooks] → Ensure standard alphanumeric characters, IP addresses, and standard service names are untouched, escaping only dangerous characters or single-quoting variables.
- [Periodic cleanup locking overhead in FailureTracker] → Pruning runs over a `RwLock` write guard quickly (<1ms for thousands of entries), avoiding performance degradation.
