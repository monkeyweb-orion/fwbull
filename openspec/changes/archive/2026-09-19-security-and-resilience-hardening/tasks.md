## 1. Security & Injection Protection

- [x] 1.1 Implement safe argument sanitization and shell escaping in `ScriptDispatcher` ([src/events/script.rs](file:///home/fernando/Projects/fwbull/src/events/script.rs))
- [x] 1.2 Add unit tests in `script.rs` verifying shell injection attempts and metacharacters are safely neutralized

## 2. Memory & State Retention Hardening

- [x] 2.1 Add periodic background cleanup task for `FailureTracker` in `src/main.rs`
- [x] 2.2 Add capacity-triggered cleanup guard in `FailureTracker::record_failure` ([src/lfd/tracker.rs](file:///home/fernando/Projects/fwbull/src/lfd/tracker.rs))
- [x] 2.3 Add unit and integration tests verifying tracker memory bounds under load

## 3. Cryptographic Side-Channel & Network Resilience

- [x] 3.1 Implement constant-time HMAC verification in `SignedClusterPacket::verify` ([src/cluster/crypto.rs](file:///home/fernando/Projects/fwbull/src/cluster/crypto.rs))
- [x] 3.2 Add connection read/write timeouts to `AdminServer` ([src/api/server.rs](file:///home/fernando/Projects/fwbull/src/api/server.rs)) to mitigate Slowloris attacks

## 4. Code Quality & Lints Cleanup

- [x] 4.1 Fix clippy and compiler warnings across `src/` (unneeded clones, manual bounds checks, and unused variables)
- [x] 4.2 Run test suite (`cargo test`) and verify zero test regressions
