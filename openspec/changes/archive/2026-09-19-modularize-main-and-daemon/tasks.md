## 1. Extract CLI Command Handlers

- [x] 1.1 Create `src/cli/handlers/` module structure (`mod.rs`, `lifecycle.rs`, `status.rs`, `cluster.rs`)
- [x] 1.2 Move `start_firewall`, `stop_firewall`, and `restart_firewall` into `src/cli/handlers/lifecycle.rs`
- [x] 1.3 Move `display_status` and kernel table reporting logic into `src/cli/handlers/status.rs`
- [x] 1.4 Move `handle_cluster_command` into `src/cli/handlers/cluster.rs`

## 2. Extract Daemon Engine & Subsystems

- [x] 2.1 Create `src/daemon/` module structure (`mod.rs`, `engine.rs`, `subsystems.rs`, `signals.rs`)
- [x] 2.2 Implement `DaemonEngine::run` coordinating startup, live reloading, and graceful shutdown
- [x] 2.3 Modularize async worker initializations in `src/daemon/subsystems.rs` (LFD, ProcMon, Dirwatch, ClusterMesh, Messenger, ThreatIntel, DynDNS, Cloudflare, etc.)
- [x] 2.4 Modularize OS signal handling in `src/daemon/signals.rs`

## 3. Refactor `src/main.rs` & Verification

- [x] 3.1 Refactor `src/main.rs` to <120 lines focusing strictly on CLI entrypoint and dispatching
- [x] 3.2 Verify project builds with `cargo check` and `cargo clippy --all-targets` with 0 warnings
- [x] 3.3 Run full test suite (`cargo test`) and verify 100% test pass without regression
