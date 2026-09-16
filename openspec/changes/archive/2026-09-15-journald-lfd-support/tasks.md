## 1. Configuration & Data Models

- [x] 1.1 Add `LfdBackend` enum (`Auto`, `Journald`, `File`) to `src/config/mod.rs` with `serde` support.
- [x] 1.2 Add `backend` and `journal_units` fields to `LfdConfig` in `src/config/mod.rs`.
- [x] 1.3 Add helper methods `should_use_journald()` and default configuration unit tests in `src/config/mod.rs`.

## 2. Journald Stream Watcher

- [x] 2.1 Implement `JournaldWatcher` in `src/lfd/watcher.rs` using `tokio::process::Command` streaming from `journalctl`.
- [x] 2.2 Add unit filters (`-u <unit>`, `_COMM=<comm>`) and auto-reconnection loop on process termination.
- [x] 2.3 Implement unit tests for `JournaldWatcher` command arguments and line streaming.

## 3. Daemon Integration & Auto-Selection

- [x] 3.1 Update LFD watcher startup in `src/main.rs` to initialize either `LogWatcher` or `JournaldWatcher` based on config and system detection.
- [x] 3.2 Update log messages to clearly inform the operator which log capture backend is active.

## 4. Verification & Documentation

- [x] 4.1 Run test suite (`cargo test`) to ensure all tests pass without regressions.
- [x] 4.2 Update `fwbull.toml` with `backend = "auto"` and `journal_units` documentation and examples.
