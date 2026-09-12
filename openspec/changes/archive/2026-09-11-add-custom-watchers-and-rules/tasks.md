## 1. Configuration & Data Structures

- [x] 1.1 Add `CustomWatcherConfig` and `CustomRuleConfig` structs with serde defaults to `src/config/mod.rs`
- [x] 1.2 Implement regex compilation and `(?P<ip>...)` capture group validation in `FwConfig::validate()`

## 2. Detector Dynamic Regex Evaluation

- [x] 2.1 Update `AuthLogDetector` in `src/lfd/detector.rs` to support adding and matching custom rules with dynamic IP extraction
- [x] 2.2 Add unit tests in `src/lfd/detector.rs` verifying custom regex matching for web access logs and FTP logs

## 3. Daemon Multi-Watcher Runtime Loop

- [x] 3.1 Update `src/main.rs` daemon runner to iterate over `config.lfd.watchers` and spawn independent Tokio tasks with dedicated `LogWatcher` and `FailureTracker` instances
- [x] 3.2 Ensure `ignore_ips` whitelist checking and `BanEscalator` escalation are seamlessly respected by all spawned watchers

## 4. Documentation & Examples

- [x] 4.1 Update `fwbull.toml` with commented production examples for `[[lfd.watchers]]` (Nginx and ProFTPD)
- [x] 4.2 Update `docs/03-configuration.md` and `docs/04-lfd-and-security.md` with multi-log watcher syntax and custom regex guidelines
