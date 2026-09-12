## Context

Currently, `fwbull` runs a single `LogWatcher` on `/var/log/auth.log` (or `/var/log/secure`) with hardcoded regexes in `src/lfd/detector.rs`. See `proposal.md` for motivation and specs in `specs/lfd/` for requirements.

We will introduce a configurable `[[lfd.watchers]]` array and dynamic regex parsing so operators can monitor N log files simultaneously with tailored threshold parameters and custom attack signatures.

## Goals / Non-Goals

**Goals:**
- Add `CustomWatcherConfig` and `CustomRuleConfig` to `src/config/mod.rs`.
- Compile and validate user-defined regexes at config load time.
- Support named IP capture group `(?P<ip>...)` or `(?<ip>...)` in custom regexes.
- Spawn separate, non-blocking Tokio tasks for each watcher in `src/main.rs`.
- Maintain complete backwards compatibility for existing `fwbull.toml` files.

**Non-Goals:**
- Creating a full Lua or external script plugin runtime.
- Supporting network syslog UDP listeners directly in this change (file-based tailing is prioritized).

## Decisions

### 1. Unified `[[lfd.watchers]]` TOML Syntax
- **Decision**: Represent custom watchers as TOML array of tables:
  ```toml
  [[lfd.watchers]]
  name = "nginx-access"
  log_path = "/var/log/nginx/access.log"
  max_failures = 10
  failure_window_secs = 60
  temp_ban_secs = 7200
  rules = [
    { name = "wp-login", regex = '(?P<ip>\S+) - - \[.*?\] "POST /wp-login\.php' }
  ]
  ```
- **Rationale**: Clean, modular, and natively maps to `Vec<CustomWatcherConfig>`.

### 2. Independent Asynchronous Tokio Tasks
- **Decision**: Each configured watcher runs in its own spawned `tokio::spawn` loop.
- **Rationale**: Prevents high-volume logs (such as web server access logs) from blocking or slowing down security-critical SSH auth log parsing.

### 3. Named Capture Group Extraction
- **Decision**: Use Rust's `regex::Regex` with named group `ip` (`caps.name("ip")`).
- **Rationale**: Highly flexible; users can write arbitrary regexes as long as the source IP is named `(?P<ip>...)`.

## Risks / Trade-offs

- **[Risk] Invalid user-supplied regex syntax causing panic** → **Mitigation**: Compile all regexes during `FwConfig::validate()` when loading configuration, returning clear parse errors before daemon launch.
- **[Risk] Missing log file at daemon startup** → **Mitigation**: Reuse `LogWatcher` polling logic that waits gracefully for log files to appear (e.g. before first request).
