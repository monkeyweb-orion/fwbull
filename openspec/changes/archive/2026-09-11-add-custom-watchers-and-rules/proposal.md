## Why

While `fwbull` monitors the primary system authentication log (such as `/var/log/auth.log`), production servers frequently host additional services like web servers (Nginx, Apache), FTP servers (ProFTPD, Pure-FTPd), or custom applications with independent log files and distinct brute-force patterns (e.g. WordPress `wp-login.php` or `xmlrpc.php` attacks, dotfile probes).

Enabling multi-log watchers and user-configurable regex rules in `fwbull.toml` allows system administrators to defend any application service without modifying Rust code.

## What Changes

- Support `[[lfd.watchers]]` in `fwbull.toml`:
  - Allow defining multiple concurrent log watchers with their own `name`, `log_path`, `max_failures`, `failure_window_secs`, `temp_ban_secs`, and custom `rules`.
  - Spawn independent Tokio asynchronous tasks for each configured watcher.
- Support custom regex rules with named capture group `(?P<ip>...)`:
  - Parse and validate user-provided regular expressions during configuration loading.
  - Dynamically match and extract offending IP addresses for threshold tracking and banning.
- Update `docs/03-configuration.md` and `docs/04-lfd-and-security.md` to document the new `[[lfd.watchers]]` and custom rules syntax.

## Capabilities

### New Capabilities
<!-- None -->

### Modified Capabilities
- `lfd/watcher`: Add support for running multiple concurrent async log watchers concurrently with independent failover and logrotate handling.
- `lfd/detector`: Add support for dynamic custom regex rule evaluation and IP extraction using named regex capture groups (`(?P<ip>...)`).

## Impact

- `src/config/mod.rs`: Extended `LfdConfig` with optional `watchers: Vec<CustomWatcherConfig>`.
- `src/lfd/detector.rs`: Support custom `CustomRule` evaluation.
- `src/main.rs`: Iterate and spawn Tokio tasks for all enabled watchers.
- Backward compatible: Existing `[lfd]` configuration without `[[lfd.watchers]]` continues to work seamlessly with system auth logs.
