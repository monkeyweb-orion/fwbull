## 1. Configuration & Data Models

- [x] 1.1 Update `CloudflareConfig` in `src/config/mod.rs` to support `zone_ids: Vec<String>`, `state_file: PathBuf`, and `origin_protection: CloudflareOriginConfig`
- [x] 1.2 Update `CustomWatcherConfig` in `src/config/mod.rs` to support optional `cloudflare_zone_id: Option<String>` for per-watcher zone routing
- [x] 1.3 Update `fwbull.toml` with commented examples for multi-zone (`zone_ids`), account rules (`account_id`), per-watcher zone overrides, and origin protection
- [x] 1.4 Add unit tests in `src/config/mod.rs` for multi-zone, per-watcher zone, and origin protection TOML parsing

## 2. Persistent Edge State Management

- [x] 2.1 Implement `CloudflareEdgeState` in `src/edge/state.rs` with atomic JSON file persistence (`/var/lib/fwbull/cloudflare_rules.json`)
- [x] 2.2 Add unit tests in `src/edge/state.rs` for state loading, rule insertion/removal, and atomic file saving

## 3. Cloudflare Client & 3-Tier Dispatch Hierarchy

- [x] 3.1 Update `CloudflareClient` in `src/edge/cloudflare.rs` supporting explicit zone and account rule endpoints, plus `test_connection()` API
- [x] 3.2 Update `CloudflareReporter` in `src/edge/reporter.rs` to implement the 3-tier dispatch hierarchy:
  - (1) Watcher zone override (`cloudflare_zone_id`)
  - (2) Account-level rule (`account_id`)
  - (3) Multi-zone parallel list (`zone_ids`)
- [x] 3.3 Add unit tests in `src/edge/cloudflare.rs` and `src/edge/reporter.rs` covering watcher override, account rule, and multi-zone dispatch

## 4. Origin Protection (nftables Shield)

- [x] 4.1 Implement `CloudflareOriginSyncer` in `src/edge/origin.rs` to download official Cloudflare IPv4 and IPv6 CIDRs with disk caching
- [x] 4.2 Update `src/firewall/backend/nftables.rs` to generate `@cf_proxies_v4` and `@cf_proxies_v6` sets and drop non-Cloudflare traffic on web ports
- [x] 4.3 Wire `CloudflareOriginSyncer` startup and periodic loop in `src/daemon/subsystems.rs`

## 5. Management CLI Subcommands

- [x] 5.1 Implement `fwbull cloudflare` CLI handler in `src/cli/handlers/cloudflare.rs` (`status`, `test`, `list-rules`, `purge`)
- [x] 5.2 Wire Cloudflare subcommands into `src/cli/mod.rs` and update help output
- [x] 5.3 Validate end-to-end integration and run all automated test suites
