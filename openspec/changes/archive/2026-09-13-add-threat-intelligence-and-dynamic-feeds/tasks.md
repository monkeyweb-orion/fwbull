## 1. Threat Intel Configuration & Ruleset Sets

- [x] 1.1 Add `ThreatIntelConfig`, `FeedConfig`, and `AbuseIpDbConfig` structs to `src/config/mod.rs`
- [x] 1.2 Update `src/firewall/ruleset.rs` to declare `threat_feed_ipv4` and `threat_feed_ipv6` sets and drop rules in `input` chain
- [x] 1.3 Add `threat_intel` default section in `fwbull.toml`

## 2. Feed Parsing & Synchronization Engine

- [x] 2.1 Implement `FeedParser` in `src/threat_intel/parser.rs` supporting diverse CIDR/IP formats, comments (`#`, `;`), and IPv4/IPv6 separation
- [x] 2.2 Implement `FeedSyncWorker` in `src/threat_intel/sync.rs` for periodic HTTP download, parsing, and atomic nftables set population
- [x] 2.3 Export `src/threat_intel/mod.rs` and update `src/lib.rs`

## 3. AbuseIPDB Integration Client

- [x] 3.1 Implement `AbuseIpDbClient` in `src/threat_intel/abuseipdb.rs` with `check_ip` and `report_ip` methods
- [x] 3.2 Implement auto-report subscriber on `EventBus` in `src/threat_intel/reporter.rs`

## 4. Daemon Integration & Metrics

- [x] 4.1 Initialize and spawn `FeedSyncWorker` and `AbuseIpDbReporter` in `src/main.rs` daemon mode
- [x] 4.2 Update `MetricsRegistry` with `threat_feed_ips_count` and sync counters

## 5. Documentation & Verification

- [x] 5.1 Document `[threat_intel]` in `docs/03-configuration.md` and `man/fwbull.toml.5`
- [x] 5.2 Add unit tests for `FeedParser` covering Spamhaus, FireHOL, and comment variations
- [x] 5.3 Add unit tests for `AbuseIpDbClient` request payload creation
- [x] 5.4 Run `cargo test` to ensure full test suite passes with zero regressions
