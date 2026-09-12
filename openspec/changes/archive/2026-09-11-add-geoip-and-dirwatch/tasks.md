## 1. Configuration & Models

- [x] 1.1 Add `[geoip]` configuration (`enabled`, `cc_deny`, `cc_allow`, `cc_allow_ports`, `db_path`) in `src/config/mod.rs`
- [x] 1.2 Add `[dirwatch]` configuration (`enabled`, `paths`, `quarantine`, `scan_extensions`, `check_elf`) in `src/config/mod.rs`

## 2. GeoIP Engine & Ruleset

- [x] 2.1 Implement `src/firewall/geoip.rs` for country code CIDR resolution and database loading
- [x] 2.2 Update `src/firewall/ruleset.rs` to compile `cc_deny_ipv4`, `cc_deny_ipv6`, and port-specific country access rules

## 3. Directory & Exploit Watcher

- [x] 3.1 Implement `src/audit/dirwatch.rs` with inotify watcher, ELF magic byte checker, and script extension matcher
- [x] 3.2 Implement file quarantine logic (`chmod 0000` / disable execution permissions)
- [x] 3.3 Add `ExploitDetected` security event to `src/events/mod.rs` and connect to `EventBus`

## 4. Daemon Integration & CLI

- [x] 4.1 Launch `Dirwatch` background task in daemon mode in `src/main.rs`
- [x] 4.2 Support GeoIP set compilation in `start_firewall` and CLI status display

## 5. Testing & Verification

- [x] 5.1 Add unit tests for GeoIP ruleset compilation, ELF header inspection, and Dirwatch event filtering
- [x] 5.2 Add Docker Lab test scenarios for country blocking and `/tmp` file creation quarantine
