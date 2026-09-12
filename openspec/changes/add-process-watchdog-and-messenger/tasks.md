## 1. Configuration & Models

- [ ] 1.1 Add `[process_watchdog]` configuration (`enabled`, `interval_secs`, `max_runtime_secs`, `max_rss_mb`, `check_temp_dirs`, `kill_process`, `ignore_processes`, `ignore_users`) in `src/config/mod.rs`
- [ ] 1.2 Add `[messenger]` configuration (`enabled`, `port`, `title`, `custom_message`, `support_email`) in `src/config/mod.rs`
- [ ] 1.3 Add `ProcessAlert` security event to `src/events/mod.rs` and connect to `EventBus`

## 2. Process Watchdog Engine

- [ ] 2.1 Implement `/proc` reader, executable path resolver, and RSS memory parser in `src/audit/procwatch.rs`
- [ ] 2.2 Implement process ignore filter (`ignore_processes` / `ignore_users`)
- [ ] 2.3 Implement execution from volatile directory detection (`/tmp`, `/dev/shm`, `/var/tmp`) and optional SIGTERM/SIGKILL termination
- [ ] 2.4 Implement background async worker `ProcessWatchdog` in `src/audit/procwatch.rs`

## 3. Messenger HTTP Service & Ruleset Redirect

- [ ] 3.1 Implement embedded async HTTP notification server in `src/service/messenger.rs`
- [ ] 3.2 Update `src/firewall/ruleset.rs` to generate nftables redirect rules for banned IPs when Messenger is enabled

## 4. Daemon Integration & CLI

- [ ] 4.1 Launch `ProcessWatchdog` and `MessengerService` background tasks in daemon mode in `src/main.rs`
- [ ] 4.2 Expose process watchdog scan summary in `display_status` and CLI

## 5. Testing & Verification

- [ ] 5.1 Add unit tests for `/proc` parsing, ignore list matching, ProcessAlert events, and Messenger HTTP response generation
- [ ] 5.2 Add Docker Lab test scenarios for volatile directory process detection and Messenger HTTP page serving
