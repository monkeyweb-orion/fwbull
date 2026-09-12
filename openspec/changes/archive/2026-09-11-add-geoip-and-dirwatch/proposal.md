## Why

Production servers frequently face automated attacks, botnets, and credential stuffing originating from specific geographic regions where the organization does not operate. Additionally, web applications with file-upload vulnerabilities often see malicious actors dropping webshells, PHP/Python scripts, or ELF binaries into world-writable volatile directories (`/tmp`, `/dev/shm`, `/var/tmp`) to execute post-exploitation commands.

## What Changes

- **GeoIP / Country Code Filtering (`[geoip]`)**:
  - Add support for country-code based traffic filtering (`cc_deny`, `cc_allow`, and `cc_allow_ports`).
  - Automatically load/compile country CIDR blocks into optimized nftables IP sets (`cc_deny_ipv4`, `cc_deny_ipv6`).
  - Restrict specific management ports (e.g., SSH, Webmin) only to permitted country ISO codes.
- **Directory & Exploit Watcher (`[dirwatch]`)**:
  - Real-time inotify monitoring of designated volatile directories (`/tmp`, `/dev/shm`, `/var/tmp`).
  - Detect creation of executable ELF binaries, script extensions (`.php`, `.py`, `.sh`, `.pl`, `.cgi`), and hidden files.
  - Option to automatically quarantine suspicious files (e.g. `chmod 0000` or move to quarantine directory) and emit `ExploitDetected` events to the `EventBus`.
- **CLI & Configuration Support**:
  - `[geoip]` and `[dirwatch]` sections in `fwbull.toml`.
  - CLI commands to inspect and update GeoIP databases and directory monitoring status.

## Capabilities

### New Capabilities
- `firewall/geoip`: Geographic IP filtering and country-code access policies.
- `audit/dirwatch`: Real-time file creation watcher and exploit detector for volatile directories.

### Modified Capabilities
- `firewall/ruleset`: Compile GeoIP sets and country filtering drop/accept rules into the firewall input chain.

## Impact

- **Affected Systems**: `src/config/mod.rs`, `src/firewall/ruleset.rs`, `src/firewall/ipset.rs`, `src/firewall/geoip.rs`, `src/audit/dirwatch.rs`, `src/events/mod.rs`, `src/main.rs`.
- **Dependencies**: Inotify watcher (`notify` crate already in dependencies), country CIDR aggregator / MaxMind lookup support.
- **Breaking Changes**: None. GeoIP and Dirwatch are opt-in and disabled by default.
