## Why

Modern security setups require fine-grained access control to prevent denial-of-service against legitimate users and support dynamic environments. Currently, when an IP triggers an LFD rule (e.g., mail client password retry failure), `fwbull` bans the IP globally across all ports, inadvertently blocking legitimate web (HTTP/HTTPS) or SSH traffic. Additionally, remote administrators and trusted services often use dynamic residential/mobile IP connections behind Dynamic DNS (DDNS) hostnames, which currently cannot be automatically tracked in whitelist rules.

## What Changes

- **Port-Specific Targeted Bans (`LF_SELECT` / `PORTS_*`)**:
  - Allow watchers and detectors to define target service ports (e.g., SSH `22`, Mail `110,993,143,995`, Webmin `10000`).
  - Introduce port-specific ban sets in the firewall engine so offending IPs are blocked only on the attacked service port when configured, preserving connectivity to unaffected services.
- **Dynamic DNS Resolution Tracker (`DYNDNS`)**:
  - Add asynchronous background daemon task resolving configured DDNS hostnames at user-defined intervals (e.g., every 300 seconds).
  - Automatically update the firewall ignore/allow list when hostname IP records change, emitting events to the event bus and logging changes.
- **CLI & Configuration Support**:
  - Support `dyndns` list and `dyndns_interval` in `fwbull.toml`.
  - Support `ports` mapping per watcher and global `selective_ban` toggle in `[lfd]`.

## Capabilities

### New Capabilities
- `firewall/port-bans`: Fine-grained port-targeted IP blocking rulesets and ipset management.
- `lfd/dyndns`: Dynamic DNS polling worker and automated IP address resolution tracking for dynamic whitelists.

### Modified Capabilities
- `lfd/detector`: Support tagging detection triggers with targeted destination ports.
- `firewall/ruleset`: Support evaluating and inserting port-specific ban chains/sets.

## Impact

- **Affected Systems**: `src/firewall/ruleset.rs`, `src/firewall/ipset.rs`, `src/lfd/detector.rs`, `src/lfd/tracker.rs`, `src/config/mod.rs`, `src/events/bus.rs`.
- **Dependencies**: Tokio async timer and DNS resolution (standard library `tokio::net::lookup_host` or `trust-dns-resolver`).
- **Breaking Changes**: None. Selective port bans and DDNS are opt-in and backward compatible with existing global ban rules.
