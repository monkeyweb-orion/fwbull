## 1. Configuration & Data Models

- [x] 1.1 Add `selective_ban` and `dyndns` configuration fields (`dyndns_hosts`, `dyndns_interval`) to `src/config/mod.rs`
- [x] 1.2 Extend watcher definitions in `src/config/` to support explicit target service `ports`

## 2. Firewall Port-Targeted Bans Engine

- [x] 2.1 Implement `(IpAddr, u16)` port ban set abstractions in `src/firewall/ipset.rs`
- [x] 2.2 Update `src/firewall/ruleset.rs` to compile port-targeted ban sets and drop rules into nftables/iptables
- [x] 2.3 Add methods to `src/firewall/mod.rs` and `backend.rs` for adding and removing port-specific bans

## 3. LFD Detection & Escalation Integration

- [x] 3.1 Update `src/lfd/detector.rs` and `src/lfd/escalation.rs` to route failure triggers into selective port bans when configured
- [x] 3.2 Update `src/lfd/tracker.rs` and event payload schemas to track port-specific ban states

## 4. Dynamic DNS (DynDNS) Worker

- [x] 4.1 Create `src/lfd/dyndns.rs` with an asynchronous Tokio task that periodically resolves configured hostnames
- [x] 4.2 Implement state diffing (added/removed IPs) and synchronize dynamically with `fwbull_ignore` / allowlist
- [x] 4.3 Dispatch `DynDnsUpdated` events to the central `EventBus`

## 5. Testing & Verification

- [x] 5.1 Add unit tests for port-ban compilation, rule generation, and DynDNS diff logic
- [x] 5.2 Add Docker Lab test scenarios verifying selective port drops (e.g. SSH blocked while HTTP accessible) and DynDNS updates
