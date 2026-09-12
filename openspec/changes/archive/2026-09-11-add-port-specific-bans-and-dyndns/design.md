## Context

See `proposal.md` for motivation. Currently, `fwbull` uses generic sets `fwbull_temp_ban` and `fwbull_perm_ban` matching source IPs across all incoming traffic, and a static `fwbull_ignore` set.

## Goals / Non-Goals

**Goals:**
- Implement port-specific ban sets in both `nftables` (concatenated sets `type ipv4_addr . inet_service`) and `ipset` (`hash:ip,port`).
- Allow LFD watchers and custom detectors to tag fail events with destination service ports.
- Implement an asynchronous Tokio Dynamic DNS worker polling configured hostnames and synchronizing active IP sets.

**Non-Goals:**
- Reverse DNS PTR lookup checks during packet filtering (too slow for the dataplane; handled out-of-band by DynDNS worker).
- External DNS server management or updating remote DNS records (DynDNS client only, consumer side).

## Decisions

### 1. Unified `hash:ip,port` / `ipv4_addr . inet_service` Set Abstraction
- **Decision**: Represent port-targeted bans as `(IpAddr, u16)` elements inside a single dynamic set (`fwbull_port_ban_v4` and `fwbull_port_ban_v6`) with timeout support.
- **Rationale**: Concatenated tuple sets in `nftables` (`ip saddr . tcp dport @fwbull_port_ban_v4 drop`) and `ipset create fwbull_port_ban hash:ip,port` provide $O(1)$ lookups without proliferating separate firewall chains for every service port.
- **Alternatives Considered**: Creating separate ipset chains per service (e.g., `fwbull_ban_ssh`, `fwbull_ban_mail`). Rejected because it requires dynamic chain creation and increases ruleset complexity.

### 2. DNS Resolution via Async Tokio Resolver
- **Decision**: Use `tokio::net::lookup_host` in a periodic loop with exponential backoff on transient DNS failures.
- **Rationale**: Built into Tokio, no heavy external C-binding dependencies, and non-blocking for the event loop.
- **State Tracking**: A local `HashMap<String, HashSet<IpAddr>>` tracks previous state. Only diffs (added/removed IPs) trigger firewall ipset delta additions/deletions.

## Risks / Trade-offs

- **[Risk] Multiple IP responses from DNS (Round-Robin DDNS)**: DynDNS providers (e.g. Cloudflare / Route53) may return multiple A/AAAA records.
  - *Mitigation*: The worker tracks the complete `HashSet<IpAddr>` returned and whitelists all resolved IPs.
- **[Risk] Transient DNS resolution outages locking out admin**: If the remote DNS server is unreachable, removing the cached IP would lock out the admin.
  - *Mitigation*: On resolution failure, `fwbull` preserves the last known valid IP set and logs a warning with retry.
