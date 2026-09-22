## Context

The initial Cloudflare integration in `fwbull` (`src/edge/cloudflare.rs` and `src/edge/reporter.rs`) implemented basic single-zone IP Access Rules stored only in an in-memory `HashMap`. In multi-site setups and production environments, hosts require multi-zone awareness, atomic persistence to avoid orphaned rules across daemon restarts, origin protection against direct-to-IP bypass traffic, and isolated edge ban routing for individual log watchers (vhosts).

See `proposal.md` for motivation and `specs/` for behavioral requirements.

## Goals / Non-Goals

**Goals:**
- Provide a clear 3-tier target dispatch hierarchy:
  1. **Per-Watcher Override**: If a ban originates from an LFD watcher with `cloudflare_zone_id` defined, block exclusively at that zone.
  2. **Account-Level Rule**: If no watcher zone is specified and `account_id` is set, block globally across the entire account in 1 API call.
  3. **Multi-Zone List**: If no watcher zone is specified and `zone_ids = [...]` is set, block in parallel across each listed zone.
- Ensure complete crash and reboot resilience via an atomic JSON state file (`/var/lib/fwbull/cloudflare_rules.json`).
- Prevent direct-to-origin bypass on web ports (80/443) by restricting them to Cloudflare proxy CIDRs via native `nftables` sets.
- Offer operational CLI tooling (`fwbull cloudflare status|test|list-rules|purge`).

**Non-Goals:**
- Cloudflare Logpush or edge log ingestion into LFD (LFD continues parsing local log files or systemd journal).
- Cloudflare DNS record management or dynamic DNS updating (covered separately by DynDNS subsystem).
- Replacing Cloudflare WAF configuration or page rules outside IP access control.

## Decisions

### 1. Target Resolution Hierarchy (Watcher -> Account -> Multi-Zone)
- **Decision**: The dispatch engine in `CloudflareReporter` inspects the originating event:
  - If the triggering service corresponds to an LFD watcher configured with `cloudflare_zone_id: Option<String>`, dispatch exclusively to that zone.
  - Else if `config.cloudflare.account_id` is non-empty, dispatch 1 account-level rule (`POST /accounts/{account_id}/firewall/access_rules/rules`).
  - Else if `config.cloudflare.zone_ids` (or legacy `zone_id`) is non-empty, dispatch in parallel to all specified zones.
- **Rationale**: Gives full multi-tenant isolation when desired (attacks on Tenant A don't block access on Tenant B), while allowing global host attacks (SSH brute-force, portscans) to leverage single-call account-level blocking.

### 2. State Persistence: Atomic JSON State File
- **Decision**: Store the active edge rules map (`HashMap<String, Vec<EdgeRuleEntry>>`) in `/var/lib/fwbull/cloudflare_rules.json`. Save atomically using a temporary file and rename.
- **Data Model**:
  ```rust
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct EdgeRuleEntry {
      pub target_type: String, // "zone" or "account"
      pub target_id: String,   // zone_id ou account_id
      pub rule_id: String,     // Cloudflare rule identifier
      pub created_at: u64,
      pub expires_at: Option<u64>,
  }

  #[derive(Default, Serialize, Deserialize)]
  pub struct CloudflareEdgeState {
      pub rules: HashMap<String, Vec<EdgeRuleEntry>>,
  }
  ```
- **Rationale**: Human-inspectable, zero external database dependencies (keeps binary small), fast reads on daemon boot, and atomic rename prevents corruption on unexpected power loss.
- **Alternatives considered**: SQLite or Sled (adds unnecessary binary bloat and complexity for a simple mapping of hundreds/thousands of IPs).

### 3. Origin Cloaking via `nftables` Sets
- **Decision**: Declare named sets `cf_proxies_v4` (`type ipv4_addr; flags interval;`) and `cf_proxies_v6` (`type ipv6_addr; flags interval;`) in `table inet fwbull`. An asynchronous background worker (`CloudflareOriginSyncer`) downloads official CIDRs from `https://www.cloudflare.com/ips-v4` and `ips-v6` on startup and refreshes every `update_interval_hours`.
- **Failure Resilience**: If network is down at startup, the syncer loads cached CIDRs from `/var/lib/fwbull/cloudflare_ips.cache` or embedded fallbacks to ensure web ports do not lock out legitimate traffic.
- **Rule Placement**:
  ```nftables
  chain input {
      # Allow established/related first (already present in fwbull)
      ...
      # If origin_protection is active, drop non-Cloudflare traffic to web ports
      tcp dport { 80, 443 } ip saddr != @cf_proxies_v4 drop
      tcp dport { 80, 443 } ip6 saddr != @cf_proxies_v6 drop
  }
  ```

### 4. CLI Architecture
- **Decision**: Add a dedicated handler `src/cli/handlers/cloudflare.rs` integrated into `src/cli/mod.rs` with Clap subcommands `fwbull cloudflare [status|test|list-rules|purge]`.
- **Rationale**: Follows the existing modular handler pattern established in `src/cli/handlers/`.

## Risks / Trade-offs

- **[Risk] Cloudflare API Rate Limiting (HTTP 429)** during large-scale brute-force attacks:
  - *Mitigation*: The worker batches requests, uses exponential backoff on 429 responses, and prioritizes account-level rules when configured.
- **[Risk] Cloudflare Subnet Changes causing Origin Lockout**:
  - *Mitigation*: Periodic auto-update worker, local cache with fallback, and validation that downloaded lists contain valid CIDRs before flushing existing `nftables` sets.
- **[Risk] Token Expiration or Permission Errors**:
  - *Mitigation*: `fwbull cloudflare test` diagnostic command allows operators to immediately verify permissions (`Zone.Firewall:Edit` or `Account.Firewall:Edit`). Non-blocking failure handling ensures local kernel bans remain 100% active regardless of Cloudflare API status.
