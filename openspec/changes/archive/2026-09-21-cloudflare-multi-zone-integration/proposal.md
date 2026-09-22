## Why

Modern web servers frequently host multiple websites across multiple Cloudflare zones or entire Cloudflare accounts. The initial Cloudflare edge integration in `fwbull` was single-zone and in-memory only, meaning rules in other zones were ignored, daemon restarts orphaned edge rules on Cloudflare, and direct-to-origin bypass traffic on HTTP/S ports (80/443) could still hit origin servers without passing through Cloudflare WAF. Furthermore, operators could not isolate edge bans per virtual host or log watcher.

Supporting multiple zones (`zone_ids`), account-level rules (`account_id`), granular per-watcher zone overrides (`cloudflare_zone_id`), persistent edge state, and origin protection makes `fwbull` a production-ready edge firewall companion for multi-tenant and multi-site environments.

## What Changes

- **Multi-Zone, Account and Per-Watcher Hierarchy**: 
  - Allow operators to specify `account_id = "..."` for account-wide edge rules that protect all domains in a Cloudflare account in a single API call.
  - Allow `zone_ids = ["..."]` for parallel multi-zone edge ban dispatch across an explicit list of zones.
  - Support `cloudflare_zone_id = "..."` inside individual `[[lfd.watchers]]` so application attacks (e.g. WordPress login brute-force) can optionally be blocked specifically at that site's Cloudflare zone.
- **State Persistence**: Persist the `ip -> Vec<(target_id, rule_id)>` edge mapping to disk (`/var/lib/fwbull/cloudflare_rules.json`) so unbans continue functioning correctly after daemon restarts.
- **Origin Cloaking (Direct-to-Origin Protection)**: Add optional `[cloudflare.origin_protection]` to restrict ports 80/443 in `nftables` exclusively to Cloudflare's published IP ranges (`https://www.cloudflare.com/ips-v4` and `ips-v6`), with periodic auto-updating.
- **Management CLI**: Introduce `fwbull cloudflare` subcommands (`status`, `test`, `list-rules`, `purge`) for testing connectivity, viewing active edge rules, and clearing edge state.

## Capabilities

### New Capabilities
<!-- No brand new standalone capability; building on edge and cli -->

### Modified Capabilities
- `edge/cloudflare`: Add support for multi-zone (`zone_ids`), account-level (`account_id`), and per-watcher (`cloudflare_zone_id`) ban/unban synchronization, persistent rule state tracking, and inbound origin protection for web ports.
- `cli/commands`: Add `fwbull cloudflare` subcommands (`status`, `test`, `list-rules`, `purge`) for operators to inspect edge sync status, test API credentials, view edge bans, and purge edge rules.

## Impact

- `src/config/mod.rs` & `fwbull.toml`: Extended `CloudflareConfig` with `zone_ids`, `account_id`, `state_file`, `origin_protection`, and `CustomWatcherConfig` with `cloudflare_zone_id`.
- `src/edge/cloudflare.rs`: API endpoints adapted for multi-zone and account targets.
- `src/edge/reporter.rs` & `src/edge/state.rs`: Persistent state management, watcher-specific routing, and parallel multi-zone dispatch.
- `src/edge/origin.rs` & `src/firewall/backend/nftables.rs`: Origin protection rule generation and periodic IP list sync.
- `src/cli/`: New subcommands for `fwbull cloudflare`.
