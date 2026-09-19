## Why

Firewall operators need a direct CLI command to inspect the live active nftables table and ruleset loaded in the Linux kernel (`nft list table inet fwbull`). Currently, operators can only see high-level statuses via `fwbull status`, individual IP lists via `fwbull list`, or dry-run previews via `fwbull dry-run`, without a direct way to view the actual running kernel table, chains, rules, and counters without manually invoking `nft`.

## What Changes

- Add the `fwbull ruleset` command (with aliases `fwbull rules` and `fwbull show`) to query and print the active kernel table from `FirewallBackend`.
- Support optional flags:
  - `--json` / `-j`: Output raw nftables JSON formatted structure.
  - `--chain <NAME>` / `-c <NAME>`: Filter output to a specific chain (e.g. `input`, `prerouting`, `forward`, `output`).
  - `--no-counters`: Strip packet/byte counters for compact diffing or inspection.
  - `--dry-run`: Display the generated ruleset from configuration rather than the live kernel table.
- Add `list_table(&self, family: &str, table_name: &str, json: bool, chain: Option<&str>)` to the `FirewallBackend` trait and implement it on `NftablesBackend`.

## Capabilities

### Modified Capabilities
- `cli/commands`: Add requirements and scenarios for inspecting active kernel nftables rulesets via `fwbull ruleset`.

## Impact

- `src/cli/mod.rs`: Add `Ruleset` subcommand to `Commands` enum with aliases `rules` and `show`.
- `src/firewall/backend.rs`: Add `list_table` method to `FirewallBackend` trait and `NftablesBackend` struct.
- `src/main.rs`: Add handler for `Commands::Ruleset`.
