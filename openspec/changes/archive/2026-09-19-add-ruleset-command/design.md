## Context

Operators need to inspect the loaded nftables ruleset in the Linux kernel directly from the `fwbull` CLI tool. Currently, only set listing (`fwbull list`) and configuration preview (`fwbull dry-run`) exist.

## Goals / Non-Goals

**Goals:**
- Provide `fwbull ruleset` (aliases: `fwbull rules`, `fwbull show`) to list the active nftables table directly from the kernel.
- Support `--json` (`-j`) flag for programmatic integration.
- Support `--chain` (`-c`) flag for filtering to a single chain (e.g., `input`, `prerouting`, `forward`, `output`).
- Support `--stateless` / `--no-counters` to strip packet/byte counters if requested.
- Support `--dry-run` to view the generated configuration preview.

**Non-Goals:**
- Interactive modification of rules on the fly (rules are declarative in `fwbull.toml`).

## Decisions

- **Backend abstraction**: Add `list_table(&self, family: &str, table_name: &str, json: bool, chain: Option<&str>) -> Result<String>` to `FirewallBackend`.
- **Command invocation**: In `NftablesBackend`, run `nft [-j] list table <family> <table_name>` or `nft [-j] list chain <family> <table_name> <chain>` when a specific chain is requested.

## Risks / Trade-offs

- [Table not loaded in kernel] → Gracefully return a helpful error message (`"Firewall table inet fwbull is not active. Run 'fwbull start' to apply rules."`).
