## Context

See `proposal.md` for motivation.
`src/main.rs` contains over 1,500 lines of code. It currently implements CLI parsing, daemon orchestration, signal dispatching, and command execution handlers all in a single file.

## Goals / Non-Goals

**Goals:**
- Extract the daemon runtime into `src/daemon/` (with clean separation between orchestrator, worker subsystem spawning, and OS signals).
- Extract CLI handlers into `src/cli/handlers/` (`lifecycle.rs`, `status.rs`, `cluster.rs`).
- Reduce `src/main.rs` to <120 lines focusing strictly on parsing and dispatching CLI commands.
- Maintain 100% functional and behavioral equivalence.
- Ensure all 117 tests continue to pass without regression.

**Non-Goals:**
- Altering the CLI flags, subcommands, or argument structures.
- Changing runtime logic, event payloads, or nftables rule generation.

## Decisions

### 1. Structure of `src/daemon/`
- **Decision**: Create a dedicated `daemon` module in `src/lib.rs` (or exposed as `fwbull::daemon`):
  - `src/daemon/engine.rs` / `src/daemon/mod.rs`: `run_daemon(config, backend)` or `DaemonEngine`.
  - `src/daemon/subsystems.rs`: Spawns workers for `EventBus`, `IPC`, `LFD`, `ProcMon`, `Dirwatch`, `ClusterMesh`, `Messenger`, `ThreatIntel`, `DynDNS`, `Cloudflare`, and `AdminServer`.
  - `src/daemon/signals.rs`: Waits on `SIGINT`, `SIGTERM`, and `SIGHUP` (triggering live ruleset & config reload).
- **Rationale**: Isolating subsystem initializations makes each worker independent and easily testable.

### 2. Structure of `src/cli/handlers/`
- **Decision**: Put handler implementations under `src/cli/handlers/` or `src/cli/`:
  - `src/cli/handlers/mod.rs`
  - `src/cli/handlers/lifecycle.rs`: `start_firewall`, `stop_firewall`, `restart_firewall`.
  - `src/cli/handlers/status.rs`: `display_status`.
  - `src/cli/handlers/cluster.rs`: `handle_cluster_command`.
- **Rationale**: Keeps CLI command logic co-located with CLI definitions.

## Risks / Trade-offs

- [Risk of symbol visibility / private helpers] → Expose necessary helpers as `pub(crate)` or `pub` within `fwbull`.
- [Risk of breaking `fwbull-api` or `fwbulltop` binaries] → They depend on `fwbull::*` from `src/lib.rs`, so adding `pub mod daemon;` and `pub mod cli;` preserves full library compatibility.
