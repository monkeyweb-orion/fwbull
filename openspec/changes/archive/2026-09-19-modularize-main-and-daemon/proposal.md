## Why

The entrypoint file `src/main.rs` has grown to over 1,500 lines of code, conflating multiple critical responsibilities:
1. CLI argument parsing and command routing
2. Async daemon lifecycle and multi-subsystem worker orchestration (~700 lines)
3. Specialized command handlers (`handle_cluster_command`, `start_firewall`, `stop_firewall`)
4. Terminal status rendering and metrics aggregation (`display_status`)

Refactoring `src/main.rs` into dedicated, cohesive modules (`src/daemon/` and `src/cli/handlers/`) significantly improves code readability, testability, maintainability, and clean separation of concerns without altering any external CLI or runtime behavior.

## What Changes

- **Decompose Daemon Engine into `src/daemon/`**:
  - `src/daemon/mod.rs`: `DaemonEngine` coordinating runtime state and initialization.
  - `src/daemon/subsystems.rs`: Modular initialization functions for all 12+ asynchronous workers (EventBus, LFD, ProcMon Netlink, Dirwatch, Cluster Mesh, Messenger, Threat Intel, DynDNS, Cloudflare, etc.).
  - `src/daemon/signals.rs`: Clean OS signal handling loop (SIGINT, SIGTERM, SIGHUP reload).
- **Extract Command Handlers to `src/cli/handlers/`**:
  - `src/cli/handlers/lifecycle.rs`: `start_firewall`, `stop_firewall`, and `restart_firewall`.
  - `src/cli/handlers/status.rs`: `display_status` and kernel table inspection logic.
  - `src/cli/handlers/cluster.rs`: `handle_cluster_command` P2P cluster management.
- **Streamline `src/main.rs`**:
  - Reduce `src/main.rs` from >1,500 lines down to ~80-120 lines of clear CLI argument parsing and dispatch.

## Capabilities

### New Capabilities

*(None)*

### Modified Capabilities

*(None - pure refactoring with `skip_specs: true` preserving 100% behavioral and CLI compatibility)*

## Impact

- **Affected Code**: `src/main.rs`, `src/daemon/` (new module), `src/cli/` (handlers expansion).
- **APIs & Compatibility**: 100% backward-compatible. All CLI commands, subcommands, flags, and daemon functionality remain identical.
- **Dependencies**: No new external dependencies required.
