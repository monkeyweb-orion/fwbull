## Context

See `proposal.md` for background and motivation. `fwbull` runs as a high-performance, single-binary daemon leveraging Tokio for asynchronous I/O and nftables for low-level packet filtering. Currently, LFD and portscan detection events log directly to stdout/syslog and modify nftables sets without an intermediary event abstraction.

## Goals / Non-Goals

**Goals:**
- Provide a decoupled, asynchronous pub-sub event architecture (`tokio::sync::broadcast`) for daemon lifecycle and security events.
- Support HTTP Webhook alerting (Discord, Slack, custom SIEM) without adding heavy dependencies.
- Support non-blocking external script hooks (e.g., Python, Bash) executed with formatted CLI arguments and environment variables.
- Support an optional Unix Domain Socket streaming interface (`/run/fwbull/events.sock`) and control socket (`/run/fwbull/control.sock`) for external daemons.
- Guarantee that slow or failing webhook endpoints or scripts never block firewall rule operations or cause unbounded memory growth.

**Non-Goals:**
- Embedding a full CPython interpreter runtime into the Rust binary (avoiding `libpython` dynamic link dependencies, GIL contention, and memory footprint inflation).
- Implementing a distributed message broker (RabbitMQ/Kafka); local async broadcast and Unix sockets are sufficient and lightweight for host firewall operations.

## Decisions

### 1. In-Memory Tokio Broadcast vs Direct Subroutine Calls
- **Decision**: Use `tokio::sync::broadcast::Sender<SecurityEvent>` with a bounded capacity (e.g. 512 events).
- **Rationale**: Producers (LFD log watchers, portscan detector, CLI) don't need to know who is listening. If no webhooks or sockets are enabled, publishing an event is nearly zero-cost. Slow consumers are automatically lagged/dropped if they exceed channel capacity, preventing memory leaks.
- **Alternatives considered**:
  - Direct async calls in detectors: Tightly couples detection logic with notification network I/O.
  - Tokio mpsc: Only allows a single consumer, making it unsuitable for simultaneous Webhook + Script + IPC listeners.

### 2. Out-of-Process Script & Webhook Execution vs Embedded PyO3
- **Decision**: Execute external Python scripts via asynchronous `tokio::process::Command` and send HTTP webhooks via minimal async HTTP POST requests.
- **Rationale**: Keeps `fwbull` memory footprint under 10MB and guarantees isolation. A buggy Python script or crashed webhook server cannot segfault or freeze the firewall.
- **Alternatives considered**:
  - `PyO3` embedded CPython: High memory usage (50MB+), dynamic linking complexity across Linux distributions, and GIL locking risk with Tokio async workers.

### 3. Unix Domain Socket Protocol
- **Decision**: Use Newline-Delimited JSON (NDJSON) over standard Unix Domain Sockets (`/run/fwbull/events.sock` for read-only event streaming, `/run/fwbull/control.sock` for bidirectional request/response).
- **Rationale**: Easy to consume in Python (`socket` or `asyncio`), bash (`nc -U` / `socat`), or Go, with human-readable payloads.
- **Alternatives considered**:
  - gRPC / Protobuf: Overly complex for a host security daemon and requires proto compilation tooling.

## Risks / Trade-offs

- **[Risk: Slow or Unresponsive Webhooks]** → Mitigated by enforcing a strict timeout (e.g., 5 seconds) per HTTP request in a spawned background task.
- **[Risk: Fork Bomb on Rapid Attacks]** → If an attacker triggers thousands of events per second, spawning a script process per event could exhaust system PIDs. Mitigated by event rate-limiting and a bounded concurrency semaphore (e.g., max 5 concurrent script executions).
- **[Risk: Socket Permissions]** → `/run/fwbull/*.sock` files must be created with restrictive permissions (`0600` or `0660` under `fwbull` group) to prevent unauthorized local users from reading event streams or sending ban commands.

## Migration Plan

- Fully backward compatible: Existing configurations without `[notifications]` or `[plugins]` sections will run identically with event dispatchers dormant.
