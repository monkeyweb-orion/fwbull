## Context

See `proposal.md` for motivation. Currently, the Admin API is embedded as a Tokio task inside `fwbull daemon`. By separating it into a standalone binary `fwbull-api`, we improve security, isolate failure domains, and enable independent deployment with IPC over `/var/run/fwbull.sock`.

## Goals / Non-Goals

**Goals:**
- Provide `fwbull-api` as a standalone binary in `src/bin/fwbull-api.rs`.
- Extend the UNIX Domain Socket IPC protocol in `src/events/ipc.rs` to support all Admin API operations.
- Provide a systemd unit `systemd/fwbull-api.service`.
- Update `tests/docker-lab/docker-compose.yml` to expose port 8080 and include `test_api.sh`.
- Update packaging definitions for Debian and RPM.

**Non-Goals:**
- Changing existing HTTP endpoint signatures or JSON formats (backward compatibility is preserved).
- Removing the internal API module logic; rather, refactor it to work over IPC or direct in-process mode.

## Decisions

### Decision 1: Dedicated Binary (`src/bin/fwbull-api.rs`)
- **Structure**: Cargo `[[bin]] name = "fwbull-api"`.
- **IPC Mechanism**: Connects to the daemon's UNIX socket `/var/run/fwbull.sock`. Sends JSON-formatted commands (`ControlCommand`) and receives `ControlResponse`.
- **Fault Tolerance**: If the daemon socket is unavailable or reconnecting, the API returns HTTP 503 instead of crashing.

### Decision 2: Docker Compose Setup
- Expose port `8080:8080` in `docker-compose.yml` on `fwbull-server`.
- Provide `tests/docker-lab/test_api.sh` with automated curl-based tests verifying full CRUD on bans, status, auth checks, and reload.

## Risks / Trade-offs

- **[Risk: IPC Latency]** → Mitigation: UNIX domain sockets operate in kernel memory with microsecond latency; negligible overhead for HTTP admin operations.
- **[Risk: Permissions on Socket File]** → Mitigation: Socket permissions set to `0660` with group `fwbull` allowing the unprivileged `fwbull-api` user access.
