## Why

Segregating the HTTP Admin API into a standalone binary (`fwbull-api`) enforces the principle of least privilege (running HTTP services without full Netfilter root permissions), isolates failure domains (API panics do not bring down kernel packet filtering), and enables modular deployments. Additionally, adding dedicated Docker Compose testing capabilities and automated endpoint test suites allows administrators and developers to test and integrate the API locally with zero setup friction.

## What Changes

- **Dedicated Binary (`fwbull-api`)**:
  - Add `[[bin]] name = "fwbull-api"` in `Cargo.toml` (`src/bin/fwbull-api.rs`).
  - Support configuration via CLI arguments, environment variables, and `/etc/fwbull/fwbull.toml`.
  - Communicate with the core `fwbull` daemon via UNIX Domain Socket (`/var/run/fwbull.sock`) using the IPC protocol.
- **IPC Protocol Enhancement (`src/events/ipc.rs`)**:
  - Extend `ControlCommand` with `GetStatus`, `ListBans`, `AddBan`, `RemoveBan`, and `ReloadRuleset`.
- **Systemd & Packaging**:
  - Provide `systemd/fwbull-api.service` alongside `systemd/fwbull.service`.
  - Include `fwbull-api` binary and service unit in Debian (`.deb`) and RPM packaging assets.
- **Docker Compose API Test Lab**:
  - Update `tests/docker-lab/docker-compose.yml` exposing port `8080:8080` for the Admin API.
  - Provide an automated test script `tests/docker-lab/test_api.sh` verifying authentication (Bearer tokens), `/api/v1/status`, `/api/v1/bans` (GET/POST/DELETE), and `/api/v1/reload`.
- **Documentation**:
  - Update `docs/04-admin-api.md` to document the standalone binary, service management, and Docker Compose test workflow.

## Capabilities

### New Capabilities
<!-- No new capability path needed -->

### Modified Capabilities
- `api/admin`: Specify standalone `fwbull-api` binary architecture, UNIX domain socket IPC communication with the core daemon, and independent service lifecycle.
- `testing/docker-lab`: Add requirements and scenarios for Docker Compose Admin API port forwarding and automated REST API verification tests.

## Impact

- `Cargo.toml`: Added `fwbull-api` binary entry and packaging assets.
- `src/bin/fwbull-api.rs` (new), `src/events/ipc.rs` (enhanced commands), `systemd/fwbull-api.service` (new).
- `tests/docker-lab/docker-compose.yml`, `tests/docker-lab/test_api.sh` (new).
- `docs/04-admin-api.md`.
