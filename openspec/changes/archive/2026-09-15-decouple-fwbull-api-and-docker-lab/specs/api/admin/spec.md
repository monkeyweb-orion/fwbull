## ADDED Requirements

### Requirement: Standalone fwbull-api Binary and IPC Communication
The system SHALL provide a dedicated standalone binary (`fwbull-api`) that acts as an HTTP REST gateway, communicating with the core `fwbull` daemon over a UNIX Domain Socket (`/var/run/fwbull.sock`) using JSON-serialized IPC commands.

#### Scenario: Running API as decoupled service
- **WHEN** the `fwbull-api` service starts
- **THEN** it binds to the configured HTTP address (`bind_addr`), connects to the `fwbull` daemon IPC socket, and processes client requests by delegating operations to the core daemon.

#### Scenario: Behavior when fwbull daemon is unreachable
- **WHEN** a client sends a request to the API but the `fwbull` daemon is stopped or the IPC socket is unresponsive
- **THEN** the API responds with HTTP 503 Service Unavailable and a descriptive JSON error without panicking.
