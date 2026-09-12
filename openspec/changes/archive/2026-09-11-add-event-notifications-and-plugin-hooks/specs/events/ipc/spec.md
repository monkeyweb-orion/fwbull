## Purpose

Provides local Unix Domain Socket interfaces for real-time event streaming and dynamic firewall command execution from external plugins and daemons.

## ADDED Requirements

### Requirement: Unix Domain Socket event streaming
The system SHALL optionally open a Unix Domain Socket (e.g. `/run/fwbull/events.sock`) that streams newline-delimited JSON (NDJSON) security events to connected local client processes.

#### Scenario: Python daemon streaming events in real time
- **WHEN** a local Python daemon connects to `/run/fwbull/events.sock`
- **THEN** the daemon receives each new security event as an NDJSON line as soon as it is emitted on the event bus.

### Requirement: Unix Domain Socket control interface
The system SHALL optionally open a Unix Domain Socket control interface (e.g. `/run/fwbull/control.sock`) allowing authenticated local processes to submit dynamic ban, unban, or status query commands.

#### Scenario: External detector submitting dynamic ban command
- **WHEN** an external custom detector sends a JSON command `{"action": "temp_ban", "ip": "203.0.113.5", "seconds": 3600, "comment": "API abuse"}` to the control socket
- **THEN** `fwbull` applies the temporary ban to the firewall and returns a JSON acknowledgment `{"status": "ok"}`.
