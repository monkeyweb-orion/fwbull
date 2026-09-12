## Purpose

Central asynchronous event bus for dispatching firewall security events across internal consumers and external listeners without blocking packet processing.

## ADDED Requirements

### Requirement: Central asynchronous broadcast event bus
The system SHALL provide a central broadcast channel (`tokio::sync::broadcast`) that enables components such as LFD, Portscan, and CLI controllers to publish security events asynchronously without blocking execution threads.

#### Scenario: Event published to multiple internal consumers
- **WHEN** an IP is banned or a port scan is detected by an internal detector
- **THEN** the event is broadcast to all active subscribers (notification dispatcher, IPC stream) without stalling the producing task.

### Requirement: Structured security event schema
The system SHALL serialize security events containing event type (`temp_ban`, `permanent_ban`, `unban`, `portscan`), target IP address, timestamp, service/context, and metadata into structured JSON payloads.

#### Scenario: Serializing event payload
- **WHEN** a temporary ban event is emitted for IP `198.51.100.23` on service `sshd`
- **THEN** the event bus constructs a payload containing the timestamp, IP address, action type, duration, and reason description.
