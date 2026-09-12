## Purpose

Dispatches security events to external alerting channels via HTTP Webhooks and asynchronous script execution hooks.

## ADDED Requirements

### Requirement: HTTP Webhook notification delivery
The system SHALL support sending structured JSON event payloads to one or more user-configured HTTP webhook endpoints (such as Discord, Slack, or SIEM endpoints) asynchronously when configured event types trigger.

#### Scenario: Webhook notification on permanent ban
- **WHEN** an IP is escalated to a permanent ban and `webhook_url` is configured in `[notifications]`
- **THEN** the system issues an asynchronous HTTP POST request with the JSON event payload without delaying firewall rule application.

### Requirement: Asynchronous script hook execution
The system SHALL support executing external scripts or binaries (e.g. Python or shell scripts) configured via `on_ban`, `on_unban`, or `on_portscan` hooks, passing event attributes via CLI arguments and environment variables (`FWBULL_EVENT_IP`, `FWBULL_EVENT_TYPE`, `FWBULL_EVENT_SERVICE`, `FWBULL_EVENT_PAYLOAD`).

#### Scenario: Triggering Python script hook on ban
- **WHEN** a temporary ban occurs and `on_ban = "/etc/fwbull/plugins/alert.py --ip {ip}"` is configured
- **THEN** the daemon executes the Python script asynchronously in a background task, passing the IP and formatted arguments.

### Requirement: Non-blocking timeout and failure resilience
The system SHALL enforce execution timeouts on external script hooks and HTTP webhooks so that hanging scripts or unreachable remote servers cannot leak resources or degrade daemon responsiveness.

#### Scenario: Script hook exceeds execution timeout
- **WHEN** an external hook script hangs or runs longer than the configured timeout
- **THEN** the system terminates the script process, logs a warning, and continues daemon operations normally.
