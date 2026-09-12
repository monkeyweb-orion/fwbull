## Why

Currently, `fwbull` detects port scans and brute-force attacks via LFD and applies nftables firewall rules autonomously, but lacks an event dispatching mechanism to notify external systems (such as Slack, Discord, Telegram, or SIEMs) or integrate with custom scripts/extensions in Python or other languages.

Adding an asynchronous, zero-overhead event system and plugin hook interface allows administrators to receive instant alerts and dynamically integrate custom inspection or reaction workflows while preserving `fwbull`'s core principles of lightweight memory consumption (~5-10 MB), maximum security, and low CPU usage.

## What Changes

- **Asynchronous Event Bus**:
  - Implement a central, non-blocking broadcast channel (`tokio::sync::broadcast`) inside the daemon to publish security events (`TempBan`, `PermanentBan`, `Unban`, `PortscanDetected`, `FailureRecorded`).
- **Webhook & Script Notification Dispatcher**:
  - Add native HTTP Webhook dispatching for instant JSON delivery to notification endpoints (Discord, Slack, SIEM).
  - Add non-blocking Script Hooks (`on_ban`, `on_unban`, `on_portscan`) allowing external Python or shell scripts to be invoked asynchronously with event arguments or JSON environment variables.
- **IPC Control & Event Socket for External Plugins**:
  - Add an optional Unix Domain Socket (`/run/fwbull/events.sock` and `/run/fwbull/control.sock`) providing a live NDJSON event stream for external Python daemons and an interface to submit dynamic ban/unban commands.
- **Configuration Updates**:
  - Introduce `[notifications]` and `[plugins]` sections in `fwbull.toml`.

## Capabilities

### New Capabilities
- `events/bus`: Internal asynchronous publish-subscribe event system for security and firewall lifecycle events.
- `events/notifications`: Webhook HTTP notification dispatcher and asynchronous external script execution hooks.
- `events/ipc`: Unix Domain Socket interface for streaming events and receiving external control commands.

### Modified Capabilities
- `lfd/escalation`: Emit ban escalation events to the central event bus when temporary bans occur or are promoted to permanent bans.
- `portscan/detection`: Emit portscan detection events to the central event bus upon threshold breaches.

## Impact

- `src/events/`: New module implementing the event bus, notification dispatchers (webhooks, script runners), and IPC socket server.
- `src/config/`: Extended with `NotificationConfig` and `PluginConfig`.
- `src/main.rs`: Initialize the event bus on daemon startup and wire event producers (LFD, Portscan) to event consumers (Notifications, IPC).
- `docs/`: Update configuration and user guides with notification and plugin scripting examples.
