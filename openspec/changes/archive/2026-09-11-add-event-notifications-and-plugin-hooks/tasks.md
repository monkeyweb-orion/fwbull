## 1. Event Models and Central Bus

- [x] 1.1 Define `SecurityEvent` enum, event action types (`TempBan`, `PermanentBan`, `Unban`, `Portscan`), and JSON serialization in `src/events/mod.rs`
- [x] 1.2 Implement `EventBus` wrapper around `tokio::sync::broadcast` with bounded capacity in `src/events/bus.rs`

## 2. Notification Dispatchers

- [x] 2.1 Implement `WebhookDispatcher` for sending asynchronous JSON HTTP POST payloads with configurable timeouts in `src/events/webhook.rs`
- [x] 2.2 Implement `ScriptDispatcher` for executing external scripts (Python, Bash) asynchronously with event arguments, environment variables, and execution timeouts in `src/events/script.rs`
- [x] 2.3 Implement concurrency limiter (semaphore) to prevent script execution storms during rapid attacks

## 3. Unix Domain Socket IPC

- [x] 3.1 Implement Unix Domain Socket event streamer (`/run/fwbull/events.sock`) emitting NDJSON events in `src/events/ipc.rs`
- [x] 3.2 Implement Unix Domain Socket control listener (`/run/fwbull/control.sock`) accepting dynamic ban/unban commands

## 4. Configuration and Daemon Integration

- [x] 4.1 Update `src/config/mod.rs` with `[notifications]` and `[plugins]` TOML structures
- [x] 4.2 Wire event publishers in `lfd/escalation.rs`, `lfd/watcher.rs`, and `portscan/mod.rs` to publish events to `EventBus`
- [x] 4.3 Initialize event consumers (Webhooks, Scripts, IPC) on daemon startup in `src/main.rs`

## 5. Plugin Examples and Documentation

- [x] 5.1 Create example Python notification plugin in `examples/plugins/notify_telegram.py`
- [x] 5.2 Create example Python external threat detector in `examples/plugins/threat_detector.py`
- [x] 5.3 Update `docs/03-configuration.md` and `docs/04-lfd-and-security.md` with notification and plugin setup guides

## 6. Testing and Verification

- [x] 6.1 Add unit tests for `EventBus`, event serialization, and script execution handling in `src/events/`
- [x] 6.2 Validate end-to-end event flow with simulated LFD and Portscan triggers
