# 🐍 Python Plugins & Security Extensibility Guide

**fwbull** is designed from the ground up for high throughput and ultra-low resource usage (< 15MB RSS memory footprint). To preserve memory safety, isolation, and avoid Global Interpreter Lock (GIL) contention, `fwbull` provides two complementary extensibility models for Python and external languages:

1. **Asynchronous Subprocess Script Hooks (`[notifications]`)**: Ideal for discrete event-triggered automations, such as incident alerting (Discord, Slack, Telegram, PagerDuty) and SIEM forwarders.
2. **Real-time IPC Streaming & Control (`[plugins]`)**: High-performance Unix Domain Sockets for continuous NDJSON event consumption and bidirectional runtime control without fork overhead.

---

## 🏛️ Extensibility Architecture

```
                                 ┌──────────────────────────────────────────────┐
                                 │              fwbull Firewall (Rust)           │
                                 │     - nftables Rule Engine                   │
                                 │     - LFD Failure Tracker / Watchdogs        │
                                 │     - EventBus (tokio broadcast)             │
                                 └──────────────┬───────────────────────────────┘
                                                │
                     ┌──────────────────────────┴──────────────────────────┐
                     │                                                     │
                     ▼                                                     ▼
      [notifications] ScriptDispatcher                       [plugins] IpcServer
   ┌─────────────────────────────────────┐               ┌─────────────────────────────────────┐
   │ - tokio::process::Command           │               │ - Unix Domain Sockets               │
   │ - Concurrency Limiter (Semaphore)   │               │ - /run/fwbull/events.sock (NDJSON)  │
   │ - Execution Timeout Enforcement     │               │ - /run/fwbull/control.sock (JSON)   │
   └─────────────────┬───────────────────┘               └──────────────────┬──────────────────┘
                     │                                                      │
                     ▼                                                      ▼
        Isolated Python Subprocesses                           Continuous Python Daemons
   ┌─────────────────────────────────────┐               ┌─────────────────────────────────────┐
   │ • discord_slack_notifier.py         │               │ • ipc_stream_consumer.py            │
   │ • siem_elasticsearch_forwarder.py   │               │ • threat_detector.py                │
   │ • notify_telegram.py                │               │ • Custom ML Anomaly Detectors       │
   └─────────────────────────────────────┘               └─────────────────────────────────────┘
```

---

## ⚙️ Configuration Reference

Use the production profile [`examples/profiles/12-python-security-automation.toml`](../examples/profiles/12-python-security-automation.toml) as a complete baseline.

### 1. Asynchronous Script Hooks (`[notifications]`)

```toml
[notifications]
enabled = true

# Commands triggered on bans, unbans, or port scans
on_ban = "python3 /etc/fwbull/plugins/discord_slack_notifier.py --action {action} --ip {ip} --service {service} --reason '{reason}' --ports '{ports}' --timestamp {timestamp}"
on_unban = "python3 /etc/fwbull/plugins/discord_slack_notifier.py --action unban --ip {ip} --reason '{reason}'"
on_portscan = "python3 /etc/fwbull/plugins/discord_slack_notifier.py --action portscan --ip {ip} --ports '{ports}' --reason '{reason}'"

# Timeout per script execution (prevents hanging subprocesses)
script_timeout_secs = 10

# Maximum concurrent Python subprocesses allowed simultaneously
max_concurrent_scripts = 5
```

### 2. Unix Domain Sockets (`[plugins]`)

```toml
[plugins]
enabled = true
events_socket = "/run/fwbull/events.sock"     # NDJSON real-time stream
control_socket = "/run/fwbull/control.sock"   # Runtime query & command API
```

---

## 🔤 Placeholders & Environment Variables

When executing `on_ban`, `on_unban`, or `on_portscan`, `fwbull` dynamically expands command-line placeholders and populates corresponding environment variables:

| Placeholder | Environment Variable | Description | Example Value |
|---|---|---|---|
| `{action}` | `FWBULL_EVENT_ACTION` | Security event type name | `temp_ban`, `permanent_ban`, `portscan`, `unban` |
| `{ip}` | `FWBULL_EVENT_IP` | Offending or target IP address | `198.51.100.42` or `2001:db8::1` |
| `{service}` | `FWBULL_EVENT_SERVICE` | Triggering service / daemon module | `sshd`, `nginx`, `dovecot`, `portscan` |
| `{reason}` | `FWBULL_EVENT_REASON` | Human-readable trigger explanation | `SSH brute-force detection (5 failures)` |
| `{ports}` | `FWBULL_EVENT_PORTS` | Target or scanned ports (comma-separated) | `22`, `80,443`, `21,25,8080` |
| `{timestamp}`| `FWBULL_EVENT_TIMESTAMP` | Unix epoch timestamp (seconds) | `1726500000` |
| *(N/A)* | `FWBULL_EVENT_PAYLOAD` | Complete raw event as JSON string | `{"action":"temp_ban","ip":"..."}` |

---

## 📦 Demonstrative Plugins Catalog

All plugins in [`examples/plugins/`](../examples/plugins/) are self-contained and require **zero external pip dependencies** (built purely on the Python standard library):

### 1. `discord_slack_notifier.py`
Dispatches formatted rich visual alerts with color-coded severity (Red for permanent bans/exploits, Orange for temporary bans/portscans, Green for unbans).
- **Discord**: Uses Discord Webhook Embeds with formatted fields and footer metadata.
- **Slack**: Uses Slack Incoming Webhook blocks and color attachments.
- **Setup**:
  ```bash
  export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
  export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
  ```

### 2. `siem_elasticsearch_forwarder.py`
Transforms incoming events into **Elastic Common Schema (ECS 8.11+)** JSON documents and pushes them to Elasticsearch, OpenSearch, or Logstash HTTP input.
- **Features**: Generates daily indices (`fwbull-events-YYYY.MM.DD`), supports API keys (`ELASTIC_API_KEY`) and HTTP Basic Auth.
- **Setup**:
  ```bash
  export ELASTICSEARCH_URL="https://es-cluster.internal:9200"
  export ELASTIC_API_KEY="your-base64-api-key"
  ```

### 3. `ipc_stream_consumer.py`
Demonstrates continuous asynchronous stream ingestion from `/run/fwbull/events.sock` using `asyncio`.
- **Features**: Resilient auto-reconnection with exponential backoff, signal trapping (`SIGINT`/`SIGTERM`), structured event dispatching, and summary statistics.
- **Usage**:
  ```bash
  python3 examples/plugins/ipc_stream_consumer.py --socket /run/fwbull/events.sock
  ```

### 4. `notify_telegram.py`
Sends HTML-formatted instant notifications to a Telegram chat or channel via the Telegram Bot API.

### 5. `threat_detector.py`
Demonstrates bidirectional communication: consumes `/run/fwbull/events.sock` and issues proactive dynamic bans through `/run/fwbull/control.sock`.

---

## 🔌 IPC Control Socket Protocol Reference

The control socket (`/run/fwbull/control.sock`) accepts newline-delimited JSON commands:

### Query Status
```json
{"action": "get_status"}
```
**Response:**
```json
{
  "status": "ok",
  "data": {
    "version": "0.1.0",
    "uptime_seconds": 3600,
    "rules_count": 42,
    "threat_feed_ips_count": 15000,
    "total_bans_count": 7
  }
}
```

### Apply Dynamic Temporary Ban
```json
{
  "action": "temp_ban",
  "ip": "203.0.113.50",
  "seconds": 1800,
  "comment": "Anomalous API request spike detected by Python ML daemon"
}
```

### Apply Dynamic Permanent Ban
```json
{
  "action": "permanent_ban",
  "ip": "198.51.100.99",
  "comment": "Known botnet C2"
}
```

### Remove Ban (Unban)
```json
{
  "action": "unban",
  "ip": "203.0.113.50"
}
```

### List Active Bans
```json
{"action": "list_bans"}
```
