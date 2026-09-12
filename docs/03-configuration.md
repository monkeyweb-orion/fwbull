# ⚙️ Configuration & Parameterization Guide

The primary configuration file for `fwbull` is written in TOML format and is located at `/etc/fwbull/fwbull.toml` (or `./fwbull.toml` when running in development mode).

---

## 📑 Configuration Blocks

```
┌─────────────────────────────────────────────────────────────┐
│                       fwbull.toml                           │
├──────────────┬──────────────┬──────────────┬────────────────┤
│  [general]   │   [ports]    │  [network]   │    [lists]     │
│  Testing mode│ Inbound / Out│ Table name   │ Allow / Deny / │
│  & Drop logs │ TCP/UDP/ICMP │ Dual-stack   │ Ignore sets    │
├──────────────┼──────────────┼──────────────┼────────────────┤
│    [lfd]     │  [portscan]  │  [synflood]  │  [connlimit]   │
│ Auth failure │ Closed port  │ TCP SYN rate │ Concurrent TCP │
│ brute force  │ scan monitor │ limiting     │ limits per IP  │
├──────────────┴──────────────┴──────────────┴────────────────┤
│                        [portflood]                          │
│          Rate limit new connections on sensitive ports      │
└─────────────────────────────────────────────────────────────┘
```

---

## 1. `[general]` — Global Firewall Behavior

Controls safeguard mechanisms and packet drop logging.

```toml
[general]
testing_mode = true
testing_timeout_secs = 300
log_dropped_packets = true
log_prefix = "fwbull-drop: "
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `testing_mode` | `boolean` | `true` | When `true`, automatically rolls back firewall rules after `testing_timeout_secs` seconds to prevent accidental SSH lockout during initial configuration. Set to `false` in production. |
| `testing_timeout_secs` | `integer` | `300` | Rollback duration in seconds (300s = 5 minutes). |
| `log_dropped_packets` | `boolean` | `true` | Emits kernel log messages when unpermitted packets hit the drop rule. |
| `log_prefix` | `string` | `"fwbull-drop: "` | Prefix appended to dropped packet log messages in `journald` and `/var/log/kern.log`. |

---

## 2. `[ports]` — Inbound & Outbound Traffic Rules

Defines permitted TCP/UDP ports and ICMP ping behavior. Supports single port integers (e.g. `80`) and port ranges (e.g. `"8000-8080"`).

```toml
[ports]
tcp_in = [22, 80, 443, "8000-8080"]
tcp_out = [22, 53, 80, 443]
udp_in = [53]
udp_out = [53, 123]
icmp_in = true
icmp_out = true
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `tcp_in` | `array` | `[22, 80, 443]` | Inbound TCP ports allowed from external clients. |
| `tcp_out` | `array` | `[22, 53, 80, 443]` | Outbound TCP ports server processes can connect to. |
| `udp_in` | `array` | `[53]` | Inbound UDP ports allowed (e.g., DNS, WireGuard). |
| `udp_out` | `array` | `[53, 123]` | Outbound UDP ports allowed (e.g., DNS resolution, NTP). |
| `icmp_in` | `boolean` | `true` | Allows incoming ICMP Echo Requests (ping). |
| `icmp_out` | `boolean` | `true` | Allows outgoing ICMP traffic. |

> [!WARNING]
> Always verify that your SSH port (default `22`) is included in `tcp_in` before disabling `testing_mode`.

---

## 3. `[network]` — Network Table & Interface Scope

Configures `nftables` namespace table names and network interfaces.

```toml
[network]
table_name = "fwbull"
protected_interfaces = ["eth0", "enp1s0"]
enable_ipv6 = true
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `table_name` | `string` | `"fwbull"` | The dedicated `nftables` table name (created as `table inet <table_name>`). |
| `protected_interfaces` | `array` | `[]` | List of network interfaces to filter. An empty array applies filtering to **all** network interfaces except loopback (`lo`). |
| `enable_ipv6` | `boolean` | `true` | Enables dual-stack IPv4 and IPv6 filtering. |

---

## 4. `[lists]` — Static Lists & External Files

Manages IP whitelists, blacklists, and ignore lists. Supports both inline CIDRs and external file paths.

```toml
[lists]
allow_ips = ["192.0.2.10/32", "198.51.100.0/24"]
deny_ips = ["203.0.113.50/32"]
ignore_ips = ["127.0.0.1/32", "::1/128", "192.0.2.1/32"]
allow_file = "/etc/fwbull/allow.list"
deny_file = "/etc/fwbull/deny.list"
ignore_file = "/etc/fwbull/ignore.list"
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `allow_ips` | `array` | `[]` | Static list of IPv4/IPv6 addresses or subnets that bypass all inbound port filtering. |
| `deny_ips` | `array` | `[]` | Static list of IPv4/IPv6 addresses or subnets dropped immediately at the firewall edge. |
| `ignore_ips` | `array` | `["127.0.0.1/32", "::1/128"]` | IPs that LFD and Portscan detection must **never** ban (admin IPs, VPN gateways, monitoring). |
| `allow_file` | `string` | `None` | Path to file containing allowed IPs (one per line, `#` comments allowed). |
| `deny_file` | `string` | `None` | Path to file containing denied IPs (one per line). |
| `ignore_file` | `string` | `None` | Path to file containing ignored IPs (one per line). |

---

## 5. `[lfd]` — Login Failure Daemon

Monitors system authentication logs for failed login attempts and triggers automated dynamic bans.

```toml
[lfd]
enabled = true
log_path = "/var/log/auth.log"
max_failures = 5
failure_window_secs = 300
temp_ban_secs = 3600
perm_block_enabled = true
perm_block_count = 4
perm_block_window_secs = 86400
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `true` | Enables authentication log tailing and brute force mitigation. |
| `log_path` | `string` | `None` (auto) | Path to log file. If omitted, auto-detects `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL/CentOS). |
| `max_failures` | `integer` | `5` | Maximum failed attempts allowed before issuing a temporary ban. |
| `failure_window_secs` | `integer` | `300` | Sliding window in seconds (300s = 5m) to count failed attempts. |
| `temp_ban_secs` | `integer` | `3600` | Duration of temporary ban in seconds (3600s = 1 hour). |
| `perm_block_enabled` | `boolean` | `true` | Enables escalation to permanent ban for repeat offenders. |
| `perm_block_count` | `integer` | `4` | Number of temporary bans required to trigger permanent blocking. |
| `perm_block_window_secs`| `integer`| `86400` | Sliding window in seconds (86400s = 24h) for counting temporary bans. |

### Multi-Log Custom Watchers (`[[lfd.watchers]]`)

You can define N additional concurrent log watchers for external services (Nginx, ProFTPD, custom apps):

```toml
[[lfd.watchers]]
name = "nginx-access"
log_path = "/var/log/nginx/access.log"
max_failures = 10
failure_window_secs = 60
temp_ban_secs = 7200
rules = [
  { name = "wp-login", regex = '(?P<ip>\S+) - - \[.*?\] "POST /wp-login\.php' },
  { name = "xmlrpc", regex = '(?P<ip>\S+) - - \[.*?\] "POST /xmlrpc\.php' },
  { name = "dotfile", regex = '(?P<ip>\S+) - - \[.*?\] "GET /\.(?:env|git|aws)' }
]
```

| Watcher Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `name` | `string` | *(Required)* | Unique identifier for the watcher. |
| `log_path` | `string` | *(Required)* | Path to the service log file to monitor. |
| `max_failures` | `integer` | `5` | Failures before temporary ban for this watcher. |
| `failure_window_secs` | `integer` | `300` | Sliding window in seconds for this watcher. |
| `temp_ban_secs` | `integer` | `3600` | Ban duration in seconds for this watcher. |
| `rules` | `array` | `[]` | Array of `{ name = "...", regex = '...' }` objects. Regex must contain `(?P<ip>...)`. |

---

## 6. `[portscan]` — Port Scan Detection

Detects probes touching closed ports and automatically bans scanning hosts.

```toml
[portscan]
enabled = true
max_scans = 3
scan_window_secs = 60
temp_ban_secs = 7200
log_prefix = "fwbull-scan: "
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `true` | Enables kernel tracking and log detection for port scans. |
| `max_scans` | `integer` | `3` | Maximum closed ports touched within the time window before banning. |
| `scan_window_secs` | `integer` | `60` | Time window in seconds to track port scan events. |
| `temp_ban_secs` | `integer` | `7200` | Duration of temporary ban for port scanning (7200s = 2 hours). |
| `log_prefix` | `string` | `"fwbull-scan: "` | Kernel log prefix for port scan drop events. |

---

## 7. `[synflood]`, `[connlimit]`, `[portflood]` — DoS Protections

Kernel-level rate limiting and connection tracking.

```toml
[synflood]
enabled = false
rate = "100/second"
burst = 150

[connlimit]
enabled = false
ports = [80, 443]
max_connections = 30

[portflood]
enabled = false
ports = [22]
max_hits = 5
window_secs = 300
```

### Parameters Breakdown:
- **`[synflood]`**:
  - `rate`: Packet rate limit syntax understood by nftables (e.g. `"100/second"`).
  - `burst`: Number of initial packets allowed before rate limiting kicks in.
- **`[connlimit]`**:
  - `ports`: Array of ports or port ranges to enforce connection limits on.
  - `max_connections`: Maximum concurrent active TCP connections allowed per source IP.
- **`[portflood]`**:
  - `ports`: Sensitive ports monitored for new connection bursts (e.g. port 22 SSH).
  - `max_hits`: Maximum new connections allowed per source IP within `window_secs`.
  - `window_secs`: Sliding window duration in seconds.

## 8. `[notifications]` — Webhooks & Script Hooks

Dispatches real-time security events to external alerting channels or executes custom notification scripts (Python, Bash).

```toml
[notifications]
enabled = true

# Webhook HTTP delivery (Discord, Slack, custom SIEM)
webhook_url = "https://discord.com/api/webhooks/12345/abcdef"
webhook_events = ["permanent_ban", "temp_ban", "portscan"]
webhook_timeout_secs = 5

# Asynchronous script execution hooks (Python / Bash)
on_ban = "python3 /etc/fwbull/plugins/notify_telegram.py --ip {ip} --service {service} --reason '{reason}'"
on_unban = "/etc/fwbull/plugins/on_unban.sh {ip}"
on_portscan = "python3 /etc/fwbull/plugins/portscan_alert.py --ip {ip}"
script_timeout_secs = 10
max_concurrent_scripts = 5
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enables notification dispatching. |
| `webhook_url` | `string` | `None` | Target HTTP POST URL for JSON payloads. |
| `webhook_events` | `array` | `[]` | Filter event types to dispatch (`"temp_ban"`, `"permanent_ban"`, `"unban"`, `"portscan"`, or empty for all). |
| `webhook_timeout_secs`| `integer` | `5` | Network timeout for webhook requests. |
| `on_ban` | `string` | `None` | Command template executed on ban events. Supports `{ip}`, `{service}`, `{reason}`, `{action}` placeholders. |
| `on_unban` | `string` | `None` | Command template executed on unban events. |
| `on_portscan` | `string` | `None` | Command template executed on port scan detections. |
| `script_timeout_secs` | `integer` | `10` | Execution timeout for external scripts. |
| `max_concurrent_scripts` | `integer` | `5` | Concurrency semaphore limit to prevent fork storms during heavy attacks. |

---

## 9. `[plugins]` — Unix Domain Socket IPC

Enables bidirectional communication with external daemons or Python extensions.

```toml
[plugins]
enabled = true
events_socket = "/run/fwbull/events.sock"
control_socket = "/run/fwbull/control.sock"
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enables Unix Domain Socket IPC servers. |
| `events_socket` | `string` | `"/run/fwbull/events.sock"` | Socket streaming real-time NDJSON security events to connected subscribers. |
| `control_socket` | `string` | `"/run/fwbull/control.sock"` | Socket accepting dynamic JSON commands (`temp_ban`, `permanent_ban`, `unban`, `ping`). |

---

## 🏢 Production Configuration Presets

### Standard Production Web Server (`/etc/fwbull/fwbull.toml`)

```toml
[general]
testing_mode = false
log_dropped_packets = true
log_prefix = "fwbull-drop: "

[ports]
tcp_in = [22, 80, 443]
tcp_out = [22, 53, 80, 443]
udp_in = [53]
udp_out = [53, 123]
icmp_in = true
icmp_out = true

[network]
table_name = "fwbull"
enable_ipv6 = true

[lists]
ignore_ips = ["127.0.0.1/32", "::1/128", "203.0.113.10/32"]

[lfd]
enabled = true
max_failures = 5
failure_window_secs = 300
temp_ban_secs = 3600
perm_block_enabled = true
perm_block_count = 3
perm_block_window_secs = 86400

[portscan]
enabled = true
max_scans = 2
scan_window_secs = 30
temp_ban_secs = 7200

[notifications]
enabled = true
on_ban = "python3 /etc/fwbull/plugins/notify_telegram.py --ip {ip} --service {service} --reason '{reason}'"

[connlimit]
enabled = true
ports = [80, 443]
max_connections = 50

[portflood]
enabled = true
ports = [22]
max_hits = 6
window_secs = 60
```

