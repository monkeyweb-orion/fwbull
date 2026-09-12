# 🛡️ LFD & Security Mechanisms

`fwbull` incorporates a built-in Login Failure Daemon (LFD), portscan tracker, and kernel-level DoS protections engineered in Rust for sub-15MB memory usage and zero CPU overhead when idle.

---

## 🔍 Architecture Overview

```
┌────────────────────────────────────────────────────────────────────────┐
│                        fwbull Security Engine                          │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
       ┌────────────────────────────┼────────────────────────────┐
       ▼                            ▼                            ▼
┌──────────────┐             ┌──────────────┐             ┌──────────────┐
│  LFD Engine  │             │   Portscan   │             │ DoS Shields  │
│  Auth Logs   │             │ Closed Ports │             │ Kernel Level │
└──────┬───────┘             └──────┬───────┘             └──────┬───────┘
       │                            │                            │
       │  Regex Match               │  Kernel Drop Logs          │  nftables
       │  (SSH/Dovecot/Postfix)     │  ("fwbull-scan: ")         │  limit/meter
       ▼                            ▼                            ▼
┌────────────────────────────────────────────────────────────────────────┐
│               Ignore List Check (`ignore_ips` / Whitelist)              │
│               - Safe IPs bypass all bans automatically                 │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                    ┌───────────────┴───────────────┐
                    ▼                               ▼
       ┌─────────────────────────┐     ┌─────────────────────────┐
       │   Temporary Ban Set     │     │   Permanent Deny List   │
       │  (Native nftables time) │────▶│  (Escalation after N    │
       │  `set temp_deny`        │     │   strikes in 24 hours)  │
       └─────────────────────────┘     └─────────────────────────┘
```

---

## 🔐 1. Login Failure Daemon (LFD)

The LFD module asynchronously monitors system authentication logs to identify unauthorized brute-force and credential-stuffing attempts.

### Supported Services & Built-in Regex Signatures

| Service | Log Source | Detected Events |
| :--- | :--- | :--- |
| **OpenSSH** | `/var/log/auth.log` or `/var/log/secure` | - Failed passwords for valid or invalid users<br>- Invalid username probes (`Invalid user <user>`)<br>- Preauth disconnections / reset connections<br>- Exceeded max authentication attempts |
| **Dovecot** | `/var/log/mail.log` / auth log | - IMAP/POP3 authentication failures and aborted logins |
| **Postfix** | `/var/log/mail.log` / mail logs | - SASL authentication failures |
| **Web Probes** | Access logs | - Automated vulnerability probes resulting in continuous 403/404 errors |

### Sliding Time Window Algorithm

LFD does not use a rigid interval. Instead, it tracks failure timestamps in an in-memory ring-buffer per source IP:

1. When a failure event occurs, the timestamp is added to the IP's record.
2. Expired timestamps outside `failure_window_secs` (e.g., older than 300 seconds) are automatically purged.
3. If the number of unexpired failures reaches `max_failures`, a ban is triggered.

### 🌐 Multi-Log Watchers & Custom Regexes

`fwbull` allows running multiple concurrent async log watchers via `[[lfd.watchers]]`. Each watcher runs in an independent Tokio task with its own `FailureTracker` and ban duration.

#### Named IP Capture Syntax
When writing custom regex patterns, name the capturing group for the attacker's IP as `(?P<ip>...)`:

```toml
[[lfd.watchers]]
name = "nginx-access"
log_path = "/var/log/nginx/access.log"
max_failures = 10
failure_window_secs = 60
temp_ban_secs = 7200
rules = [
  # Matches WordPress login brute force attempts
  { name = "wp-login", regex = '(?P<ip>\S+) - - \[.*?\] "POST /wp-login\.php' },
  # Matches probes looking for exposed .env or .git repositories
  { name = "dotfile-probe", regex = '(?P<ip>\S+) - - \[.*?\] "GET /\.(?:env|git|aws)' }
]
```

When a log line matches:
1. The regex engine extracts the substring matching `(?P<ip>...)`.
2. The IP is checked against `ignore_ips`.
3. If not ignored, the failure counter increments under the watcher's failure window.
4. Upon reaching `max_failures`, `fwbull` issues a temporary ban and logs the triggered rule name.


---

## ⏱️ 2. Dynamic Bans & Permanent Escalation

### Native Kernel-Level Temporary Bans

Unlike legacy firewalls that run cron jobs or sleep threads to remove bans, `fwbull` leverages **nftables native set timeouts**:

```nftables
# nftables set definition created by fwbull
set temp_deny_v4 {
    type ipv4_addr
    flags timeout
}
```

When an IP is temporarily banned:
```bash
# fwbull inserts the IP with an explicit timeout
nft add element inet fwbull temp_deny_v4 { 198.51.100.25 timeout 3600s }
```
The Linux kernel automatically unbans the IP when the timer hits zero with **zero daemon CPU or memory overhead**.

### Permanent Escalation

Repeat offenders are automatically promoted from temporary bans to permanent bans:

- If `perm_block_enabled = true`:
- The daemon tracks how many times an IP has been temporarily banned.
- If an IP triggers **`perm_block_count`** (default: `4`) temporary bans within **`perm_block_window_secs`** (default: `86400s` / 24h), it is permanently moved into the `deny_ips` set and recorded in `deny_file`.

---

## 🚫 3. Ignore Lists (Whitelisting)

To prevent accidental lockouts of management systems, `ignore_ips` guarantees that trusted IPs are never banned by LFD or portscan detection:

```toml
[lists]
ignore_ips = [
    "127.0.0.1/32",      # Localhost IPv4
    "::1/128",           # Localhost IPv6
    "192.0.2.1/32",      # Corporate VPN / Admin IP
    "198.51.100.0/24"    # Monitoring cluster subnet
]
ignore_file = "/etc/fwbull/ignore.list"
```

---

## 📡 4. Port Scan Detection (Port Tracking)

Port scanners (such as `nmap` or automated botnet crawlers) probe for unlisted open ports.

### How it Works:
1. When external traffic hits a closed TCP/UDP port, `fwbull` logs the packet using the prefix defined in `log_prefix` (`"fwbull-scan: "`).
2. The `fwbull daemon` receives the kernel event.
3. If the host touches more than `max_scans` (default `3`) closed ports within `scan_window_secs` (default `60s`), the source IP is banned for `temp_ban_secs` (default `7200s` / 2 hours).

---

## 🌊 5. DoS & Flood Mitigations

`fwbull` includes three hardware-efficient kernel mitigation mechanisms:

### A. SYN Flood Protection (`[synflood]`)
Limits the rate of initial TCP connection requests (SYN packets) to protect the TCP backlog queue.
```toml
[synflood]
enabled = true
rate = "100/second"
burst = 150
```

### B. Per-IP Connection Limiting (`[connlimit]`)
Prevents a single IP from consuming all server worker threads by capping maximum concurrent open TCP connections.
```toml
[connlimit]
enabled = true
ports = [80, 443]
max_connections = 30
```

### C. Port Flood Rate Limiting (`[portflood]`)
Prevents connection bursts on sensitive ports (e.g. SSH port 22), blocking rapid connection attempts.
```toml
[portflood]
enabled = true
ports = [22]
max_hits = 5
window_secs = 300
```

---

## 🔔 6. Event Bus, Webhooks & Python Plugins

`fwbull` features an asynchronous, zero-overhead event bus (`tokio::sync::broadcast`) that enables external alerting channels, script hooks, and Python plugins to react to security events in real time without blocking firewall packet processing or inflating memory usage.

### A. HTTP Webhooks
Configure `webhook_url` to receive instant JSON payloads on Slack, Discord, Telegram, or SIEM:
```toml
[notifications]
enabled = true
webhook_url = "https://discord.com/api/webhooks/..."
webhook_events = ["permanent_ban", "temp_ban", "portscan"]
```

### B. Python Script Hooks
Configure `on_ban`, `on_unban`, or `on_portscan` to run external scripts asynchronously:
```toml
[notifications]
enabled = true
on_ban = "python3 /etc/fwbull/plugins/notify_telegram.py --ip {ip} --service {service} --reason '{reason}'"
```

Environment variables passed to scripts:
* `FWBULL_EVENT_ACTION` (`temp_ban`, `permanent_ban`, `unban`, `portscan`)
* `FWBULL_EVENT_IP`
* `FWBULL_EVENT_SERVICE`
* `FWBULL_EVENT_REASON`
* `FWBULL_EVENT_PAYLOAD` (Raw JSON)

### C. Unix Domain Socket IPC for Python Daemons
External Python daemons can connect to `/run/fwbull/events.sock` to stream live NDJSON events and `/run/fwbull/control.sock` to dynamically ban/unban IPs:
```toml
[plugins]
enabled = true
events_socket = "/run/fwbull/events.sock"
control_socket = "/run/fwbull/control.sock"
```

See complete example scripts in [`examples/plugins/`](file:///home/fernando/Projects/fwbull/examples/plugins/).

