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
| `log_ignore_broadcast_multicast` | `boolean` | `true` | Silently drops inbound broadcast/multicast packets (mDNS, IGMP, SSDP, router discovery broadcasts) before the log rule, keeping `kern.log` free of LAN noise. These packets are dropped by the default policy either way; only logging changes. |
| `conf_dir` | `string` | `None` | Optional custom path for modular configuration fragments (`*.toml`). When omitted, defaults to CLI `--conf-dir`, then `conf.d` adjacent to the main config, or `/etc/fwbull/conf.d`. |

---

## 2. `[ports]` — Inbound & Outbound Traffic Rules

Defines permitted TCP/UDP ports and ICMP ping behavior. Supports single port integers (e.g. `80`) and port ranges (e.g. `"8000-8080"`).

```toml
[ports]
tcp_in = [22, 80, 443, "8000-8080"]
tcp_deny_in = []
udp_deny_in = []
tcp_out = [22, 53, 80, 443]
tcp_deny_out = []
udp_deny_out = []
filter_outbound = false
udp_in = [53]
udp_out = [53, 123]
icmp_in = true
icmp_out = true
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `tcp_in` | `array` | `[22, 80, 443]` | Inbound TCP ports allowed from external clients. |
| `tcp_deny_in` | `array` | `[]` | Explicitly blocked inbound TCP ports (priority drop rules). |
| `udp_deny_in` | `array` | `[]` | Explicitly blocked inbound UDP ports (priority drop rules). |
| `tcp_out` | `array` | `[22, 53, 80, 443]` | Outbound TCP ports allowed when `filter_outbound = true`. |
| `tcp_deny_out` | `array` | `[]` | Explicitly blocked outbound TCP ports (e.g. `[25, 465, 80]`). |
| `udp_deny_out` | `array` | `[]` | Explicitly blocked outbound UDP ports. |
| `filter_outbound` | `boolean` | `false` | When `true`, enforces strict outbound filtering (`policy drop` on output chain, allowing only `tcp_out`, `udp_out`, `icmp_out`, `lo`, and established sessions). |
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
on_process = "python3 /etc/fwbull/plugins/process_alert.py --pid {pid} --name '{name}' --exe '{exe}' --user '{user}' --killed {killed} --reason '{reason}'"
script_timeout_secs = 10
max_concurrent_scripts = 5
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enables notification dispatching. |
| `webhook_url` | `string` | `None` | Target HTTP POST URL for JSON payloads. |
| `webhook_events` | `array` | `[]` | Filter event types to dispatch (`"temp_ban"`, `"permanent_ban"`, `"unban"`, `"portscan"`, `"process_alert"`, or empty for all). |
| `webhook_timeout_secs`| `integer` | `5` | Network timeout for webhook requests. |
| `on_ban` | `string` | `None` | Command template executed on ban events. Supports `{ip}`, `{service}`, `{reason}`, `{action}`, `{ports}`, `{timestamp}` placeholders. |
| `on_unban` | `string` | `None` | Command template executed on unban events. |
| `on_portscan` | `string` | `None` | Command template executed on port scan detections. |
| `on_process` | `string` | `None` | Command template executed on process anomaly detections. Supports `{pid}`, `{name}`, `{exe}`, `{user}`, `{reason}`, `{killed}`, `{timestamp}` placeholders. |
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

[metrics]
enabled = true
bind_addr = "127.0.0.1:9100"
path = "/metrics"
```

---

## 10. `[metrics]` — Prometheus Metrics Exporter

Exposes an embedded, asynchronous HTTP endpoint serving real-time metrics in OpenMetrics / Prometheus plain-text format.

```toml
[metrics]
enabled = true
bind_addr = "127.0.0.1:9100"
path = "/metrics"
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enables the internal HTTP metrics exporter server. |
| `bind_addr` | `string` | `"127.0.0.1:9100"` | IP address and port to bind the HTTP listener (use `0.0.0.0:9100` to expose externally). |
| `path` | `string` | `"/metrics"` | Request path to serve metrics on. |

### Exported Metrics Overview:
- `fwbull_uptime_seconds`: Seconds since fwbull daemon started.
- `fwbull_process_resident_memory_bytes`: Daemon memory RSS in bytes.
- `fwbull_rules_count`: Active nftables rules count.
- `fwbull_allow_ips_total` / `fwbull_deny_ips_total` / `fwbull_temp_deny_ips_active`: Set sizes.
- `fwbull_lfd_bans_total` / `fwbull_lfd_escalations_total`: Counter of bans issued.
- `fwbull_lfd_detections_total{service="..."}`: Attack detections per monitored service/rule.
- `fwbull_portscan_events_total`: Port scan events counter.
- `fwbull_threat_feed_ips_count`: Total IP addresses and subnets synchronized from remote threat intelligence feeds.
- `fwbull_cluster_peers_total` / `fwbull_cluster_packets_rx_total`: Cluster mesh telemetry.

---

## 11. `[threat_intel]` — Threat Intelligence Feeds & AbuseIPDB Integration

Synchronizes IP blocklists from remote threat intelligence feeds (such as Spamhaus DROP, EDROP, FireHOL, Tor bulk exit lists) into dedicated nftables sets (`threat_feed_ipv4`, `threat_feed_ipv6`) and integrates with the AbuseIPDB REST API.

```toml
[threat_intel]
enabled = true
sync_interval_secs = 43200
download_timeout_secs = 15
cache_path = "/var/lib/fwbull/threat_intel.cache"

[[threat_intel.feeds]]
name = "spamhaus-drop"
url = "https://www.spamhaus.org/drop/drop.txt"
enabled = true

[[threat_intel.feeds]]
name = "spamhaus-edrop"
url = "https://www.spamhaus.org/drop/edrop.txt"
enabled = true

[[threat_intel.feeds]]
name = "ipsum-level-3"
url = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"
enabled = true

[[threat_intel.feeds]]
name = "cins-army"
url = "https://cinsscore.com/list/ci-badguys.txt"
enabled = true

[[threat_intel.feeds]]
name = "greensnow"
url = "https://blocklist.greensnow.co/greensnow.txt"
enabled = true

[[threat_intel.feeds]]
name = "tor-exit-nodes"
url = "https://check.torproject.org/torbulkexitlist"
enabled = false

[threat_intel.abuseipdb]
enabled = true
api_key = "YOUR_ABUSEIPDB_API_KEY"
auto_report = true
confidence_threshold = 75
```

### Parameters Breakdown:
- **`[threat_intel]`**:
  - `enabled`: Activates background feed synchronization and kernel drop rules.
  - `sync_interval_secs`: Frequency of feed downloads (default: `43200` = 12 hours).
  - `download_timeout_secs`: HTTP request timeout per feed (default: `15`).
  - `cache_path`: Local disk cache path for fast cold-boot (<10ms) without network (default: `"/var/lib/fwbull/threat_intel.cache"`).
- **`[[threat_intel.feeds]]`**:
  - `name`: Human-readable identifier for the feed.
  - `url`: HTTP/HTTPS endpoint providing line-by-line CIDR/IP list.
  - `enabled`: Toggles individual feed inclusion.
- **`[threat_intel.abuseipdb]`**:
  - `enabled`: Enables AbuseIPDB integration.
  - `api_key`: API key from your AbuseIPDB account.
  - `auto_report`: Automatically reports bans and malicious events (e.g. port scans, LFD trigger) to AbuseIPDB.
  - `confidence_threshold`: Minimum confidence score (0-100) when querying IP reputation.

---

## 12. `[cloudflare]` — Cloudflare Edge WAF & IP Access Rules Sync

Pushes local bans directly to Cloudflare's Edge network via Cloudflare v4 API IP Access Rules, preventing malicious requests from reaching your origin server.

```toml
[cloudflare]
enabled = true
api_token = "CLOUDFLARE_API_TOKEN"
zone_id = "023e105f4ecef8ad9ca31a8372d0c353"
mode = "block" # "block", "challenge", "js_challenge"
sync_temp_bans = true
sync_perm_bans = true
timeout_secs = 10
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enables Cloudflare edge rule synchronization. |
| `api_token` | `string` | `""` | Cloudflare API Token with Firewall/Access Rules edit permissions. |
| `zone_id` | `string` | `""` | Target Cloudflare Zone ID (leave empty for account-level rules). |
| `account_id` | `string` | `""` | Target Cloudflare Account ID (optional). |
| `mode` | `string` | `"block"` | Edge action to apply: `"block"`, `"challenge"`, or `"js_challenge"`. |
| `sync_temp_bans`| `boolean` | `true` | Synchronize temporary bans to edge and auto-delete when expired. |
| `sync_perm_bans`| `boolean` | `true` | Synchronize permanent bans to edge. |
| `timeout_secs` | `integer` | `10` | HTTP request timeout in seconds. |

---

## 13. `[api]` — Embedded Admin REST API Server

Exposes a lightweight, asynchronous HTTP REST API for host control panels (such as cPanel, DirectAdmin, Cockpit, or custom Web UIs) with Bearer token authentication.

```toml
[api]
enabled = true
bind_addr = "127.0.0.1:8080"
auth_token = "generate_secure_random_token_here"
allow_origins = ["*"]
```

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enables the internal Admin REST API server. |
| `bind_addr` | `string` | `"127.0.0.1:8080"` | Socket bind address (use `127.0.0.1` for local-only security). |
| `auth_token` | `string` | `""` | Secret token required in `Authorization: Bearer <token>` header. |
| `allow_origins`| `array` | `["*"]` | Allowed CORS origins for browser panels. |

---

## 📦 Production Configuration Profiles Catalog

Pre-tuned, fully commented configuration files for real-world server roles are available in the [`examples/profiles/`](../examples/profiles/) directory:

| Profile Template | Server Role / Workload | Key Tuning Highlights |
| :--- | :--- | :--- |
| [**`01-web-hosting-lamp-lemp.toml`**](../examples/profiles/01-web-hosting-lamp-lemp.toml) | **Web Hosting & LAMP/LEMP** | Web & Mail ports, aggressive LFD, Threat Intel feed sync, Messenger page. |
| [**`02-database-cluster-hardened.toml`**](../examples/profiles/02-database-cluster-hardened.toml) | **Hardened Database Server** | Zero public ingress; PostgreSQL/MySQL/Redis restricted strictly to VPC CIDRs. |
| [**`03-kubernetes-docker-container.toml`**](../examples/profiles/03-kubernetes-docker-container.toml) | **Kubernetes Node & Docker** | Pod & Service CNI CIDRs allowed, NodePorts permitted, cluster mesh sync. |
| [**`04-voip-telephony-asterisk.toml`**](../examples/profiles/04-voip-telephony-asterisk.toml) | **VoIP & PBX (Asterisk)** | SIP 5060, RTP ranges 10000-20000, strict GeoIP anti-fraud blocking. |
| [**`05-vpn-gateway-wireguard.toml`**](../examples/profiles/05-vpn-gateway-wireguard.toml) | **VPN Concentrator & Gateway** | WireGuard (51820 UDP), OpenVPN (1194 UDP), high throughput, DynDNS. |
| [**`06-bastion-jump-host-hardened.toml`**](../examples/profiles/06-bastion-jump-host-hardened.toml) | **Ultra-Hardened Bastion** | Stealth SSH with Port Knocking (7001->7002->7003), 2-strike perm ban, DirWatch. |
| [**`07-game-server-ddos-shield.toml`**](../examples/profiles/07-game-server-ddos-shield.toml) | **Game Server DDoS Shield** | High UDP flood tolerance, per-port connection rate limits, SYN flood tuning. |
| [**`08-dns-authoritative-server.toml`**](../examples/profiles/08-dns-authoritative-server.toml) | **Authoritative DNS (BIND9)** | Port 53 UDP/TCP rate limits, zone transfer whitelisting, anti-amplification. |
| [**`09-dedicated-mail-server.toml`**](../examples/profiles/09-dedicated-mail-server.toml) | **Dedicated Mail Server (Postfix/Dovecot)** | Ports 25/465/587/993/995, SASL brute force LFD rules, SMTP connection rate limits. |
| [**`10-nodejs-microservices-vps.toml`**](../examples/profiles/10-nodejs-microservices-vps.toml) | **Modern VPS (Node.js/Next.js/PM2)** | Public 80/443 reverse proxy, internal backend port isolation (3000/8080), exploit probe filters. |
| [**`11-high-availability-gateway-cluster.toml`**](../examples/profiles/11-high-availability-gateway-cluster.toml) | **High-Availability Cluster Gateway** | Dual-node active/passive redundant gateway, VRRP/conntrack sync, P2P HMAC mesh. |
| [**`12-python-security-automation.toml`**](../examples/profiles/12-python-security-automation.toml) | **Python Automation & SIEM Hook** | Discord/Slack rich embed webhooks, Elasticsearch ECS forwarder, UDS IPC stream. |
| [**`13-ultra-performance-high-throughput.toml`**](../examples/profiles/13-ultra-performance-high-throughput.toml) | **Ultra-Performance & High-Throughput** | Minimalist fast-path O(1), journald streaming, strict log rate limits, <10MB RAM. |

### Using a Profile in Production

```bash
# Copy your chosen profile to /etc/fwbull/fwbull.toml
sudo cp examples/profiles/01-web-hosting-lamp-lemp.toml /etc/fwbull/fwbull.toml

# Test the ruleset before applying
sudo fwbull dry-run

# Start the firewall
sudo fwbull start
```

---

## 🧩 Modular Configurations (`conf.d/`)

`fwbull` supports splitting complex firewall setups into clean, decoupled drop-in files stored in `/etc/fwbull/conf.d/*.toml` (or `./conf.d/*.toml` in local environments).

### Merging Rules
- **Lexicographical Ordering**: Files are parsed in alphabetical order (`10-web.toml`, `20-db.toml`, etc.).
- **Recursive Table Merge**: Settings inside sections like `[ports]`, `[network]`, and `[synflood]` are combined.
- **Automatic Array Deduplication**: Port lists (`tcp_in`, `udp_in`) and IP allowlists/denylists (`allow_ips`, `deny_ips`) are concatenated and deduplicated.
- **Named Item Updates**: Arrays of tables with a `name` field (e.g. `[[threat_intel.feeds]]`, `[[process_watchdog.watchers]]`) update existing items or append new ones.
- **Scalar Overrides**: The last declared scalar value (boolean, string, number) wins.

Refer to [`examples/conf.d/`](../examples/conf.d/) for ready-to-use drop-in templates.


