# Design: Edge Cloudflare Sync & Admin REST API

## Architecture Overview

```
                          +-----------------------------------+
                          |            fwbull daemon          |
                          +-----------------+-----------------+
                                            |
                         +------------------+------------------+
                         |                                     |
                         v                                     v
               +-------------------+                 +-------------------+
               |    EventBus       |                 |   Admin REST API  |
               +---------+---------+                 | (HTTP /api/v1/*)  |
                         |                           +---------+---------+
                         v                                     | (Bearer Auth)
               +-------------------+                           v
               | CloudflareReporter|                 +-------------------+
               +---------+---------+                 | External Panels   |
                         |                           | (cPanel, Cockpit) |
                         v                           +-------------------+
               +-------------------+
               | Cloudflare API v4 |
               | (IP Access Rules) |
               +-------------------+
```

## 1. Cloudflare Client & Reporter

- **API Target:** Cloudflare v4 API endpoints:
  - Account-level IP Access Rules: `POST /client/v4/accounts/{account_id}/firewall/access_rules/rules`
  - Zone-level IP Access Rules: `POST /client/v4/zones/{zone_id}/firewall/access_rules/rules`
  - Delete rule: `DELETE /client/v4/.../firewall/access_rules/rules/{rule_id}`
- **Payload Structure:**
  ```json
  {
    "mode": "block",
    "configuration": {
      "target": "ip",
      "value": "198.51.100.25"
    },
    "notes": "fwbull auto-ban: SSH brute-force"
  }
  ```
- **Authentication:** `Authorization: Bearer <API_TOKEN>` or `X-Auth-Email` + `X-Auth-Key`.
- **Event Handling:** Listens to `SecurityEvent::PermanentBan` and `SecurityEvent::TempBan` (if `sync_temp_bans` is true). Maintains an in-memory map or track of `(ip -> rule_id)` for automatic deletion when temporary bans expire or when an explicit unban is requested.

## 2. Admin REST API Engine

A lightweight, high-performance async HTTP server built on `tokio` TCP listener with standard HTTP/1.1 parsing or Axum/Hyper-compatible lightweight router:
- **Authentication:** Constant-time comparison of `Authorization: Bearer <auth_token>` header.
- **Endpoints:**
  - `GET /api/v1/status`: Returns JSON `{ "version": "...", "uptime_secs": ..., "active_rules": ..., "bans_count": ... }`.
  - `GET /api/v1/bans`: Returns JSON `{ "temp_bans": [...], "permanent_bans": [...] }`.
  - `POST /api/v1/bans`: Takes `{ "ip": "...", "duration_secs": 3600, "reason": "..." }`, updates kernel sets and broadcasts event.
  - `DELETE /api/v1/bans/{ip}`: Unbans IP from ipset/nftables sets and removes from Cloudflare if synced.
  - `POST /api/v1/reload`: Triggers reload of configuration file.

## 3. Configuration Schema

```toml
[cloudflare]
enabled = false
api_token = ""
zone_id = ""
account_id = ""
mode = "block" # "block", "challenge", "js_challenge"
sync_temp_bans = true
sync_perm_bans = true
timeout_secs = 10

[api]
enabled = false
bind_addr = "127.0.0.1:8080"
auth_token = "secret_generated_token_123"
```
