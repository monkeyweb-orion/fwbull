## Why

The `fwbull status` command (and running `fwbull` without subcommands) currently omits more than 10 major firewall subsystems and security shields (including Threat Intelligence, Portscan Detection, SYN Flood Protection, Connection Limits, Port Flood, Prometheus Exporter, Admin REST API, Cloudflare WAF, Container Auto-Discovery, Cluster Profiles, and Notifications). Operators inspecting the firewall state do not get full visibility into which protections and background services are enabled or disabled.

## What Changes

- Modify `display_status` in `src/main.rs` to categorize and display all 25 configured security subsystems, engines, and services in clean, structured visual sections:
  - **Core Engine & Kernel**: Firewall Engine state, Testing Mode, SYN Flood defense, Connection limits, Port Flood defense.
  - **Threat Defense & Reputation**: LFD, Portscan Detection, Threat Intelligence feeds & AbuseIPDB auto-report, GeoIP blocking, DynDNS tracking.
  - **Host & Process Integrity**: Real-Time Process Monitor (cn_proc), Process Watchdog (PT), Directory Exploit Watcher (Dirwatch).
  - **Mesh, Access & Microservices**: Cluster Mesh sync, Dynamic Port Knocking, Container Auto-Discovery, Embedded Messenger server.
  - **Management, APIs & Telemetry**: Admin REST API, Prometheus Metrics, Cloudflare Edge WAF, Notifications (webhooks/scripts), Plugin IPC sockets.
- Maintain full backward compatibility with non-interactive scripts and human operators.

## Capabilities

### Modified Capabilities
- `cli/commands`: Expand requirements and scenarios for `fwbull status` to mandate comprehensive display of all active/inactive security modules and service endpoints.

## Impact

- `src/main.rs`: Refactor `display_status` helper function.
- CLI user experience: Richer, complete diagnostic status view when running `fwbull status`.
