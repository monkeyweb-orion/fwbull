## Why

Currently, operators monitor `fwbull` primarily via log tailing (`journalctl -u fwbull`), discrete status calls (`fwbull status`), or raw Prometheus scrapes. To transform the operator experience into a modern, visual, and real-time observability workflow while keeping the core firewall binary ultralight, `fwbull` needs a dedicated interactive terminal dashboard binary (`fwbulltop`) and a pre-packaged, production-ready Grafana dashboard template.

## What Changes

- Add an interactive Terminal User Interface (TUI) via dedicated `fwbulltop` binary:
  - Real-time display of accepted vs dropped packets/second sparkline/charts.
  - Active and recent ban list with GeoIP country codes, ban reason, remaining TTL, and ban category.
  - Top targeted/attacked ports histogram.
  - Live daemon health telemetry (CPU %, memory RSS in MB, uptime, active threads).
  - Interactive keybindings (`q` to exit, `r` to manual refresh).
  - Kept as a separate binary (`src/bin/fwbulltop.rs`) under optional `tui` feature so `fwbull` core remains minimal.
- Include and document the official Grafana dashboard in `dashboards/grafana-fwbull.json` with Prometheus panel definitions for ruleset metrics, LFD ban rates, threat intelligence feeds, portscan detection, and daemon memory consumption.
- Update CLI commands, README, and documentation with user guides for `fwbulltop` and Grafana importing.

## Capabilities

### Modified Capabilities
- `cli/commands`: Add requirement and scenarios for interactive terminal dashboard (`fwbulltop`).
- `documentation/user-guide`: Add documentation requirements for the interactive TUI and Grafana dashboard setup.

## Impact

- Dependencies added: `ratatui` (0.29) and `crossterm` (0.28) as optional dependencies for terminal rendering under `tui` feature.
- Affected code:
  - `Cargo.toml` (defining `fwbulltop` binary and `tui` feature)
  - `src/bin/fwbulltop.rs` (standalone monitor binary)
  - `src/cli/tui.rs` (new TUI rendering module)
  - `dashboards/grafana-fwbull.json`
  - `docs/02-cli-reference.md`, `README.md`

