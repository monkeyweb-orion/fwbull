## Context

See `proposal.md` for motivation. Currently, operators interact with `fwbull` through CLI command outputs or Prometheus metrics. We design an interactive Terminal UI via a dedicated binary (`fwbulltop`) using `ratatui` and `crossterm` that queries kernel nftables sets, procfs metrics, and the daemon IPC socket to deliver real-time operational visibility without adding weight to the core `fwbull` daemon binary.

## Goals / Non-Goals

**Goals:**
- Provide dedicated `fwbulltop` binary using `ratatui` (0.29) and `crossterm` (0.28).
- Display real-time dashboard with:
  - Header: Daemon status badge, PID, RSS RAM, CPU %, uptime.
  - Throughput: Sparkline/rate charts of accepted vs dropped packets/sec.
  - Active Bans: Table of IPs, ban type, GeoIP country code, target ports, reason, and TTL.
  - Attack Hotspots: Top targeted ports bar chart / summary.
  - Interactive navigation: `q`/`Esc` to exit, `r` to trigger instant refresh.
- Safe terminal restoration: Robust raw-mode cleanup and panic hook to prevent corrupting the user's terminal.
- Validate and package `dashboards/grafana-fwbull.json` with Prometheus panels.

**Non-Goals:**
- Web-based GUI hosted on daemon port (Grafana covers web visualization; `fwbulltop` covers terminal sysadmin workflows).
- Remote SSH terminal streaming protocol (runs directly on host or inside management sessions).

## Decisions

1. **Ratatui + Crossterm as TUI Engine**:
   - *Decision*: Use `ratatui` with the `crossterm` backend.
   - *Rationale*: Zero external C/ncurses runtime dependencies, pure Rust, cross-platform terminal compatibility, and lightweight memory footprint.

2. **Dedicated Binary (`fwbulltop`) with Optional Cargo Feature (`tui`)**:
   - *Decision*: Separate the terminal monitor into its own binary `src/bin/fwbulltop.rs` gated by the `tui` feature in `Cargo.toml`.
   - *Rationale*: Keeps `fwbull` core binary ultralight (<10MB RSS and instant compilation) while delivering a rich visual experience in `fwbulltop`.

3. **Dual-Mode Data Gathering (IPC + Direct Kernel Fallback)**:
   - *Decision*: When `fwbull daemon` is running, query `/run/fwbull/control.sock` and procfs; when daemon is stopped or standalone, query `nft` directly.
   - *Rationale*: Allows `fwbulltop` to display firewall statistics even if the background LFD daemon is stopped.

4. **Panic Hook Cleanup**:
   - *Decision*: Install a custom panic hook that executes `crossterm::terminal::disable_raw_mode()` and `crossterm::execute!(stdout(), LeaveAlternateScreen, Show)` before printing panic traces.
   - *Rationale*: Prevents the user's terminal from getting stuck in raw mode with hidden cursor if an unexpected panic occurs.

## Risks / Trade-offs

- **[Risk: High CPU usage from rapid TUI redraw loop]** → Mitigation: Tick rate set to 1.0 second (1000ms) with event polling to ensure near-zero (<0.5%) CPU overhead.
- **[Risk: GeoIP database absent on host]** → Mitigation: Display "-" or local flag fallback without erroring if GeoIP database is unpopulated.

