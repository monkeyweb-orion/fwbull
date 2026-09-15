## 1. Dependencies & Binary Setup

- [x] 1.1 Add `ratatui` and `crossterm` as optional dependencies to `Cargo.toml` under `tui` feature.
- [x] 1.2 Define standalone `fwbulltop` binary entrypoint in `Cargo.toml` and create `src/bin/fwbulltop.rs`.

## 2. Terminal UI Engine Implementation

- [x] 2.1 Create `src/cli/tui.rs` with `TuiState` struct, history ring buffers, and snapshot collector for nftables sets, throughput, and daemon procfs metrics.
- [x] 2.2 Implement TUI layout rendering: header status, packet rate sparklines/gauges, active ban table, and targeted port hotspots.
- [x] 2.3 Implement terminal raw mode setup, event polling loop (`q`, `Esc`, `r`), and clean terminal restoration on exit and panic.
- [x] 2.4 Update `scripts/install.sh`, `scripts/uninstall.sh`, and packaging definitions to install `fwbulltop`.

## 3. Grafana Dashboard & Documentation

- [x] 3.1 Verify and finalize `dashboards/grafana-fwbull.json` Prometheus metrics dashboard.
- [x] 3.2 Update `docs/02-cli-reference.md` and `README.md` documenting `fwbulltop` dedicated binary and Grafana import steps.

## 4. Verification & Validation

- [x] 4.1 Verify project compilation and test suite execution with `cargo test` and `cargo check --no-default-features`.
- [x] 4.2 Validate OpenSpec change with `openspec validate observability-tui-and-dashboard --strict`.


