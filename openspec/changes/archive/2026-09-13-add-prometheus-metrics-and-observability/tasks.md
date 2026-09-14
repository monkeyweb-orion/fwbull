## 1. Metrics Configuration & Structs

- [x] 1.1 Add `MetricsConfig` struct to `src/config/mod.rs` with `enabled`, `bind_addr`, and `path` defaults
- [x] 1.2 Add `metrics` section to default `FwConfig` and `fwbull.toml` template

## 2. Metrics Registry & Exporter

- [x] 2.1 Implement `MetricsRegistry` in `src/metrics/registry.rs` with atomic counters and Prometheus format serialization
- [x] 2.2 Wire `MetricsRegistry` to listen on `EventBus` for `SecurityEvent`, `ProcessAlert`, and `ClusterSync`
- [x] 2.3 Implement lightweight async HTTP `MetricsServer` in `src/metrics/server.rs` responding to `GET /metrics`
- [x] 2.4 Export `src/metrics/mod.rs` and update `src/lib.rs`

## 3. Daemon Integration

- [x] 3.1 Initialize `MetricsRegistry` and spawn `MetricsServer` in daemon mode in `src/main.rs`
- [x] 3.2 Periodically update live set counters (`temp_deny`, `deny`, `allow`) and process memory/uptime

## 4. Grafana Dashboard & Documentation

- [x] 4.1 Create Grafana dashboard JSON template in `dashboards/grafana-fwbull.json`
- [x] 4.2 Document `[metrics]` section in `docs/03-configuration.md` and update `man/fwbull.toml.5`

## 5. Testing & Verification

- [x] 5.1 Add unit tests for Prometheus text format rendering and counter increments
- [x] 5.2 Add unit tests for HTTP GET request handling on `MetricsServer`
- [x] 5.3 Run `cargo test` to ensure full test suite passes with zero regressions
