## 1. Docker Lab Environment & Tooling

- [x] 1.1 Update `tests/docker-lab/Dockerfile.client` to install `nmap`, `scapy`, `hping3`, and `python3`.
- [x] 1.2 Update `tests/docker-lab/Dockerfile.server` to install `stress-ng` and monitoring tools.

## 2. Chaos Test Suite Implementation

- [x] 2.1 Create `tests/docker-lab/chaos_test.sh` framework with execution banners, assertion helpers, and RSS/kernel memory metrics.
- [x] 2.2 Implement Benchmark 1: 1,000,000 IP entries nftables set saturation and rapid churn.
- [x] 2.3 Implement Benchmark 2: Multi-vector stealth port scan matrix (NULL, FIN, XMAS, ACK) and evasion detection.
- [x] 2.4 Implement Benchmark 3: ReDoS attack injection, oversized (100KB+) log lines, and log rotation races.
- [x] 2.5 Implement Benchmark 4: Process crash (`kill -9`) fail-safe resilience and automatic state reconciliation.
- [x] 2.6 Implement Benchmark 5: Testing Mode anti-lockout rollback validation under 100% CPU stress.
- [x] 2.7 Implement Benchmark 6: Webhook alert queue backpressure under 10,000-event burst.
- [x] 2.8 Set executable permissions on `tests/docker-lab/chaos_test.sh`.

## 3. Unit & Fuzzing Tests

- [x] 3.1 Add property-based and edge-case unit tests in Rust for TOML config parsing, IPC messages, and LFD regex patterns.

## 4. Documentation & Verification

- [x] 4.1 Update `docs/05-auditing-and-testing.md` to document the Chaos Test Lab suite, scenarios, and benchmark thresholds.
- [x] 4.2 Update `README.md` with the new Chaos testing command.
- [x] 4.3 Validate OpenSpec change artifacts with `openspec validate chaos-and-stress-testing-suite --strict`.
