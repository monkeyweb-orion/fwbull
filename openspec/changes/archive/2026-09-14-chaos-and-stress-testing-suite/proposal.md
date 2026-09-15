## Why

Production firewalls must withstand extreme adversarial conditions: multi-gigabit packet storms, malformed protocol headers, massive threat intelligence sets, ReDoS exploits against log watchers, and unexpected process crashes without dropping network protection or locking out administrators. While `fwbull` currently has basic lab tests, it lacks an exhaustive, high-intensity chaos and stress testing framework to systematically push the firewall and kernel subsystem to their breaking points.

## What Changes

- Add an **Extended Chaos & Stress Testing Suite** to `tests/docker-lab/` comprising:
  - **Massive Kernel Set Saturation (1M IPs)**: Injects up to 1,000,000 IP/CIDR entries into `nftables` sets, validating Netlink buffer safety (`ENOBUFS`), kernel memory allocation, and high-frequency concurrent add/expire churn.
  - **L3/L4 Network Attack Storms & Evasion Scenarios**: Dispatches stealth scans (FIN, NULL, XMAS, ACK), UDP amplification floods, ICMP payload storms, and connection saturation attacks to stress `connlimit` and conntrack tables.
  - **LFD Robustness & Parser Fuzzing**: Injects ReDoS attack strings (catastrophic backtracking probes), oversized log lines (100KB+), malformed Unicode/null bytes, and tests concurrent log rotation races.
  - **Chaos Fault Injection & Resilience**: Validates kernel rule persistence across daemon `kill -9` crashes and immediate restarts, verifies testing mode anti-lockout rollback under 100% CPU load, and validates webhook alert queue backpressure under 10,000-event bursts.
- Add `tests/docker-lab/chaos_test.sh` runner and update `tests/docker-lab/Dockerfile.client` and `Dockerfile.server` to include necessary testing utilities (e.g. `nmap`, `scapy`, `hping3`, `stress-ng`, `curl`).
- Add Rust property-based / fuzzing unit tests for config, IPC payload, and log pattern parsing.
- Update `docs/05-auditing-and-testing.md` and `README.md` to document the new chaos test lab commands, scenarios, and pass/fail criteria.

## Capabilities

### Modified Capabilities
- `testing/docker-lab`: Add requirements and test scenarios for 1M IP kernel set saturation, Layer 3/4 evasion attacks, ReDoS/log parser stress, and chaos fault injection (crash recovery, lockout rollback, webhook backpressure).
- `documentation/user-guide`: Update testing guide documentation (`docs/05-auditing-and-testing.md`) to document the chaos testing suite and benchmarks.

## Impact

- Affected files:
  - `tests/docker-lab/chaos_test.sh` (new)
  - `tests/docker-lab/stress_test.sh` (updated)
  - `tests/docker-lab/Dockerfile.client`, `Dockerfile.server`
  - `tests/docker-lab/docker-compose.yml`
  - `tests/` and unit test files
  - `docs/05-auditing-and-testing.md`
  - `README.md`
- Performance/System impact: Provides automated, repeatable stress and chaos benchmarks simulating enterprise and edge cloud attack conditions.
