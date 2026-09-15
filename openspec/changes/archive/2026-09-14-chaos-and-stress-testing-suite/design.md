## Context

See `proposal.md` for motivation. Currently, `tests/docker-lab/stress_test.sh` tests moderate log ingestion (10k lines) and single SYN floods. To test the absolute breaking limits of the firewall daemon and kernel packet filter, we design an extended Chaos and Extreme Stress suite with specialized attack generators and fault injectors.

## Goals / Non-Goals

**Goals:**
- Provide `tests/docker-lab/chaos_test.sh` covering:
  - 1,000,000 IP entries nftables set saturation and rapid churn.
  - Multi-vector stealth port scans (NULL, FIN, XMAS, ACK, SYN fragmentation).
  - ReDoS (catastrophic backtracking) and oversized (100KB+) log line injection.
  - Process termination (`kill -9`) fail-safe resilience and state reconciliation.
  - Testing mode rollback validation under artificial 100% CPU load (`stress-ng`).
  - Webhook alert queue backpressure under 10k burst.
- Expand `Dockerfile.client` to include network scanning and manipulation tools (`nmap`, `scapy`, `hping3`).
- Add Rust unit fuzzing tests for resilient TOML and regex parsing.
- Update `docs/05-auditing-and-testing.md` and `README.md`.

**Non-Goals:**
- Hardware-level ASICs / DPDK kernel bypass benchmarking (fwbull targets standard Linux kernel nftables).
- Multi-terabit distributed DDoS botnets across hundreds of external hosts (testing is contained in high-performance local Docker networks).

## Decisions

1. **Dedicated Chaos Script vs Megascript**:
   - *Decision*: Create a dedicated `tests/docker-lab/chaos_test.sh` alongside `stress_test.sh` and `run_tests.sh`.
   - *Rationale*: Allows developers and CI pipelines to run fast functional tests (`run_tests.sh`, ~30s), standard stress tests (`stress_test.sh`, ~60s), or heavy chaos engineering (`chaos_test.sh`, ~2-3min) independently without bloating regular PR checks.
   - *Alternatives*: Merging all tests into a single massive script (would slow down fast feedback loops).

2. **Scapy & Python Scripting for Malformed Protocol Packets**:
   - *Decision*: Use Python 3 + `scapy` / raw sockets in `fwbull-client` container to generate complex TCP flag anomalies and ReDoS log lines.
   - *Rationale*: Provides flexible programmatic generation of arbitrary packet headers and catastrophic backtracking payloads without external C dependencies.

3. **In-Kernel Set Saturation with Streamed Batch Ingestion**:
   - *Decision*: In `chaos_test.sh`, generate 1M IPs in batched nftables syntax files (`nft -f`) and measure kernel loading time and memory (`/proc/meminfo` Slab).
   - *Rationale*: Verifies that `nftables` sets scale efficiently to millions of entries without Netlink message buffer exhaustion (`ENOBUFS`).

## Risks / Trade-offs

- **[Risk: Docker container running out of memory during 1M IP test]** → Mitigation: Set appropriate container memory limits in `docker-compose.yml` or stream set entries in batches of 100k.
- **[Risk: ReDoS hanging the test execution indefinitely]** → Mitigation: Wrap regex execution in worker timeout guarantees and verify in the test that ingestion returns within a finite deadline.
