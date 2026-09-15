# 🔍 Auditing & Docker Test Lab Guide

This document explains how to perform security socket audits using `fwbull audit` and how to run the automated end-to-end Docker Test Lab.

---

## 🔎 1. Process & Port Auditing (`fwbull audit`)

One of the most dangerous security risks on a Linux server is having a sensitive service (e.g. database, debugging port, internal API) bound to all interfaces (`0.0.0.0` or `::`) while believing the firewall has it closed, or conversely, having unnecessary ports exposed in the firewall.

`fwbull audit` (also aliased as `fwbull check-ports`) performs real-time inspection directly from kernel procfs data.

### How it Works:
1. Reads active TCP/UDP sockets from `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6`.
2. Inspects `/proc/[pid]/fd/*` to resolve each listening socket's inode back to its active **Process ID (PID)** and **program name**.
3. Evaluates each listening service against the active firewall configuration (`tcp_in`, `udp_in`).

### Running the Audit:
```bash
sudo fwbull audit
```

### Audit Status Classifications

| Status Badge | Meaning | Action / Risk Assessment |
| :--- | :--- | :--- |
| `[ALLOWED]` | Service is listening and explicitly permitted in `tcp_in` / `udp_in`. | Expected for public services (e.g., SSH on 22, Nginx on 80/443). |
| `[LOCAL ONLY]` | Service is bound strictly to `127.0.0.1` or `::1`. | **Safe**. External network cannot reach it regardless of firewall rules. |
| `[BLOCKED]` | Service is bound to `0.0.0.0` or a public IP, but the port is **NOT** allowed in the firewall. | The firewall drops incoming packets, but it is best practice to bind internal services to `127.0.0.1` in service configuration. |
| `[UNUSED OPEN]` | A port is permitted in `tcp_in` or `udp_in`, but no process is listening on the host. | Consider removing unused open ports from `fwbull.toml` to reduce attack surface. |

---

## 🧪 2. Isolated Docker Test Lab

The repository includes a self-contained, reproducible Docker environment under `tests/docker-lab/` simulating real-world network attacks and firewall enforcement.

### Test Lab Topology

```
                         Virtual Network: 172.28.0.0/24
 ┌───────────────────────────────┐            ┌───────────────────────────────┐
 │        fwbull-client          │            │         fwbull-server         │
 │       (172.28.0.100)          │            │         (172.28.0.10)         │
 ├───────────────────────────────┤            ├───────────────────────────────┤
 │  - curl                       │            │  - fwbull daemon              │
 │  - sshpass (SSH brute-force)  │───────────▶│  - OpenSSH (Port 22)          │
 │  - nmap (Port scanner)        │   Traffic  │  - Nginx (Port 80)            │
 │                               │            │  - Node.js (Port 8080)        │
 └───────────────────────────────┘            └───────────────────────────────┘
```

---

## 🚀 Running the Automated Test Suites

Prerequisites: `docker` and `docker compose` installed.

### 1. Functional Compliance Test Suite (`run_tests.sh`)

Fast functional verification of security features:

```bash
bash tests/docker-lab/run_tests.sh
```

- **Scenario 1: Inbound Port Filtering**: Validates access to allowed ports (HTTP 80) and immediate kernel drop on closed ports (8080).
- **Scenario 2: Socket & Process Audit**: Runs `fwbull audit` inside the server container to ensure listening sockets and PIDs match firewall policy.
- **Scenario 3: LFD Brute-Force Auto-Ban**: Simulates invalid SSH logins and verifies dynamic nftables set updates.
- **Scenario 4: Resource & Memory Benchmark**: Confirms memory RSS is `< 15 MB RSS RAM`.

---

### 2. High-Throughput Stress Test Suite (`stress_test.sh`)

Evaluates performance under high-rate synthetic load:

```bash
bash tests/docker-lab/stress_test.sh
```

- **Stress 1: Log Ingestion Storm**: 10,000 authentication failure lines processed through the LFD sliding window and regex engine.
- **Stress 2: Network Packet Flooding**: 20,000 high-speed TCP SYN packets to verify firewall drop performance while keeping legitimate traffic responsive.
- **Stress 3: Concurrent IPC Mutations**: 500 parallel temp-ban mutations via Unix domain socket.
- **Stress 4: Inotify File Creation Storm**: 1,000 concurrent suspicious files in monitored directories.
- **Stress 5: Cluster Mesh Packet Flood**: 5,000 signed UDP gossip sync packets.
- **Stress 6: Memory Leak & Footprint Check**: Verifies zero unbounded memory growth after stress.

---

### 3. Extreme Adversarial Chaos Suite (`chaos_test.sh`) 💥

Pushes the firewall and Linux kernel packet filtering subsystem to their breaking points:

```bash
bash tests/docker-lab/chaos_test.sh
```

- **Benchmark 1: 1,000,000 IP Kernel Set Saturation**: Ingests up to 1M distinct IP entries into `nftables` sets, measuring loading time, kernel Slab allocation, and validating $O(1)$ constant lookup latency for legitimate traffic.
- **Benchmark 2: Multi-Vector Stealth Port Scan Matrix**: Dispatches Nmap `NULL` (`-sN`), `FIN` (`-sF`), `XMAS` (`-sX`), and `ACK` (`-sA`) scans to test stealth packet filtering and evasion prevention.
- **Benchmark 3: ReDoS & Catastrophic Backtracking Attack**: Injects catastrophic regex backtracking strings, oversized 100KB single lines with toxic null bytes/escape codes, and simulates aggressive log rotation races.
- **Benchmark 4: Process Crash (`kill -9`) & Kernel Rule Fail-Safe**: Abruptly sends `SIGKILL` to the daemon during active traffic to verify that kernel `nftables` rules remain standing and protected, followed by seamless state recovery.
- **Benchmark 5: Anti-Lockout Rollback Under 100% CPU Stress**: Stresses all CPU cores to 100% with `stress-ng` while applying testing mode rules to prove that safety rollback timers fire reliably.
- **Benchmark 6: Webhook Alert Burst Backpressure**: Dispatches 5,000 concurrent ban notifications against an unresponsive endpoint, confirming bounded memory consumption and queue backpressure.

---

## 🛠️ Manual Testing inside Docker Lab

You can also launch the containers interactively for manual testing and experimentation:

```bash
cd tests/docker-lab

# 1. Start containers in background
docker compose up -d

# 2. Access the server container
docker exec -it fwbull-server bash

# Inside server: check status or edit config
fwbull status
nft list table inet fwbull

# 3. Access the client container (attacker)
docker exec -it fwbull-client bash

# Inside client: test connections to server
curl http://172.28.0.10:80
ssh root@172.28.0.10

# 4. Tear down lab when done
docker compose down -v
```
