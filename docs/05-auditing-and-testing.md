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

## 🚀 Running the Automated Test Suite

Prerequisites: `docker` and `docker compose` installed.

```bash
# Run the entire test suite from the root of the repo
bash tests/docker-lab/run_tests.sh
```

### Validated Automated Test Scenarios

#### Scenario 1: Inbound Port Filtering
- Validates that traffic from `fwbull-client` to permitted port 80 (HTTP) succeeds with `HTTP 200`.
- Validates that traffic to blocked port 8080 is instantly dropped by `nftables`.

#### Scenario 2: Socket & Process Audit
- Executes `fwbull audit` inside the server container to ensure listening sockets and PIDs are correctly matched with firewall policies.

#### Scenario 3: LFD Brute-Force SSH Auto-Ban
- Simulates rapid invalid SSH logins from `172.28.0.100` (`sshpass`).
- Verifies that LFD detects the failed attempts in `/var/log/auth.log`.
- Verifies that `fwbull` dynamically adds `172.28.0.100` to the kernel `temp_deny` set.
- Validates that subsequent requests to previously working ports (such as port 80) are now blocked.

#### Scenario 4: Resource & Memory Benchmark
- Measures runtime memory RSS and CPU utilization during active load.
- Confirms runtime footprint is consistently `< 15 MB RSS RAM`.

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
