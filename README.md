# 🐂 fwbull

**fwbull** is an ultra-fast, high-performance host-based Linux firewall written in **Rust**, inspired by CSF (ConfigServer Security & Firewall). It leverages native Linux **`nftables`** for atomic rule updates, constant-time $O(1)$ set lookups, dynamic port auditing, and asynchronous log monitoring (LFD) — engineered with an obsessive focus on minimal resource footprint (<15MB RSS RAM) for low-cost VPS, enterprise cloud servers, and edge gateways.

---

## ✨ Core Features

- **⚡ Native `nftables` Engine**: Blazing fast atomic ruleset transactions with zero reliance on legacy `iptables`.
- **🛡️ Login Failure Daemon (LFD)**: Asynchronous auth log watcher (`/var/log/auth.log`, systemd journald) with regex matching for SSH, Dovecot, Postfix, Nginx/Apache exploit probes, and permanent ban escalation.
- **👁️ Real-Time Process Monitor**: Event-driven Linux Netlink Proc Connector (`cn_proc`) detecting unauthorized executions in volatile paths (`/tmp`, `/dev/shm`, `/var/tmp`, `/run/user`) and deleted running binaries with $<1\text{ms}$ latency, zero polling overhead, and configurable mitigation (`log`, `alert`, `kill`).
- **🛰️ Cluster High Availability (HA)**: P2P HMAC-SHA256 authenticated state mesh synchronization for active/passive dual-gateway failover (keepalived VRRP integration and conntrackd L4 state sync).
- **🛡️ In-Kernel Log Rate Limiting**: Native token-bucket rate limiting (`limit rate X/minute burst Y packets`) preventing log saturation and disk exhaustion during packet floods.
- **🐍 Python Plugins & Extensibility**: Subprocess notification hooks with rich placeholders (`{ip}`, `{service}`, `{reason}`, `{ports}`, `{pid}`, `{name}`, `{exe}`, `{user}`, `{killed}`, `{timestamp}`) and real-time Unix Domain Socket IPC event streaming (`/run/fwbull/events.sock`).
- **🔍 Port & Process Audit (`fwbull audit`)**: Real-time inspection of Linux sockets (`/proc/net/*`) mapped against active firewall rules, detecting open but exposed services or unused open ports.
- **🌐 Automated GeoIP & Threat Intel Sync**: Multi-provider country CIDR synchronization (MaxMind, IP2Location, ipverse) with atomic disk persistence and live ruleset reload.
- **🚫 Port Scan & DoS Protection**: Detects stealth scans on closed ports, SYN flood mitigation, per-IP connection limits, and ICMP rate limiting.
- **⏱️ Native Dynamic Timeouts**: Leverages nftables native set timeouts for temporary bans with zero daemon overhead.
- **🪶 Ultra-Low Footprint**: Consistently runs under **15 MB RSS** memory and near-zero idle CPU.

---

## 🏗️ Architecture & Binaries

The project compiles into three optimized, decoupled binaries:

| Binary | Description |
|---|---|
| **`fwbull`** | Core firewall engine, LFD daemon, CLI management, Cluster Mesh, and CSF Importer. |
| **`fwbulltop`** | Live interactive TUI dashboard (Ratatui/Crossterm) with throughput sparklines and active ban inspector. |
| **`fwbull-api`** | Standalone Admin REST API server with Bearer token authentication for remote management. |

---

## 🚀 Quick Start

### Build from Source

Requirements: Linux Kernel with `nftables` enabled (4.18+ / 5.4+), Rust toolchain (1.75+).

```bash
# Clone the repository
git clone https://github.com/your-org/fwbull.git
cd fwbull

# Build optimized release binaries
cargo build --release

# Binaries available at target/release/ (fwbull, fwbulltop, fwbull-api)
```

### Installation

#### Option 1: Native Packages (.deb / .rpm)

Download from the [releases page](https://github.com/monkeyweb-orion/fwbull/releases) (static binaries, x86_64 and aarch64):

```bash
sudo apt install ./fwbull_0.1.0-1_amd64.deb      # Debian / Ubuntu
sudo dnf install ./fwbull-0.1.0-1.x86_64.rpm     # Fedora / RHEL / Rocky / Alma
sudo zypper install --allow-unsigned-rpm ./fwbull-0.1.0-1.x86_64.rpm   # openSUSE

# The package does not start the firewall. Check tcp_in, then:
sudo systemctl enable --now fwbull
```

Other distros: use the `.tar.gz` (`sudo ./scripts/install.sh`) or `packaging/arch/PKGBUILD`. See [docs/01-installation.md](docs/01-installation.md).

#### Option 2: Script Installer (Source Build)

```bash
sudo bash scripts/install.sh
```

#### Building Packages

```bash
cargo install cargo-deb cargo-generate-rpm
packaging/build_packages.sh                 # .deb, .rpm and .tar.gz in dist/
tests/docker-lab/packaging/test_packages.sh # install-test on Debian, Ubuntu, Fedora, Rocky, openSUSE, Arch
```

### Uninstallation

```bash
# Via package manager
sudo apt remove fwbull       # Debian/Ubuntu (use 'purge' to remove /etc/fwbull)
sudo dnf remove fwbull       # RHEL/Fedora

# Via script uninstaller
sudo bash scripts/uninstall.sh
sudo bash scripts/uninstall.sh --purge   # complete cleanup
```

---

## 📚 Documentation

Detailed documentation is available in the [`docs/`](docs/) directory:

- 🌐 [**Linux & Platform Compatibility Matrix**](docs/compatibility.md) — Certified Linux distributions (Ubuntu, Debian, RHEL, Rocky, Alpine, AL2023), kernel requirements, hypervisor, and cloud support.
- 🛠️ [**01. Installation & Setup**](docs/01-installation.md) — System prerequisites, kernel requirements, compilation, systemd service setup, and uninstallation.
- 💻 [**02. CLI Reference**](docs/02-cli-reference.md) — All subcommands (`start`, `stop`, `restart`, `status`, `list`, `audit`, `cluster`, `geoip`, `dry-run`, `daemon`) and quick IP management flags (`-d`, `-a`, `-t`, `-r`, `-s`).
- ⚙️ [**03. Configuration & Parameterization**](docs/03-configuration.md) — Complete parameter guide for `fwbull.toml`, data types, defaults, rate limits, and production profiles.
- 🛡️ [**04. LFD & Security Mechanisms**](docs/04-lfd-and-security.md) — Login Failure Daemon, regex signatures, sliding windows, kernel timeouts, permanent ban escalation, and DoS mitigations.
- 🔌 [**04. Admin REST API**](docs/04-admin-api.md) — REST endpoints, Bearer token authentication, OpenAPI specifications, and integration patterns.
- 🔍 [**05. Auditing & Test Lab**](docs/05-auditing-and-testing.md) — Socket inspection (`fwbull audit`) and running the isolated Docker Test Lab.
- 🛰️ [**08. High Availability & Gateway Clusters**](docs/08-high-availability-cluster.md) — Redundant active/passive gateways, keepalived VRRP healthchecks, conntrackd L4 state sync, and P2P mesh state replication.
- 🐍 [**09. Python Plugins & Security Extensibility**](docs/09-python-plugins-and-extensibility.md) — Asynchronous subprocess hooks, Rich Embed Discord/Slack notifications, ECS SIEM forwarders, and Unix Domain Socket streaming daemons.
- 🧪 [**QA Test Plan & Verification**](docs/QA_TEST_PLAN.md) — Full test matrices, stress testing, fuzzing, and chaos benchmarks.
- 🏛️ [**Firewall Ecosystem Reference**](docs/references/firewall-ecosystem.md) — Global firewall landscape (NGFW, open source, CSF, Linux packet filters) and architectural positioning.

---

## 📦 Production Configuration Profiles

Battle-tested configuration profiles are provided in [`examples/profiles/`](examples/profiles/):

1. **`01-web-hosting-lamp-lemp.toml`**: Public Web & Mail servers (HTTP/S, SSH, SMTP/IMAP).
2. **`02-database-cluster-hardened.toml`**: Hardened internal databases (PostgreSQL, MySQL, Redis).
3. **`03-kubernetes-docker-container.toml`**: Container host with isolated bridge/overlay networking.
4. **`04-voip-telephony-asterisk.toml`**: SIP/RTP VoIP servers with port flood mitigation.
5. **`05-vpn-gateway-wireguard.toml`**: Secure WireGuard / OpenVPN remote access gateway.
6. **`06-bastion-jump-host-hardened.toml`**: Strict SSH bastion jump hosts with aggressive rate limiting.
7. **`07-game-server-ddos-shield.toml`**: Low-latency gaming servers (UDP flood protection).
8. **`08-dns-authoritative-server.toml`**: High-performance Authoritative DNS servers (BIND, Knot, NSD).
9. **`09-dedicated-mail-server.toml`**: Hardened Mail Transfer Agents (Postfix, Dovecot, Rspamd).
10. **`10-nodejs-microservices-vps.toml`**: Modern Node.js, Go, or Python microservices with reverse proxy.
11. **`11-high-availability-gateway-cluster.toml`**: Dual-node redundant active/passive gateway cluster.
12. **`12-python-security-automation.toml`**: SIEM, Discord/Slack webhooks, and Python IPC daemon automation.
13. **`13-ultra-performance-high-throughput.toml`**: High-traffic edge gateways, reverse proxies, and ultra-low latency setups.

---

## 📖 CLI Usage

```bash
# Start firewall rules (applies rules atomically in nftables)
sudo fwbull start

# Stop firewall and flush all fwbull rules
sudo fwbull stop

# Restart firewall
sudo fwbull restart

# Show current firewall status and set summaries
sudo fwbull status

# List active elements in allow, deny, and temporary ban sets
sudo fwbull list

# Audit listening ports vs firewall configuration
sudo fwbull audit

# Quick permanent ban
sudo fwbull -d 198.51.100.25 "Malicious brute force"

# Quick temporary ban (e.g. 1 hour)
sudo fwbull -t 198.51.100.25 3600 "Temporary probe ban"

# Quick allow IP
sudo fwbull -a 192.0.2.50 "Admin office"

# Remove IP from all sets
sudo fwbull -r 198.51.100.25

# Launch interactive terminal TUI dashboard (dedicated binary)
sudo fwbulltop

# Start Admin REST API server (dedicated binary)
sudo fwbull-api

# Cluster High Availability healthcheck and peer parity verification
sudo fwbull cluster healthcheck --quiet
sudo fwbull cluster verify-parity

# Manual GeoIP database update and status
sudo fwbull geoip update
sudo fwbull geoip status

# Run in background daemon mode (LFD watcher + Portscan detector + IPC server)
sudo fwbull daemon
```

---

## 📊 Observability & Metrics

- **🖥️ Dedicated Terminal Monitor (`sudo fwbulltop`)**: Live interactive terminal dashboard displaying packet throughput sparklines, active temporary/permanent bans with GeoIP, top attacked ports, and daemon resource footprint (CPU%, RSS, Uptime).
- **📈 Grafana Dashboard**: Pre-configured JSON dashboard located at [`dashboards/grafana-fwbull.json`](dashboards/grafana-fwbull.json) ready to import into Grafana, visualizing Prometheus metrics exported by the daemon (`/metrics`).

---

## 🧪 Docker Test Lab & Simulation

`fwbull` includes an isolated end-to-end Docker test lab (`tests/docker-lab`):

```bash
# 1. Functional Compliance Test Suite
bash tests/docker-lab/run_tests.sh

# 2. High-Throughput Stress Test Suite
bash tests/docker-lab/stress_test.sh

# 3. Extreme Adversarial Chaos Suite (1M IPs, ReDoS, Stealth Scans, kill -9)
bash tests/docker-lab/chaos_test.sh

# 4. High Availability Failover & Partition Chaos Suite
bash tests/docker-lab/ha/test_failover.sh
bash tests/docker-lab/ha/chaos_cluster.sh
```

---

## 📜 License & Attribution

Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>

This project is dual-licensed under:
- **MIT License** ([LICENSE.txt](LICENSE.txt))
- **GNU General Public License v3.0 or later (GPL-3.0-or-later)** ([LICENSE.txt](LICENSE.txt))
- **Apache License 2.0**

All Rust source files carry the standardized SPDX identifier `GPL-3.0-or-later OR MIT`. See [LICENSE.txt](LICENSE.txt) for the full license terms.

### 🤖 AI Assistance & Attribution

fwbull was co-developed and engineered by Fernando Rodrigues with generative AI pair programming and architectural assistance provided by Google Gemini (`Gemini AI`).
