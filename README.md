# 🐂 fwbull

**fwbull** is an ultra-fast, high-performance host-based Linux firewall written in **Rust**, inspired by CSF (ConfigServer Security & Firewall). It leverages native Linux **`nftables`** for atomic rule updates, constant-time $O(1)$ set lookups, dynamic port auditing, and asynchronous log monitoring (LFD) — engineered with an obsessive focus on minimal resource footprint (<15MB RSS RAM) for low-cost VPS and cloud servers.

---

## ✨ Features

- **⚡ Native `nftables` Engine**: Blazing fast atomic ruleset reloads with zero reliance on legacy `iptables`.
- **🛡️ Login Failure Daemon (LFD)**: Asynchronous auth log watcher (`/var/log/auth.log`, journald) with regex matching for SSH, Dovecot, Postfix, and Web exploit probes.
- **🔍 Port & Process Audit (`fwbull audit`)**: Real-time inspection of Linux sockets (`/proc/net/*`) mapped against active firewall rules, detecting open but exposed services or unused open ports.
- **🚫 Port Scan & DoS Protection**: Detects stealth scans on closed ports, SYN flood mitigation, per-IP connection limits, and ICMP rate limiting.
- **⏱️ Native Dynamic Timeouts**: Leverages nftables native set timeouts for temporary bans with zero daemon overhead.
- **🪶 Ultra-Low Footprint**: Consistently runs under **15 MB RSS** memory and near-zero idle CPU.

---

## 🚀 Quick Start

### Build from Source

Requirements: Linux Kernel with `nftables` enabled, Rust toolchain (1.75+).

```bash
# Clone the repository
git clone https://github.com/your-org/fwbull.git
cd fwbull

# Build optimized release binary
cargo build --release

# The binary will be available at target/release/fwbull
```

### Installation

```bash
sudo bash scripts/install.sh
```

### Uninstallation

```bash
# Standard uninstallation (preserves /etc/fwbull configuration)
sudo bash scripts/uninstall.sh

# Complete uninstallation including configs and data
sudo bash scripts/uninstall.sh --purge
```

---

## 📚 Documentation

Detailed documentation is available in the [`docs/`](docs/) directory:

- 🌐 [**Linux & Platform Compatibility Matrix**](docs/compatibility.md) — Certified Linux distributions (Ubuntu, Debian, RHEL, Rocky, Alpine, AL2023), kernel requirements (4.18+ / 5.4+), hypervisor, and cloud support.
- 🛠️ [**01. Installation & Setup**](docs/01-installation.md) — System prerequisites, kernel requirements, compilation, systemd service setup, and uninstallation.
- 💻 [**02. CLI Reference**](docs/02-cli-reference.md) — All subcommands (`start`, `stop`, `restart`, `status`, `list`, `audit`, `dry-run`, `daemon`) and quick IP management flags (`-d`, `-a`, `-t`, `-r`, `-s`).
- ⚙️ [**03. Configuration & Parameterization**](docs/03-configuration.md) — Complete parameter guide for `fwbull.toml`, data types, defaults, and production profiles.
- 📦 [**Production Configuration Profiles**](examples/profiles/) — Battle-tested profiles for Web Hosting/LEMP, Hardened Databases, Kubernetes/Docker, VoIP/Asterisk, VPNs, Bastions, Game Servers, DNS, Dedicated Mail Servers, and Node.js/Microservices VPS.
- 🛡️ [**04. LFD & Security Mechanisms**](docs/04-lfd-and-security.md) — Login Failure Daemon, regex signatures, sliding windows, kernel timeouts, permanent ban escalation, and DoS mitigations.
- 🔍 [**05. Auditing & Test Lab**](docs/05-auditing-and-testing.md) — Socket inspection (`fwbull audit`) and running the isolated Docker Test Lab.
- 🏛️ [**Firewall Ecosystem Reference**](docs/references/firewall-ecosystem.md) — Global firewall landscape (NGFW, open source, CSF, Linux packet filters) and the architectural positioning of `fwbull`.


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

# Run in background daemon mode (LFD watcher + Portscan detector)
sudo fwbull daemon
```

---

## 📊 Observability & Metrics

`fwbull` provides first-class monitoring out of the box:

- **🖥️ Dedicated Terminal Monitor (`sudo fwbulltop`)**: Live interactive terminal dashboard displaying packet throughput sparklines, active temporary/permanent bans with GeoIP, top attacked ports, and daemon resource footprint (CPU%, RSS, Uptime) — isolated in a separate lightweight binary.
- **📈 Grafana Dashboard**: Pre-configured JSON dashboard located at [`dashboards/grafana-fwbull.json`](dashboards/grafana-fwbull.json) ready to import into Grafana, visualizing Prometheus metrics exported by the daemon (`/metrics`).

---


## 🧪 Docker Test Lab

`fwbull` comes with an isolated end-to-end Docker test lab (`tests/docker-lab`) simulating a real server and an external attacker in a dedicated virtual network.

### Running Automated Test Lab

```bash
# 1. Functional Compliance Test Suite
bash tests/docker-lab/run_tests.sh

# 2. High-Throughput Stress Test Suite
bash tests/docker-lab/stress_test.sh

# 3. Extreme Adversarial Chaos Suite (1M IPs, ReDoS, Stealth Scans, kill -9)
bash tests/docker-lab/chaos_test.sh
```

### Validated Scenarios:
1. **Port Filtering & Stealth Scans**: Verifies access control, NULL/FIN/XMAS stealth packet drops, and port scanning mitigation.
2. **Port Audit Inspection**: Runs `fwbull audit` inside the container checking live listening sockets vs firewall rules.
3. **LFD Brute Force & ReDoS Defense**: Validates dynamic IP banning, resistance to catastrophic regex backtracking, and 100KB toxic log handling.
4. **Kernel Set Saturation (1M IPs)**: Confirms sub-millisecond lookup times and Netlink buffer stability with 1,000,000 active entries in `nftables`.
5. **Crash Recovery & Lockout Failsafe**: Validates that kernel filtering survives daemon `kill -9` crashes and safety rollback timers fire under 100% CPU load.
6. **Memory & CPU Benchmark**: Measures runtime resource footprint under continuous adversarial load.

---

## 📄 Configuration

Configuration is located at `/etc/fwbull/fwbull.toml`:

```toml
[general]
testing_mode = false
log_dropped_packets = true
log_prefix = "fwbull-drop: "

[ports]
tcp_in = [22, 80, 443]
tcp_out = [22, 53, 80, 443]
udp_in = [53]
udp_out = [53, 123]
icmp_in = true
icmp_out = true

[lfd]
enabled = true
log_path = "/var/log/auth.log"
max_failures = 5
failure_window_secs = 300
temp_ban_secs = 3600
perm_block_enabled = true
perm_failure_threshold = 3
```

---

## 📜 License

GPL-3.0 / MIT
