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

---

## 📖 CLI Usage

```bash
# Start firewall rules
sudo fwbull start

# Stop firewall and flush rules
sudo fwbull stop

# Restart firewall
sudo fwbull restart

# Show current firewall rules and active bans
sudo fwbull status

# Audit active listening ports vs firewall configuration
sudo fwbull audit

# Ban an IP address manually
sudo fwbull ban 198.51.100.25 -t 3600 -r "Manual test ban"

# Unban an IP address
sudo fwbull unban 198.51.100.25

# Run in background daemon mode (LFD watcher + Portscan detector)
sudo fwbull daemon
```

---

## 🧪 Docker Test Lab

`fwbull` comes with an isolated end-to-end Docker test lab (`tests/docker-lab`) simulating a real server and an external attacker in a dedicated virtual network.

### Running Automated Test Lab

```bash
bash tests/docker-lab/run_tests.sh
```

### Validated Scenarios:
1. **Port Filtering**: Verifies access to allowed ports (e.g. HTTP 80) and blocking of closed ports (e.g. HTTP 8080).
2. **Port Audit Inspection**: Runs `fwbull audit` inside the container checking live listening sockets vs firewall rules.
3. **LFD Brute Force Auto-Ban**: Simulates brute force attacks against OpenSSH and validates automatic dynamic IP banning in `nftables`.
4. **Memory & CPU Benchmark**: Measures runtime resource footprint under load.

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
