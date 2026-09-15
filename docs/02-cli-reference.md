# 💻 CLI Reference Guide

`fwbull` provides an intuitive command-line interface with support for modern subcommands as well as quick, CSF-compatible shorthand flags for instant IP management.

---

## 📌 Global Syntax

```bash
fwbull [OPTIONS] [COMMAND]
```

### Global Options

| Option | Shorthand | Description |
| :--- | :--- | :--- |
| `--config <FILE>` | `-c` | Specify custom path to configuration file (default: `/etc/fwbull/fwbull.toml` or `./fwbull.toml`). |
| `--status` | `-s` | Display firewall status summary. |
| `--help` | `-h` | Print help information. |
| `--version` | `-V` | Print version information. |

---

## ⚡ Quick IP Management Flags (CSF Style)

Quick flags provide immediate, atomic manipulation of `nftables` sets without needing to manually edit list files or restart the daemon.

### 1. Permanent Deny (`-d`, `--deny`)
Adds an IPv4 or IPv6 address/CIDR to the permanent deny set and appends it to the `deny_file` if configured.

```bash
# Syntax: fwbull -d <IP/CIDR> [COMMENT]
sudo fwbull -d 198.51.100.42
sudo fwbull -d 203.0.113.0/24 "Malicious subnet brute force"
```

### 2. Permanent Allow (`-a`, `--allow`)
Adds an IPv4 or IPv6 address/CIDR to the allow set (bypassing port restrictions and LFD) and appends it to the `allow_file` if configured.

```bash
# Syntax: fwbull -a <IP/CIDR> [COMMENT]
sudo fwbull -a 192.0.2.50
sudo fwbull -a 10.0.0.0/8 "Internal management network"
```

### 3. Temporary Deny (`-t`, `--temp-deny`)
Places an IP in the temporary deny set with a native kernel timer. The ban expires automatically in `nftables` after the specified duration.

```bash
# Syntax: fwbull -t <IP> <SECONDS> [COMMENT]
sudo fwbull -t 198.51.100.77 3600 "1-hour temporary ban for abuse"
sudo fwbull -t 198.51.100.99 86400 "24-hour ban"
```

### 4. Remove / Unban IP (`-r`, `--remove`)
Removes an IP address from all active sets (`allow`, `deny`, and `temp_deny`) and updates associated list files.

```bash
# Syntax: fwbull -r <IP>
sudo fwbull -r 198.51.100.42
```

---

## 🛠️ Subcommands

### `fwbull start`
Loads and applies the `nftables` ruleset from the configuration.

```bash
sudo fwbull start
```

#### Options:
- `--force`: Force disable `testing_mode` even if `testing_mode = true` is configured in `fwbull.toml`.

```bash
# Start firewall rules in permanent enforcement (bypassing testing mode)
sudo fwbull start --force
```

---

### `fwbull stop`
Flushes and deletes the entire dedicated `fwbull` nftables table (`inet fwbull`), restoring standard host networking without fwbull packet filtering.

```bash
sudo fwbull stop
```

---

### `fwbull restart`
Atomically re-evaluates the configuration file and reloads the ruleset and sets.

```bash
sudo fwbull restart
```

---

### `fwbull status`
Displays the current operational state of the firewall, testing mode status, table existence, and statistics for allow/deny/temporary sets.

```bash
sudo fwbull status
```

**Example Output:**
```
============================================================
              fwbull Firewall Status Summary               
============================================================
Table:                inet fwbull (Active)
Testing Mode:         Disabled (Permanent enforcement)
IPv6 Filtering:       Enabled
Active Rules:         24 rules loaded

IP Sets:
  - Allow Set:        2 entries
  - Deny Set:         14 entries
  - Temp Deny Set:    3 active bans
============================================================
```

---

### `fwbull list`
Inspects and prints all active entries currently loaded in `allow_ips`, `deny_ips`, and `temp_deny` sets, including remaining timeout durations for temporary bans.

```bash
sudo fwbull list
```

**Example Output:**
```
[+] Allowed IPs / Subnets:
    - 192.0.2.50 (comment: Admin Office)
    - 10.0.0.0/8

[-] Permanently Denied IPs / Subnets:
    - 198.51.100.42 (comment: Malicious scanner)
    - 203.0.113.0/24

[⏱️] Temporary Bans:
    - 198.51.100.77 (expires in: 1842s, comment: LFD SSH brute force)
    - 198.51.100.99 (expires in: 84120s, comment: Portscan detected)
```

---

### `fwbull audit` (alias: `check-ports`)
Inspects `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6` to detect all active listening sockets and process bindings, cross-referencing them against firewall rules to highlight unprotected services or unused open ports.

```bash
sudo fwbull audit
```

**Example Output:**
```
============================================================
           fwbull Listening Port & Process Audit           
============================================================
Proto  Port   Bind Address     PID / Program      Firewall Status
------------------------------------------------------------
TCP    22     0.0.0.0:22       842/sshd           [ALLOWED] In tcp_in
TCP    80     0.0.0.0:80       1105/nginx         [ALLOWED] In tcp_in
TCP    3306   127.0.0.1:3306   912/mysqld         [LOCAL ONLY] Safe (Loopback)
TCP    8080   0.0.0.0:8080     2410/node          [BLOCKED] Exposed but not in tcp_in!
UDP    53     0.0.0.0:53       602/named          [ALLOWED] In udp_in
============================================================
```

---

### `fwbull dry-run`
Generates and displays the exact `nftables` ruleset syntax that would be compiled from `fwbull.toml`, without applying any changes to the kernel.

```bash
sudo fwbull dry-run
```

---

### `fwbull daemon`
Runs the long-running background service. This manages:
- Tailing `/var/log/auth.log` or `/var/log/secure` for failed login attempts (LFD).
- Portscan detection and automatic ban issuance.
- Rollback timer management when testing mode is active.

```bash
sudo fwbull daemon
```
*(Typically managed via systemd: `sudo systemctl start fwbull`).*

---

### `fwbull completions <SHELL>`
Generates autocompletion scripts for the specified shell (`bash`, `zsh`, `fish`, `powershell`, `elvish`).

```bash
# Bash
sudo fwbull completions bash > /usr/share/bash-completion/completions/fwbull

# Zsh
fwbull completions zsh > /usr/share/zsh/site-functions/_fwbull

# Fish
fwbull completions fish > /usr/share/fish/vendor_completions.d/fwbull.fish
```

---

### `fwbull import-csf <CSF_CONF_PATH>`
Parses and migrates an existing ConfigServer Security & Firewall (`csf.conf`) configuration into a modern `fwbull.toml` file. Automatically parses open ports (`TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT`), LFD thresholds (`LF_TRIGGER`, `LF_TRIGGER_PERM`), SYN flood protection, and migrates `csf.deny` / `csf.allow` lists with comments preserved.

```bash
# Preview migration report and generated TOML without saving
sudo fwbull import-csf /etc/csf/csf.conf --dry-run

# Perform full migration and write to default /etc/fwbull/fwbull.toml
sudo fwbull import-csf /etc/csf/csf.conf

# Migrate and save to a custom output path
sudo fwbull import-csf /etc/csf/csf.conf -o ./my-fwbull.toml
```

---

## 🖥️ Dedicated Terminal Monitor: `fwbulltop`

`fwbulltop` is a dedicated, real-time interactive Terminal User Interface (TUI) monitor built with `ratatui`. Kept as a separate binary to ensure `fwbull` remains ultralight, `fwbulltop` displays real-time packet throughput sparklines, active temporary/permanent bans with GeoIP, targeted port histograms, and daemon process health metrics (CPU%, RSS memory, uptime).

```bash
sudo fwbulltop
# Optionally specify custom config file:
sudo fwbulltop -c /path/to/fwbull.toml
```

### Keyboard Shortcuts:
- `q` or `Esc`: Gracefully exit the TUI dashboard and restore terminal.
- `r`: Force immediate refresh of metrics and nftables sets.
- `Ctrl+C`: Exit.

---

