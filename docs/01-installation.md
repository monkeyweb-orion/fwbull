# 🛠️ Installation & Setup Guide

This guide covers system prerequisites, compilation from source, automated installation, systemd service management, and uninstallation of **fwbull**.

---

## 📋 System Prerequisites

Before installing `fwbull`, verify that your host system satisfies the requirements. For the complete list of certified distributions, kernel requirements, and virtualization support, see the [**Linux & Platform Compatibility Matrix**](compatibility.md).

1. **Linux Operating System**:
   - Linux Kernel **4.18+** (recommended **5.4+** or **6.x+**) with `nftables` support enabled (`CONFIG_NF_TABLES`).
2. **`nftables` Userland Utility**:
   - The `nft` binary (v0.9.0+) must be installed and accessible on `PATH`.
3. **Rust Toolchain (Build from source)**:
   - Rust **1.75+** with `cargo` and standard C build tools (`gcc`, `clang`, `make`).
4. **Root / Sudo Access**:
   - Managing `nftables` rulesets and packet hooks requires `CAP_NET_ADMIN` or root privileges.

### Installing Dependencies by Distribution

#### Debian / Ubuntu
```bash
sudo apt update
sudo apt install -y nftables build-essential curl pkg-config libssl-dev
```

#### RHEL / Rocky Linux / AlmaLinux / Fedora / Amazon Linux 2023
```bash
sudo dnf install -y nftables gcc gcc-c++ make curl openssl-devel
```

#### Alpine Linux
```bash
sudo apk add nftables build-base curl openssl-dev
```

#### Arch Linux
```bash
sudo pacman -Syu --needed nftables base-devel curl
```

#### Install Rust Toolchain (if not already installed)
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustc --version
```

---

## 🔨 Building from Source

To compile the high-performance release binary:

```bash
# 1. Clone the repository
git clone https://github.com/your-org/fwbull.git
cd fwbull

# 2. Compile optimized release binary
cargo build --release

# 3. The compiled binary will be located at:
#    target/release/fwbull
```

You can test the binary immediately without root or firewall changes using:
```bash
./target/release/fwbull --help
```

---

## 📦 Native Package Installation (.deb / .rpm)

Prebuilt packages are attached to each [GitHub release](https://github.com/monkeyweb-orion/fwbull/releases) for `x86_64` and `aarch64`. The binaries are statically linked (musl), so one package covers every release of a distro family.

| Distribution | Package | Tested on |
| :--- | :--- | :--- |
| Debian, Ubuntu, Mint, Pop!_OS | `fwbull_<ver>-1_amd64.deb` | Debian 11, 12 · Ubuntu 22.04, 24.04 |
| Fedora, RHEL, Rocky, Alma, openSUSE | `fwbull-<ver>-1.x86_64.rpm` | Fedora · Rocky 8, 9 · openSUSE Leap 15.6 |
| Arch (AUR) | `packaging/arch/PKGBUILD` | built from source |
| Any other systemd distro | `fwbull-<ver>-<target>.tar.gz` | Arch Linux |

### Debian / Ubuntu (`.deb`)
```bash
sudo apt install ./fwbull_0.1.0-1_amd64.deb    # pulls in nftables
```

### Fedora / RHEL / Rocky / AlmaLinux (`.rpm`)
```bash
sudo dnf install ./fwbull-0.1.0-1.x86_64.rpm
```

### openSUSE (`.rpm`)
```bash
sudo zypper install --allow-unsigned-rpm ./fwbull-0.1.0-1.x86_64.rpm
```

### Generic tarball
```bash
tar xzf fwbull-0.1.0-x86_64-unknown-linux-musl.tar.gz
cd fwbull-0.1.0-x86_64-unknown-linux-musl && sudo ./scripts/install.sh
```

### After installing a package

The package does **not** enable or start the firewall: starting it with the wrong `tcp_in` could lock you out of SSH. Review the config first:

```bash
sudoedit /etc/fwbull/fwbull.toml        # make sure tcp_in includes your SSH port
sudo systemctl enable --now fwbull      # testing_mode = true rolls back after 5 minutes
```

On upgrade, running services are restarted on the new binary and `/etc/fwbull/fwbull.toml` is kept (`.dpkg-dist` / `.rpmnew` holds the new default). `apt purge fwbull` also removes `/etc/fwbull`, `/var/lib/fwbull` and `/var/log/fwbull`.

### Building Packages Locally
```bash
cargo install cargo-deb cargo-generate-rpm
rustup target add x86_64-unknown-linux-musl

packaging/build_packages.sh                                 # x86_64 → dist/
CARGO=cross packaging/build_packages.sh --target aarch64-unknown-linux-musl

tests/docker-lab/packaging/test_packages.sh                 # install-test on distro images
```

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which builds, install-tests and publishes the packages. The tag must match the version in `Cargo.toml`; `packaging/rpm/fwbull.spec` and `packaging/arch/PKGBUILD` must carry the same version (the build script refuses otherwise).

---

## 🚀 Script Installation (from Source)

To install `fwbull` system-wide via the helper script:

```bash
sudo bash scripts/install.sh
```

### What `install.sh` Does:
1. **Checks Root Privileges**: Ensures execution with administrative rights.
2. **Checks `nftables`**: Verifies that the `nft` CLI tool is present.
3. **Builds Release Binary**: If run within the source repository, runs `cargo build --release`.
4. **Installs Binary**: Copies binary to `/usr/local/sbin/fwbull` with permissions `0755`.
5. **Initializes Configuration**: Creates `/etc/fwbull/` and `/etc/fwbull/conf.d/` and copies default `fwbull.toml` (does not overwrite existing config).
6. **Installs Systemd Service**: Copies `systemd/fwbull.service` to `/etc/systemd/system/fwbull.service` and executes `systemctl daemon-reload`.

---

## ⚙️ Systemd Service Management

`fwbull` runs as a persistent background daemon providing Login Failure Daemon (LFD) monitoring, portscan detection, and testing mode automatic rollback timers.

### Service Commands

```bash
# Enable and start fwbull immediately
sudo systemctl enable --now fwbull

# Check service status
sudo systemctl status fwbull

# Restart fwbull service
sudo systemctl restart fwbull

# Stop fwbull service
sudo systemctl stop fwbull

# Inspect live service logs
sudo journalctl -u fwbull -f
```

### Systemd Unit Structure (`/etc/systemd/system/fwbull.service`)

```ini
[Unit]
Description=fwbull - High-performance Linux Firewall Daemon
Documentation=https://github.com/your-org/fwbull
After=network.target network-online.target systemd-sysctl.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/fwbull daemon
ExecReload=/usr/local/sbin/fwbull restart
ExecStop=/usr/local/sbin/fwbull stop
Restart=on-failure
RestartSec=5s
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

---

## 🔍 Verifying the Installation

After starting `fwbull`, verify that the firewall ruleset and sets are active:

```bash
# Check fwbull status
sudo fwbull status

# List active IPs in allow/deny sets
sudo fwbull list

# Inspect raw nftables ruleset generated by fwbull
sudo nft list table inet fwbull
```

---

## 🗑️ Uninstallation

### Automated Uninstallation (Recommended)

`fwbull` includes an automated uninstallation script (`scripts/uninstall.sh`) that safely stops the service, flushes active firewall rules, deletes systemd units, completions, man pages, and binaries.

```bash
# Standard uninstallation (preserves configuration in /etc/fwbull and data in /var/lib/fwbull)
sudo bash scripts/uninstall.sh

# Complete uninstallation including configuration and data purge
sudo bash scripts/uninstall.sh --purge

# Non-interactive uninstallation for automation/CI
sudo bash scripts/uninstall.sh -y
```

#### What `uninstall.sh` Does:
1. **Verifies Root Privileges**: Ensures execution as root.
2. **Stops & Disables Systemd Service**: Runs `systemctl disable --now fwbull` if installed.
3. **Flushes Firewall Rules**: Deletes `table inet fwbull` to prevent orphaned filter rules.
4. **Removes Service Unit**: Deletes `/etc/systemd/system/fwbull.service` and executes `systemctl daemon-reload`.
5. **Removes Binary**: Deletes `/usr/local/sbin/fwbull`.
6. **Removes Shell Completions**: Cleans up Bash, Zsh, and Fish completions.
7. **Removes Man Pages**: Deletes man pages from `/usr/share/man/` and refreshes `mandb`.
8. **Handles Configuration & Data**: Preserves `/etc/fwbull` and `/var/lib/fwbull` by default (prompting interactively), or removes them completely when `--purge` is passed.

---

### Manual Uninstallation

If removing manually without the script:

```bash
# 1. Stop and disable systemd service
sudo systemctl disable --now fwbull

# 2. Flush firewall rules and remove the nftables table
sudo fwbull stop

# 3. Remove systemd service file
sudo rm -f /etc/systemd/system/fwbull.service
sudo systemctl daemon-reload

# 4. Remove binary, completions, and man pages
sudo rm -f /usr/local/sbin/fwbull
sudo rm -f /usr/share/bash-completion/completions/fwbull
sudo rm -f /usr/share/zsh/site-functions/_fwbull /usr/local/share/zsh/site-functions/_fwbull
sudo rm -f /usr/share/fish/vendor_completions.d/fwbull.fish
sudo rm -f /usr/share/man/man8/fwbull.8 /usr/share/man/man5/fwbull.toml.5
sudo mandb -q 2>/dev/null || true

# 5. (Optional) Remove configuration and data
sudo rm -rf /etc/fwbull /var/lib/fwbull
```
