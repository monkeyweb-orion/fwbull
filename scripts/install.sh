#!/usr/bin/env bash
set -euo pipefail

echo "========================================="
echo "       Installing fwbull Firewall        "
echo "========================================="

# 1. Check Root
if [[ $EUID -ne 0 ]]; then
   echo "[-] Error: This script must be run as root." >&2
   exit 1
fi

# 2. Check nftables installed
if ! command -v nft &> /dev/null; then
    echo "[-] Warning: 'nft' command not found. Please install nftables (e.g. apt install nftables / dnf install nftables)"
fi

# 3. Build release binary if in source tree
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_SRC="$SCRIPT_DIR/target/release/fwbull"
TOP_BIN_SRC="$SCRIPT_DIR/target/release/fwbulltop"
API_BIN_SRC="$SCRIPT_DIR/target/release/fwbull-api"
REPORT_BIN_SRC="$SCRIPT_DIR/target/release/fwbull-report"

if [[ -f "$BIN_SRC" ]]; then
    echo "[*] Using existing pre-built release binary at $BIN_SRC..."
elif [[ -f "$SCRIPT_DIR/Cargo.toml" ]]; then
    echo "[*] Compiling optimized release binary..."
    if [[ -n "${SUDO_USER:-}" ]] && command -v sudo &>/dev/null; then
        sudo -u "$SUDO_USER" cargo build --release --features tui --manifest-path "$SCRIPT_DIR/Cargo.toml"
    elif command -v cargo &>/dev/null; then
        cargo build --release --features tui --manifest-path "$SCRIPT_DIR/Cargo.toml"
    else
        echo "[-] Error: cargo not found in PATH." >&2
        exit 1
    fi
elif [[ -f "$SCRIPT_DIR/fwbull" ]]; then
    BIN_SRC="$SCRIPT_DIR/fwbull"
    TOP_BIN_SRC="$SCRIPT_DIR/fwbulltop"
    API_BIN_SRC="$SCRIPT_DIR/fwbull-api"
    REPORT_BIN_SRC="$SCRIPT_DIR/fwbull-report"
else
    echo "[-] Error: no binary or source tree found." >&2
    exit 1
fi

# 4. Install Binaries to /usr/sbin and symlink in /usr/local/sbin
echo "[*] Installing binary to /usr/sbin/fwbull..."
mkdir -p /usr/sbin /usr/local/sbin
install -m 0755 "$BIN_SRC" /usr/sbin/fwbull
ln -sf /usr/sbin/fwbull /usr/local/sbin/fwbull

if [[ -f "$TOP_BIN_SRC" ]]; then
    echo "[*] Installing monitor to /usr/sbin/fwbulltop..."
    install -m 0755 "$TOP_BIN_SRC" /usr/sbin/fwbulltop
    ln -sf /usr/sbin/fwbulltop /usr/local/sbin/fwbulltop
fi

if [[ -f "$API_BIN_SRC" ]]; then
    echo "[*] Installing REST API gateway to /usr/sbin/fwbull-api..."
    install -m 0755 "$API_BIN_SRC" /usr/sbin/fwbull-api
    ln -sf /usr/sbin/fwbull-api /usr/local/sbin/fwbull-api
fi

if [[ -f "$REPORT_BIN_SRC" ]]; then
    echo "[*] Installing report tool to /usr/sbin/fwbull-report..."
    install -m 0755 "$REPORT_BIN_SRC" /usr/sbin/fwbull-report
    ln -sf /usr/sbin/fwbull-report /usr/local/sbin/fwbull-report
fi

# 5. Setup Configuration and Data Directories
echo "[*] Setting up /etc/fwbull/, /etc/fwbull/conf.d/, /var/lib/fwbull/ and /var/log/fwbull/..."
mkdir -p /etc/fwbull /etc/fwbull/conf.d /var/lib/fwbull /var/log/fwbull
chmod 700 /etc/fwbull /etc/fwbull/conf.d /var/lib/fwbull /var/log/fwbull 2>/dev/null || true

if [[ ! -f /etc/fwbull/fwbull.toml ]]; then
    if [[ -f "$SCRIPT_DIR/fwbull.toml" ]]; then
        cp "$SCRIPT_DIR/fwbull.toml" /etc/fwbull/fwbull.toml
        chmod 600 /etc/fwbull/fwbull.toml 2>/dev/null || true
        echo "[+] Created default config at /etc/fwbull/fwbull.toml"
    fi
fi

# 6. Install Shell Completions
echo "[*] Installing shell autocompletions..."
if [[ -d /usr/share/bash-completion/completions ]]; then
    /usr/sbin/fwbull completions bash > /usr/share/bash-completion/completions/fwbull 2>/dev/null || true
    echo "[+] Bash completions installed."
fi

if [[ -d /usr/share/zsh/site-functions ]]; then
    /usr/sbin/fwbull completions zsh > /usr/share/zsh/site-functions/_fwbull 2>/dev/null || true
    echo "[+] Zsh completions installed."
elif [[ -d /usr/local/share/zsh/site-functions ]]; then
    /usr/sbin/fwbull completions zsh > /usr/local/share/zsh/site-functions/_fwbull 2>/dev/null || true
    echo "[+] Zsh completions installed."
fi

if [[ -d /usr/share/fish/vendor_completions.d ]]; then
    /usr/sbin/fwbull completions fish > /usr/share/fish/vendor_completions.d/fwbull.fish 2>/dev/null || true
    echo "[+] Fish completions installed."
fi

# 7. Install Man Pages
echo "[*] Installing man pages..."
mkdir -p /usr/share/man/man8 /usr/share/man/man5
if [[ -f "$SCRIPT_DIR/man/fwbull.8" ]]; then
    install -m 0644 "$SCRIPT_DIR/man/fwbull.8" /usr/share/man/man8/fwbull.8
fi
if [[ -f "$SCRIPT_DIR/man/fwbull-report.8" ]]; then
    install -m 0644 "$SCRIPT_DIR/man/fwbull-report.8" /usr/share/man/man8/fwbull-report.8
fi
if [[ -f "$SCRIPT_DIR/man/fwbull.toml.5" ]]; then
    install -m 0644 "$SCRIPT_DIR/man/fwbull.toml.5" /usr/share/man/man5/fwbull.toml.5
fi
if command -v mandb &>/dev/null; then
    mandb -q 2>/dev/null || true
fi
echo "[+] Man pages installed."

# 8. Install and Enable Systemd Service
if [[ -d /etc/systemd/system ]]; then
    echo "[*] Installing systemd service..."
    cp "$SCRIPT_DIR/systemd/fwbull.service" /etc/systemd/system/fwbull.service
    if [[ -f "$SCRIPT_DIR/systemd/fwbull-api.service" ]]; then
        cp "$SCRIPT_DIR/systemd/fwbull-api.service" /etc/systemd/system/fwbull-api.service
    fi
    if [[ -f "$SCRIPT_DIR/systemd/fwbull-report@.service" ]]; then
        cp "$SCRIPT_DIR/systemd/fwbull-report@.service" /etc/systemd/system/fwbull-report@.service
    fi
    for timer in "$SCRIPT_DIR"/systemd/fwbull-report-*.timer; do
        if [[ -f "$timer" ]]; then
            cp "$timer" /etc/systemd/system/
        fi
    done
    if command -v systemctl &>/dev/null; then
        if [[ -d /run/systemd/system ]]; then
            systemctl daemon-reload
            echo "[*] Enabling and starting fwbull.service..."
            systemctl enable --now fwbull.service || true
            echo "[+] fwbull.service enabled and active."
        else
            echo "[+] fwbull.service installed."
            echo "[+] Enable and start with: systemctl enable --now fwbull"
        fi
    fi
fi

echo "========================================="
echo "   fwbull installation completed! 🚀    "
echo "========================================="
