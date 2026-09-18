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

if [[ -f "$BIN_SRC" ]]; then
    echo "[*] Using existing pre-built release binary at $BIN_SRC..."
elif [[ -f "$SCRIPT_DIR/Cargo.toml" ]]; then
    echo "[*] Compiling optimized release binary..."
    if [[ -n "${SUDO_USER:-}" ]] && command -v sudo &>/dev/null; then
        sudo -u "$SUDO_USER" cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"
    elif command -v cargo &>/dev/null; then
        cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"
    else
        echo "[-] Error: cargo not found in PATH." >&2
        exit 1
    fi
elif [[ -f "./fwbull" ]]; then
    BIN_SRC="./fwbull"
    TOP_BIN_SRC="./fwbulltop"
else
    echo "[-] Error: no binary or source tree found." >&2
    exit 1
fi

# 4. Install Binaries
echo "[*] Installing binary to /usr/local/sbin/fwbull..."
install -m 0755 "$BIN_SRC" /usr/local/sbin/fwbull

if [[ -f "$TOP_BIN_SRC" ]]; then
    echo "[*] Installing monitor to /usr/local/sbin/fwbulltop..."
    install -m 0755 "$TOP_BIN_SRC" /usr/local/sbin/fwbulltop
fi

# 5. Setup Configuration Directory
echo "[*] Setting up /etc/fwbull/..."
mkdir -p /etc/fwbull
if [[ ! -f /etc/fwbull/fwbull.toml ]]; then
    if [[ -f "$SCRIPT_DIR/fwbull.toml" ]]; then
        cp "$SCRIPT_DIR/fwbull.toml" /etc/fwbull/fwbull.toml
        echo "[+] Created default config at /etc/fwbull/fwbull.toml"
    fi
fi

# 6. Install Shell Completions
echo "[*] Installing shell autocompletions..."
if [[ -d /usr/share/bash-completion/completions ]]; then
    /usr/local/sbin/fwbull completions bash > /usr/share/bash-completion/completions/fwbull 2>/dev/null || true
    echo "[+] Bash completions installed."
fi

if [[ -d /usr/share/zsh/site-functions ]]; then
    /usr/local/sbin/fwbull completions zsh > /usr/share/zsh/site-functions/_fwbull 2>/dev/null || true
    echo "[+] Zsh completions installed."
elif [[ -d /usr/local/share/zsh/site-functions ]]; then
    /usr/local/sbin/fwbull completions zsh > /usr/local/share/zsh/site-functions/_fwbull 2>/dev/null || true
    echo "[+] Zsh completions installed."
fi

if [[ -d /usr/share/fish/vendor_completions.d ]]; then
    /usr/local/sbin/fwbull completions fish > /usr/share/fish/vendor_completions.d/fwbull.fish 2>/dev/null || true
    echo "[+] Fish completions installed."
fi

# 7. Install Man Pages
echo "[*] Installing man pages..."
mkdir -p /usr/share/man/man8 /usr/share/man/man5
if [[ -f "$SCRIPT_DIR/man/fwbull.8" ]]; then
    install -m 0644 "$SCRIPT_DIR/man/fwbull.8" /usr/share/man/man8/fwbull.8
fi
if [[ -f "$SCRIPT_DIR/man/fwbull.toml.5" ]]; then
    install -m 0644 "$SCRIPT_DIR/man/fwbull.toml.5" /usr/share/man/man5/fwbull.toml.5
fi
if command -v mandb &>/dev/null; then
    mandb -q 2>/dev/null || true
fi
echo "[+] Man pages installed."

# 8. Install Systemd Service
if [[ -d /etc/systemd/system ]]; then
    echo "[*] Installing systemd service..."
    cp "$SCRIPT_DIR/systemd/fwbull.service" /etc/systemd/system/fwbull.service
    systemctl daemon-reload
    echo "[+] fwbull.service installed."
    echo "[+] Enable and start with: systemctl enable --now fwbull"
fi

echo "========================================="
echo "   fwbull installation completed! 🚀    "
echo "========================================="
