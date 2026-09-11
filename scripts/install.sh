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
if [[ -f "$SCRIPT_DIR/Cargo.toml" ]]; then
    echo "[*] Compiling optimized release binary..."
    cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"
    BIN_SRC="$SCRIPT_DIR/target/release/fwbull"
else
    BIN_SRC="./fwbull"
fi

# 4. Install Binary
echo "[*] Installing binary to /usr/local/sbin/fwbull..."
install -m 0755 "$BIN_SRC" /usr/local/sbin/fwbull

# 5. Setup Configuration Directory
echo "[*] Setting up /etc/fwbull/..."
mkdir -p /etc/fwbull
if [[ ! -f /etc/fwbull/fwbull.toml ]]; then
    if [[ -f "$SCRIPT_DIR/fwbull.toml" ]]; then
        cp "$SCRIPT_DIR/fwbull.toml" /etc/fwbull/fwbull.toml
        echo "[+] Created default config at /etc/fwbull/fwbull.toml"
    fi
fi

# 6. Install Systemd Service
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
