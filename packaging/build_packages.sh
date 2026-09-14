#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

echo "========================================="
echo "       Building fwbull Packages          "
echo "========================================="

# 1. Build release binary
echo "[*] Building release binary..."
cargo build --release

# 2. Generate completions
echo "[*] Generating shell completions..."
mkdir -p target/completions
target/release/fwbull completions bash > target/completions/fwbull.bash
target/release/fwbull completions zsh > target/completions/_fwbull
target/release/fwbull completions fish > target/completions/fwbull.fish
echo "[+] Completions generated in target/completions/"

# 3. Check cargo-deb if available
if command -v cargo-deb &>/dev/null; then
    echo "[*] Building Debian package with cargo-deb..."
    cargo deb
    echo "[+] Debian package generated in target/debian/"
fi

# 4. Check cargo-generate-rpm if available
if command -v cargo-generate-rpm &>/dev/null; then
    echo "[*] Building RPM package with cargo-generate-rpm..."
    cargo generate-rpm
    echo "[+] RPM package generated in target/generate-rpm/"
fi

echo "========================================="
echo "       Packaging tasks finished! 🚀      "
echo "========================================="
