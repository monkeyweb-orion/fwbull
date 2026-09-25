#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

echo "========================================="
echo "       Building fwbull Packages          "
echo "========================================="

# 1. Build release binaries
echo "[*] Building release binaries (fwbull, fwbulltop, fwbull-api)..."
cargo build --release --features tui
echo "[+] Release binaries built successfully in target/release/"

# 2. Generate completions
echo "[*] Generating shell completions..."
mkdir -p target/completions
target/release/fwbull completions bash > target/completions/fwbull.bash
target/release/fwbull completions zsh > target/completions/_fwbull
target/release/fwbull completions fish > target/completions/fwbull.fish
echo "[+] Completions generated in target/completions/"

DEB_BUILT=0
RPM_BUILT=0

# 3. Check cargo-deb if available
if command -v cargo-deb &>/dev/null; then
    echo "[*] Building Debian package with cargo-deb..."
    cargo deb --no-build
    DEB_BUILT=1
    echo "[+] Debian package generated in target/debian/"
else
    echo "[-] cargo-deb not found. To build .deb packages, install with: cargo install cargo-deb"
fi

# 4. Check cargo-generate-rpm if available
if command -v cargo-generate-rpm &>/dev/null; then
    echo "[*] Building RPM package with cargo-generate-rpm..."
    cargo generate-rpm
    RPM_BUILT=1
    echo "[+] RPM package generated in target/generate-rpm/"
else
    echo "[-] cargo-generate-rpm not found. To build .rpm packages, install with: cargo install cargo-generate-rpm"
fi

echo ""
echo "========================================="
echo "       Packaging Summary                 "
echo "========================================="
if [ "$DEB_BUILT" -eq 1 ]; then
    echo "  [DEB] target/debian/*.deb"
fi
if [ "$RPM_BUILT" -eq 1 ]; then
    echo "  [RPM] target/generate-rpm/*.rpm"
fi
if [ "$DEB_BUILT" -eq 0 ] && [ "$RPM_BUILT" -eq 0 ]; then
    echo "  [!] No package builder found (cargo-deb / cargo-generate-rpm)."
    echo "      Install them via 'cargo install cargo-deb cargo-generate-rpm' and re-run."
fi
echo "========================================="
echo "       Packaging finished! 🚀            "
echo "========================================="
