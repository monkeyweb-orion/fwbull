#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$SCRIPT_DIR"

echo "=========================================================="
echo "    fwbull Multi-Distribution Packaging Verification      "
echo "=========================================================="

DISTRO="${1:-all}"

build_and_test() {
    local target="$1"
    local dockerfile="$2"
    local tag="fwbull-test-$target"

    echo ""
    echo "=========================================================="
    echo " [*] Building & testing on $target (using $dockerfile)..."
    echo "=========================================================="

    docker build -t "$tag" -f "$dockerfile" .
    echo "[+] Running verification container for $target..."
    docker run --rm "$tag"
    echo "[✓] SUCCESS: $target verification passed!"
}

if [[ "$DISTRO" == "all" || "$DISTRO" == "deb" || "$DISTRO" == "debian" ]]; then
    build_and_test "debian" "tests/docker-lab/packaging/Dockerfile.deb"
fi

if [[ "$DISTRO" == "all" || "$DISTRO" == "rpm" || "$DISTRO" == "fedora" ]]; then
    build_and_test "fedora-rpm" "tests/docker-lab/packaging/Dockerfile.rpm"
fi

if [[ "$DISTRO" == "all" || "$DISTRO" == "arch" ]]; then
    build_and_test "archlinux" "tests/docker-lab/packaging/Dockerfile.arch"
fi

echo ""
echo "=========================================================="
echo " [✓] ALL PACKAGE & PATH VERIFICATION TESTS PASSED! 🚀     "
echo "=========================================================="
