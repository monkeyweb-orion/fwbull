#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later OR MIT
# Install the packages from dist/ on real distro images and verify them.
# Usage: tests/docker-lab/packaging/test_packages.sh [deb|rpm|tarball|all]
# Run packaging/build_packages.sh first.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

DEB_BASES=(debian:11-slim debian:12-slim ubuntu:22.04 ubuntu:24.04)
RPM_BASES=(fedora:latest rockylinux:8 rockylinux:9 opensuse/leap:15.6)
DIR=tests/docker-lab/packaging
WHAT="${1:-all}"
failed=()

run() {
    local kind="$1" base="$2"
    echo "=== $kind on $base"
    if docker build --no-cache -q --build-arg "BASE=$base" -f "$DIR/Dockerfile.$kind" . >/dev/null; then
        echo "    passed"
    else
        echo "    FAILED (re-run without -q for the log)"; failed+=("$kind@$base")
    fi
}

ls dist/*.deb dist/*.rpm dist/*.tar.gz >/dev/null 2>&1 \
    || { echo "dist/ is empty: run packaging/build_packages.sh" >&2; exit 1; }

[[ $WHAT == all || $WHAT == deb ]] && for b in "${DEB_BASES[@]}"; do run deb "$b"; done
[[ $WHAT == all || $WHAT == rpm ]] && for b in "${RPM_BASES[@]}"; do run rpm "$b"; done
[[ $WHAT == all || $WHAT == tarball ]] && run tarball archlinux:latest

if (( ${#failed[@]} )); then echo "FAILED: ${failed[*]}"; exit 1; fi
echo "All package tests passed."
