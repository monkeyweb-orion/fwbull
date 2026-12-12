#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR MIT
# Checks an installed fwbull package. Run inside the distro container as root.
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }

for b in fwbull fwbulltop fwbull-api fwbull-report; do
    [ -x "/usr/sbin/$b" ] || fail "/usr/sbin/$b missing"
done
[ ! -e /usr/local/sbin/fwbull ] || fail "package must not write to /usr/local"

/usr/sbin/fwbull --version
/usr/sbin/fwbull-report --help >/dev/null

UNITDIR=/usr/lib/systemd/system
for u in fwbull.service fwbull-api.service fwbull-report@.service fwbull-report-daily.timer fwbull-report-annual.timer; do
    [ -f "$UNITDIR/$u" ] || fail "$UNITDIR/$u missing"
done
grep -q "ExecStart=/usr/sbin/fwbull daemon" "$UNITDIR/fwbull.service" || fail "bad ExecStart"

[ -f /etc/fwbull/fwbull.toml ] || fail "config missing"
[ "$(stat -c %a /etc/fwbull/fwbull.toml)" = 600 ] || fail "config must be 0600"
for d in /etc/fwbull/conf.d /var/lib/fwbull /var/log/fwbull; do
    [ -d "$d" ] || fail "$d missing"
done
# Slim/minimal images skip docs on extraction (dpkg path-exclude, dnf nodocs),
# so check the package manifest rather than the filesystem.
if command -v dpkg >/dev/null 2>&1 && dpkg -s fwbull >/dev/null 2>&1; then
    MANIFEST="$(dpkg -L fwbull)"
else
    MANIFEST="$(rpm -ql fwbull)"
fi
for f in man8/fwbull.8 man8/fwbull-report.8 man5/fwbull.toml.5 doc/fwbull/examples/profiles; do
    echo "$MANIFEST" | grep -q "$f" || fail "$f not in package"
done
[ -f /usr/share/bash-completion/completions/fwbull ] || fail "bash completion missing"

# A firewall must not auto-enable on install (lockout risk).
if [ -e /etc/systemd/system/multi-user.target.wants/fwbull.service ]; then
    fail "fwbull.service was enabled by the package"
fi

echo "OK: package layout verified"
