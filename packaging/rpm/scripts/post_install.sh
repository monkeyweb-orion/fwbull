# $1: 1 = fresh install, 2+ = upgrade
install -d -m 0700 /etc/fwbull /etc/fwbull/conf.d /var/lib/fwbull /var/log/fwbull
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi
if [ "$1" -eq 1 ]; then
    cat <<'MSG'

  fwbull installed but NOT enabled.
  1. Review /etc/fwbull/fwbull.toml (tcp_in must include your SSH port)
  2. Start it:  systemctl enable --now fwbull
     (testing_mode = true rolls the rules back after 5 minutes)

MSG
fi
