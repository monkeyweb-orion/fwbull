# $1: 0 = package removed, 1+ = upgrade
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "$1" -ge 1 ]; then
        systemctl try-restart fwbull.service fwbull-api.service >/dev/null 2>&1 || :
    fi
fi
