# $1: 0 = package being removed, 1+ = upgrade
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now fwbull-report-daily.timer fwbull-report-weekly.timer \
        fwbull-report-monthly.timer fwbull-report-semiannual.timer \
        fwbull-report-annual.timer fwbull-api.service fwbull.service >/dev/null 2>&1 || :
fi
