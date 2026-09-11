#!/usr/bin/env bash
set -e

# Disable imklog in Docker
sed -i '/imklog/s/^/#/' /etc/rsyslog.conf 2>/dev/null || true

# Ensure log directory and auth.log exists
mkdir -p /var/log
touch /var/log/auth.log
chmod 640 /var/log/auth.log

# Start rsyslog daemon
rsyslogd

# Start SSH daemon
service ssh start

# Start Nginx
service nginx start

echo "[*] Server container initialized with SSH and Nginx."
echo "[*] Starting fwbull daemon..."

# Start fwbull daemon
if [[ -f /usr/local/sbin/fwbull ]]; then
    exec /usr/local/sbin/fwbull daemon
else
    echo "[-] /usr/local/sbin/fwbull not found, keeping container alive."
    exec tail -f /dev/null
fi

