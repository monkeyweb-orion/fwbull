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

# Create local mock threat intelligence feed
echo "172.28.0.235/32 ; Test Malicious Threat Feed Subnet" > /var/www/html/threat_feed.txt

# Ensure runtime directory exists
mkdir -p /run/fwbull /etc/fwbull/plugins

echo "[*] Server container initialized with SSH and Nginx."
echo "[*] Starting fwbull daemon and fwbull-api gateway..."

# Start fwbull-api gateway in background if available
if [[ -f /usr/local/sbin/fwbull-api ]]; then
    echo "[*] Launching fwbull-api standalone service..."
    /usr/local/sbin/fwbull-api -c /etc/fwbull/fwbull.toml &
fi

# Start fwbull daemon
if [[ -f /usr/local/sbin/fwbull ]]; then
    exec /usr/local/sbin/fwbull -c /etc/fwbull/fwbull.toml daemon
else
    echo "[-] /usr/local/sbin/fwbull not found, keeping container alive."
    exec tail -f /dev/null
fi

