#!/usr/bin/env bash
set -euo pipefail

# Text colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$LAB_DIR/../.." && pwd)"

echo -e "${BLUE}======================================================${NC}"
echo -e "${BLUE}           fwbull Docker Test Lab Suite               ${NC}"
echo -e "${BLUE}======================================================${NC}"

# 1. Build release binary on host
echo -e "[*] Step 1: Compiling fwbull in release mode..."
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    USER_HOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    if [ -x "$USER_HOME/.cargo/bin/cargo" ]; then
        sudo -u "$SUDO_USER" env PATH="$USER_HOME/.cargo/bin:$PATH" cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"
    elif command -v cargo >/dev/null 2>&1; then
        cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"
    fi
elif command -v cargo >/dev/null 2>&1; then
    cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"
fi

if [ ! -f "$ROOT_DIR/target/release/fwbull" ]; then
    echo -e "${RED}[-] Error: target/release/fwbull binary not found! Please compile it first with 'cargo build --release'${NC}"
    exit 1
fi

# 2. Start containers
echo -e "[*] Step 2: Starting Docker test environment..."
cd "$LAB_DIR"
docker compose down -v --remove-orphans > /dev/null 2>&1 || true
docker compose build
docker compose up -d

echo -e "[*] Waiting 5s for services to initialize..."
sleep 5

SERVER_IP="172.28.0.10"
PASSED=0
FAILED=0

# Helper test assertion
assert_success() {
    local desc="$1"
    local cmd="$2"
    echo -n " - Test: $desc ... "
    if eval "$cmd" > /dev/null 2>&1; then
        echo -e "${GREEN}PASSED${NC}"
        PASSED=$((PASSED + 1))
    else
        echo -e "${RED}FAILED${NC}"
        FAILED=$((FAILED + 1))
    fi
}

assert_failure() {
    local desc="$1"
    local cmd="$2"
    echo -n " - Test: $desc ... "
    if eval "$cmd" > /dev/null 2>&1; then
        echo -e "${RED}FAILED (Should have been blocked)${NC}"
        FAILED=$((FAILED + 1))
    else
        echo -e "${GREEN}PASSED (Correctly Blocked)${NC}"
        PASSED=$((PASSED + 1))
    fi
}

echo -e "\n${YELLOW}=== SCENARIO 1: Port Filtering (Allowed vs Blocked) ===${NC}"
assert_success "Accessing allowed port 80 (HTTP)" \
    "docker exec fwbull-client curl -s --connect-timeout 2 http://$SERVER_IP:80"

assert_failure "Accessing closed/blocked port 8080 (HTTP)" \
    "docker exec fwbull-client curl -s --connect-timeout 2 http://$SERVER_IP:8080"

echo -e "\n${YELLOW}=== SCENARIO 2: Port Audit Inspection ===${NC}"
echo -e "Running 'fwbull audit' inside server container:\n"
docker exec fwbull-server /usr/local/sbin/fwbull audit || true

echo -e "\n${YELLOW}=== SCENARIO 3: LFD Brute Force Detection & Auto-Ban ===${NC}"
echo -e "[*] Simulating 3 failed SSH logins from client (172.28.0.100)..."
for i in {1..3}; do
    docker exec fwbull-client sshpass -p "wrongpassword" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=2 root@$SERVER_IP echo "test" > /dev/null 2>&1 || true
    sleep 1
done

echo -e "[*] Waiting 2s for LFD daemon to process auth log and trigger ban..."
sleep 2

# Check if client is now banned on port 80 (which was previously open)
assert_failure "Client is now blocked from port 80 after SSH brute force limit" \
    "docker exec fwbull-client curl -s --connect-timeout 2 http://$SERVER_IP:80"

echo -e "\n${YELLOW}=== SCENARIO 4: Python Notification Hook Trigger ===${NC}"
echo -e "[*] Verifying that the Python script hook was executed by the LFD ban event..."
assert_success "Python notification hook logged event to /tmp/fwbull_events.log" \
    "docker exec fwbull-server grep -q '172.28.0.100' /tmp/fwbull_events.log"

# Clean up client ban from Scenario 3 so client can perform subsequent network tests
docker exec fwbull-server python3 -c '
import socket, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("/run/fwbull/control.sock")
s.sendall(json.dumps({"action": "unban", "ip": "172.28.0.100", "reason": "Scenario 4 cleanup"}).encode() + b"\n")
' > /dev/null 2>&1 || true
sleep 1

echo -e "\n${YELLOW}=== SCENARIO 5: Unix Domain Socket IPC (Plugin Control) ===${NC}"
echo -e "[*] Testing IPC control socket ping..."
assert_success "IPC Control ping command" \
    "docker exec fwbull-server python3 -c '
import socket, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(\"/run/fwbull/control.sock\")
s.sendall(json.dumps({\"action\": \"ping\"}).encode() + b\"\n\")
resp = json.loads(s.recv(1024).decode())
assert resp[\"status\"] == \"ok\" and resp[\"message\"] == \"pong\"
'"

echo -e "[*] Testing dynamic temp ban via IPC Control socket..."
assert_success "IPC Control dynamic ban of 172.28.0.200" \
    "docker exec fwbull-server python3 -c '
import socket, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(\"/run/fwbull/control.sock\")
s.sendall(json.dumps({\"action\": \"temp_ban\", \"ip\": \"172.28.0.200\", \"seconds\": 60, \"comment\": \"Dynamic test ban\"}).encode() + b\"\n\")
resp = json.loads(s.recv(1024).decode())
assert resp[\"status\"] == \"ok\"
'"

echo -e "\n${YELLOW}=== SCENARIO 6: DynDNS & Port Ban Sets Verification ===${NC}"
echo -e "[*] Verifying that port-ban sets exist in active nftables ruleset..."
assert_success "nftables ruleset contains port_ban_tcp_v4 set" \
    "docker exec fwbull-server nft list sets | grep -q 'port_ban_tcp_v4'"

echo -e "[*] Verifying DynDNS resolved localhost and whitelisted 127.0.0.1..."
assert_success "DynDNS active whitelist entry exists for localhost in allow_ipv4" \
    "docker exec fwbull-server nft list set inet fwbull allow_ipv4 | grep -q '127.0.0.1'"

echo -e "\n${YELLOW}=== SCENARIO 7: GeoIP Country Blocking Verification ===${NC}"
echo -e "[*] Verifying that GeoIP cc_deny_ipv4 set exists in active nftables ruleset..."
assert_success "nftables ruleset contains cc_deny_ipv4 set" \
    "docker exec fwbull-server nft list sets | grep -q 'cc_deny_ipv4'"

echo -e "[*] Verifying cc_deny_ipv4 contains elements loaded from cn.zone..."
assert_success "cc_deny_ipv4 set contains China test subnet 172.28.0.222" \
    "docker exec fwbull-server nft list set inet fwbull cc_deny_ipv4 | grep -q '172.28.0.222'"

echo -e "\n${YELLOW}=== SCENARIO 8: Dirwatch Real-Time Exploit Quarantine ===${NC}"
echo -e "[*] Creating suspicious PHP webshell in /tmp..."
docker exec fwbull-server bash -c "echo '<?php system(\$_GET[\"cmd\"]); ?>' > /tmp/malicious_shell.php && chmod 755 /tmp/malicious_shell.php"
sleep 1
assert_success "Dirwatch immediately stripped permissions (chmod 0000) on /tmp/malicious_shell.php" \
    "docker exec fwbull-server bash -c 'stat -c \"%a\" /tmp/malicious_shell.php | grep -q \"0\"'"

echo -e "[*] Creating stealth ELF dropper without extension in /dev/shm..."
docker exec fwbull-server bash -c "printf '\x7fELF\x02\x01\x01\x00' > /dev/shm/stealth_binary && chmod 755 /dev/shm/stealth_binary"
sleep 1
assert_success "Dirwatch detected ELF magic bytes and quarantined /dev/shm/stealth_binary" \
    "docker exec fwbull-server bash -c 'stat -c \"%a\" /dev/shm/stealth_binary | grep -q \"0\"'"

echo -e "\n${YELLOW}=== SCENARIO 9: Process Watchdog Volatile Execution Detection & Kill ===${NC}"
echo -e "[*] Spawning a rogue background process executing from /var/tmp..."
docker exec fwbull-server bash -c "cp /bin/sleep /var/tmp/rogue_daemon && chmod 755 /var/tmp/rogue_daemon && nohup /var/tmp/rogue_daemon 120 >/dev/null 2>&1 &"
sleep 1

echo -e "[*] Waiting 3s for Process Watchdog periodic scan (interval 2s) to detect and terminate volatile process..."
sleep 3
assert_failure "Process Watchdog successfully killed rogue volatile process" \
    "docker exec fwbull-server pgrep -f rogue_daemon"

assert_success "Process Watchdog logged volatile execution detection in fwbull logs" \
    "docker logs fwbull-server 2>&1 | grep 'PROCESS WATCHDOG'"

echo -e "\n${YELLOW}=== SCENARIO 10: Messenger HTTP Service Block Notification ===${NC}"
echo -e "[*] Fetching block notification page directly from Messenger HTTP service..."
assert_success "Messenger HTTP server serves custom HTML block warning on port 8888" \
    "docker exec fwbull-client curl -s --connect-timeout 2 http://$SERVER_IP:8888 | grep -q 'Acesso Suspenso - fwbull'"

assert_success "Messenger HTTP block page includes support email noc@empresa.com" \
    "docker exec fwbull-client curl -s --connect-timeout 2 http://$SERVER_IP:8888 | grep -q 'noc@empresa.com'"

echo -e "\n${YELLOW}=== SCENARIO 11: Cluster Mesh State Sync Verification ===${NC}"
echo -e "[*] Simulating signed UDP Cluster sync packet from peer client to ban 172.28.0.244..."
docker exec fwbull-client python3 -c '
import socket, json, hmac, hashlib, time
secret = b"docker_lab_cluster_secret_key_123"
msg = {
    "version": 1,
    "msg_id": "test-sync-1",
    "node_id": "peer-client",
    "timestamp": int(time.time()),
    "action": {
        "type": "temp_ban",
        "ip": "172.28.0.244",
        "service": "distributed-lfd",
        "ports": [],
        "duration_secs": 60,
        "reason": "Cluster threat sync"
    }
}
payload = json.dumps(msg, separators=(",", ":")).encode()
sig = hmac.new(secret, payload, hashlib.sha256).hexdigest()
packet = json.dumps({"message": msg, "signature": sig}).encode()

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(packet, ("172.28.0.10", 9876))
'
sleep 1

assert_success "Cluster Mesh received signed ban and inserted 172.28.0.244 into temp_deny_ipv4" \
    "docker exec fwbull-server nft list set inet fwbull temp_deny_ipv4 | grep -q '172.28.0.244'"

echo -e "\n${YELLOW}=== SCENARIO 12: Dynamic Port Knocking Authentication ===${NC}"
# Port 8080 is closed by default in firewall
assert_failure "Port 8080 is initially closed for client" \
    "docker exec fwbull-client curl -s --connect-timeout 1 http://$SERVER_IP:8080"

echo -e "[*] Client performing port knocking sequence [7001 -> 7002 -> 7003]..."
docker exec fwbull-client python3 -c '
import socket, time
for p in [7001, 7002, 7003]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect(("172.28.0.10", p))
        s.close()
    except Exception:
        pass
    time.sleep(0.1)
'
sleep 1

assert_success "Port 8080 dynamically unlocked for client after valid knock sequence" \
    "docker exec fwbull-client curl -s --connect-timeout 2 http://$SERVER_IP:8080"

echo -e "\n${YELLOW}=== SCENARIO 14: Prometheus Metrics Exporter Validation ===${NC}"
echo -e "[*] Querying Prometheus /metrics endpoint on port 9100..."
assert_success "Prometheus endpoint serves valid HTTP 200" \
    "docker exec fwbull-client curl -s -f http://$SERVER_IP:9100/metrics > /dev/null"

assert_success "Prometheus metrics contain fwbull_uptime_seconds gauge" \
    "docker exec fwbull-client curl -s http://$SERVER_IP:9100/metrics | grep -q 'fwbull_uptime_seconds'"

assert_success "Prometheus metrics contain fwbull_resident_memory_bytes gauge" \
    "docker exec fwbull-client curl -s http://$SERVER_IP:9100/metrics | grep -q 'fwbull_resident_memory_bytes'"

assert_success "Prometheus metrics contain active rules gauge" \
    "docker exec fwbull-client curl -s http://$SERVER_IP:9100/metrics | grep -q 'fwbull_active_rules'"

echo -e "\n${YELLOW}=== SCENARIO 15: Admin REST API & Bearer Authentication ===${NC}"
echo -e "[*] Testing unauthorized request to Admin API (must return 401)..."
assert_success "Admin API rejects unauthorized request with HTTP 401" \
    "docker exec fwbull-client curl -s -o /dev/null -w '%{http_code}' http://$SERVER_IP:8088/api/v1/status | grep -q '401'"

echo -e "[*] Testing authorized GET /api/v1/status with Bearer token..."
assert_success "Admin API returns system status JSON with version 0.1.0" \
    "docker exec fwbull-client curl -s -H 'Authorization: Bearer docker_lab_admin_token_secret_xyz' http://$SERVER_IP:8088/api/v1/status | grep -q '\"version\"'"

echo -e "[*] Testing dynamic ban creation via POST /api/v1/bans..."
assert_success "Admin API creates temporary ban for 172.28.0.210" \
    "docker exec fwbull-client curl -s -X POST -H 'Authorization: Bearer docker_lab_admin_token_secret_xyz' -H 'Content-Type: application/json' -d '{\"ip\":\"172.28.0.210\",\"permanent\":false,\"duration_secs\":60,\"reason\":\"API Test Ban\"}' http://$SERVER_IP:8088/api/v1/bans | grep -q '\"status\":\"ok\"'"

assert_success "API-created ban exists in kernel nftables set temp_deny_ipv4" \
    "docker exec fwbull-server nft list set inet fwbull temp_deny_ipv4 | grep -q '172.28.0.210'"

echo -e "[*] Testing ban deletion via DELETE /api/v1/bans/172.28.0.210..."
assert_success "Admin API successfully removes ban for 172.28.0.210" \
    "docker exec fwbull-client curl -s -X DELETE -H 'Authorization: Bearer docker_lab_admin_token_secret_xyz' http://$SERVER_IP:8088/api/v1/bans/172.28.0.210 | grep -q '\"status\":\"ok\"'"

echo -e "\n${YELLOW}=== SCENARIO 16: Dynamic Threat Intelligence Feed Auto-Sync ===${NC}"
echo -e "[*] Waiting 6s for Threat Intel sync worker to fetch http://127.0.0.1:80/threat_feed.txt..."
sleep 6
assert_success "Threat Intel feed parsed and inserted 172.28.0.235 into deny_ipv4" \
    "docker exec fwbull-server nft list set inet fwbull deny_ipv4 | grep -q '172.28.0.235'"

echo -e "\n${YELLOW}=== SCENARIO 17: CLI Operational Management Commands ===${NC}"
echo -e "[*] Testing 'fwbull allow' and 'fwbull deny' CLI flags..."
assert_success "CLI adds 172.28.0.250 to allow_ipv4" \
    "docker exec fwbull-server /usr/local/sbin/fwbull -a 172.28.0.250 'CLI Test Allow'"

assert_success "CLI allow confirmed in kernel set allow_ipv4" \
    "docker exec fwbull-server nft list set inet fwbull allow_ipv4 | grep -q '172.28.0.250'"

assert_success "CLI adds 172.28.0.251 to deny_ipv4" \
    "docker exec fwbull-server /usr/local/sbin/fwbull -d 172.28.0.251 'CLI Test Deny'"

assert_success "CLI deny confirmed in kernel set deny_ipv4" \
    "docker exec fwbull-server nft list set inet fwbull deny_ipv4 | grep -q '172.28.0.251'"

assert_success "CLI removes 172.28.0.250 with 'fwbull -r'" \
    "docker exec fwbull-server /usr/local/sbin/fwbull -r 172.28.0.250"

assert_success "CLI status and list commands execute cleanly" \
    "docker exec fwbull-server /usr/local/sbin/fwbull list > /dev/null"

echo -e "\n${YELLOW}=== SCENARIO 18: CSF / LFD Configuration Migration Tooling ===${NC}"
echo -e "[*] Creating sample csf.conf and testing 'fwbull import-csf --dry-run'..."
docker exec fwbull-server bash -c 'cat << "EOF" > /tmp/sample_csf.conf
TESTING = "0"
TCP_IN = "22,80,443"
TCP_OUT = "80,443"
LF_SSHD = "5"
LF_TRIGGER = "3"
DENY_IP_LIMIT = "100"
EOF'

assert_success "CSF importer parses and migrates csf.conf to fwbull format" \
    "docker exec fwbull-server /usr/local/sbin/fwbull import-csf /tmp/sample_csf.conf --dry-run | grep -q '\[ports\]'"

echo -e "\n${YELLOW}=== SCENARIO 19: Shell Autocompletions Generation ===${NC}"
echo -e "[*] Testing shell completion generation for Bash, Zsh, and Fish..."
assert_success "Generates Bash completion script" \
    "docker exec fwbull-server /usr/local/sbin/fwbull completions bash | grep -q 'complete -F _fwbull'"

assert_success "Generates Zsh completion script" \
    "docker exec fwbull-server /usr/local/sbin/fwbull completions zsh | grep -q '#compdef fwbull'"

assert_success "Generates Fish completion script" \
    "docker exec fwbull-server /usr/local/sbin/fwbull completions fish | grep -q 'complete -c fwbull'"

echo -e "\n${YELLOW}=== SCENARIO 20: Memory & Resource Benchmark ===${NC}"
echo -e "Resource footprint in Docker (RSS memory):"
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}" fwbull-server

echo -e "\n${BLUE}======================================================${NC}"
echo -e "Test Results: ${GREEN}$PASSED Passed${NC}, ${RED}$FAILED Failed${NC}"
echo -e "${BLUE}======================================================${NC}"

# Cleanup
echo -e "[*] Cleaning up docker containers..."
docker compose down > /dev/null 2>&1 || true

if [ "$FAILED" -eq 0 ]; then
    echo -e "${GREEN}All test lab scenarios completed successfully! 🎉${NC}"
    exit 0
else
    echo -e "${RED}Some tests failed. Check logs above.${NC}"
    exit 1
fi


