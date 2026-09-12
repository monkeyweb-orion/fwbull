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
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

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

echo -e "\n${YELLOW}=== SCENARIO 9: Memory & Resource Benchmark ===${NC}"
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
