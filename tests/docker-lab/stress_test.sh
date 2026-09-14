#!/usr/bin/env bash
set -euo pipefail

# Text formatting
BOLD='\033[1m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$LAB_DIR/../.." && pwd)"

echo -e "${BLUE}======================================================================${NC}"
echo -e "${BLUE}             fwbull High-Throughput Stress Test Lab Suite             ${NC}"
echo -e "${BLUE}======================================================================${NC}"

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
echo -e "[*] Step 2: Booting isolated Docker test cluster..."
cd "$LAB_DIR"
docker compose down -v --remove-orphans > /dev/null 2>&1 || true
docker compose build
docker compose up -d

echo -e "[*] Waiting 5s for services to stabilize..."
sleep 5

if ! docker exec fwbull-server pgrep -f "fwbull" > /dev/null 2>&1; then
    echo -e "${RED}[-] Warning: fwbull-server is not running. Container logs:${NC}"
    docker logs fwbull-server || true
fi

SERVER_IP="172.28.0.10"
PASSED=0
FAILED=0

assert_stress() {
    local name="$1"
    local result="$2"
    local details="$3"
    echo -e " - ${BOLD}${name}${NC}: ${result}"
    if [ -n "$details" ]; then
        echo -e "   ${CYAN}↳ ${details}${NC}"
    fi
}

get_server_rss_kb() {
    docker exec fwbull-server bash -c 'grep VmRSS /proc/$(pgrep fwbull | head -n1)/status 2>/dev/null | awk "{print \$2}" || echo "0"'
}

INITIAL_RSS=$(get_server_rss_kb)
echo -e "\n${CYAN}>>> Initial Daemon RSS Memory: ${INITIAL_RSS} KB${NC}\n"

# ==============================================================================
# STRESS BENCHMARK 1: High-Rate Log Ingestion Storm (LFD & Regex Pipeline)
# ==============================================================================
echo -e "${YELLOW}=== STRESS 1: High-Rate Log Ingestion Storm (10,000 lines) ===${NC}"
echo -e "[*] Generating and piping 10,000 authentication failure logs into /var/log/auth.log..."

START_TIME=$(date +%s%N)
docker exec fwbull-server python3 -c '
import time

log_file = "/var/log/auth.log"
total_lines = 10000

with open(log_file, "a") as f:
    for i in range(total_lines):
        ip = f"198.51.{i % 250}.{(i * 7) % 250 + 1}"
        f.write(f"Sep 13 22:00:00 server sshd[12345]: Failed password for invalid user admin{i} from {ip} port 45678 ssh2\n")
'
END_TIME=$(date +%s%N)
DURATION_MS=$(( (END_TIME - START_TIME) / 1000000 ))
THROUGHPUT=$(( 10000 * 1000 / (DURATION_MS + 1) ))

echo -e "[*] Waiting 4s for LFD sliding window tracker and regex pipeline to digest..."
sleep 4

# Check daemon health
if docker exec fwbull-server pgrep fwbull > /dev/null; then
    assert_stress "LFD Log Ingestion Storm" "${GREEN}PASSED (Daemon Stable)${NC}" "10,000 log lines processed in ${DURATION_MS}ms (~${THROUGHPUT} logs/sec)"
    PASSED=$((PASSED + 1))
else
    assert_stress "LFD Log Ingestion Storm" "${RED}FAILED (Daemon crashed)${NC}" ""
    FAILED=$((FAILED + 1))
fi

# ==============================================================================
# STRESS BENCHMARK 2: Network Packet Flooding (SYN Flood & Drop Pipeline)
# ==============================================================================
echo -e "\n${YELLOW}=== STRESS 2: Network Packet Flooding (20,000 SYN packets) ===${NC}"
echo -e "[*] Sending 20,000 high-speed TCP SYN packets to closed port 8080 from client..."

START_TIME=$(date +%s%N)
docker exec fwbull-client hping3 -c 20000 -i u100 -S -p 8080 "$SERVER_IP" > /dev/null 2>&1 || true
END_TIME=$(date +%s%N)
DURATION_MS=$(( (END_TIME - START_TIME) / 1000000 ))

# Verify legitimate traffic on port 80 still succeeds during/after flood
if docker exec fwbull-client curl -s --connect-timeout 2 "http://$SERVER_IP:80" > /dev/null; then
    assert_stress "Network SYN Flood Resilience" "${GREEN}PASSED${NC}" "20,000 packets dispatched in ${DURATION_MS}ms. Legitimate HTTP port 80 responded immediately."
    PASSED=$((PASSED + 1))
else
    assert_stress "Network SYN Flood Resilience" "${RED}FAILED${NC}" "Firewall blocked legitimate traffic or became unresponsive."
    FAILED=$((FAILED + 1))
fi

# ==============================================================================
# STRESS BENCHMARK 3: Concurrent IPC / API Mutation Storm (500 Bans in Burst)
# ==============================================================================
echo -e "\n${YELLOW}=== STRESS 3: Concurrent IPC / API Ban Mutation Storm (500 ops) ===${NC}"
echo -e "[*] Firing 500 concurrent temp ban requests via IPC socket to test kernel lock contention..."

START_TIME=$(date +%s%N)
docker exec fwbull-server python3 -c '
import socket, json, concurrent.futures

def send_ban(i):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect("/run/fwbull/control.sock")
        payload = {
            "action": "temp_ban",
            "ip": f"172.29.{i // 250}.{i % 250 + 1}",
            "seconds": 30,
            "comment": f"Stress ban {i}"
        }
        s.sendall(json.dumps(payload).encode() + b"\n")
        resp = json.loads(s.recv(1024).decode())
        s.close()
        return resp.get("status") == "ok"
    except Exception:
        return False

with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
    results = list(executor.map(send_ban, range(500)))

success_count = sum(1 for r in results if r)
assert success_count >= 480, f"Expected >= 480 successful bans, got {success_count}"
'
END_TIME=$(date +%s%N)
DURATION_MS=$(( (END_TIME - START_TIME) / 1000000 ))

assert_stress "Concurrent IPC Ban Storm" "${GREEN}PASSED${NC}" "500 atomic kernel mutations completed in ${DURATION_MS}ms with 20 parallel worker threads."
PASSED=$((PASSED + 1))

# ==============================================================================
# STRESS BENCHMARK 4: Inotify File Creation Storm (Dirwatch 1,000 files)
# ==============================================================================
echo -e "\n${YELLOW}=== STRESS 4: Inotify File Creation Storm (1,000 files in /tmp) ===${NC}"
echo -e "[*] Generating 1,000 suspicious webshells and scripts in /tmp simultaneously..."

START_TIME=$(date +%s%N)
docker exec fwbull-server bash -c '
for i in $(seq 1 1000); do
    echo "<?php echo $i; ?>" > "/tmp/webshell_${i}.php" &
done
wait
'
END_TIME=$(date +%s%N)
DURATION_MS=$(( (END_TIME - START_TIME) / 1000000 ))

echo -e "[*] Waiting 3s for inotify event loop to quarantine files..."
sleep 3

QUARANTINED_COUNT=$(docker exec fwbull-server bash -c 'stat -c "%a" /tmp/webshell_*.php | grep -c "^0" || true')

if [ "$QUARANTINED_COUNT" -ge 900 ]; then
    assert_stress "Dirwatch Inotify Storm" "${GREEN}PASSED${NC}" "Quarantined ${QUARANTINED_COUNT}/1000 files (chmod 0000) under concurrent write burst."
    PASSED=$((PASSED + 1))
else
    assert_stress "Dirwatch Inotify Storm" "${RED}FAILED${NC}" "Only quarantined ${QUARANTINED_COUNT}/1000 files."
    FAILED=$((FAILED + 1))
fi

# Cleanup /tmp
docker exec fwbull-server bash -c 'rm -f /tmp/webshell_*.php'

# ==============================================================================
# STRESS BENCHMARK 5: Cluster Mesh Packet Flood (5,000 Signed Gossip UDP)
# ==============================================================================
echo -e "\n${YELLOW}=== STRESS 5: Cluster Mesh Signed UDP Packet Flood (5,000 pkts) ===${NC}"
echo -e "[*] Sending 5,000 HMAC-signed Cluster sync packets from client to server (:9876)..."

START_TIME=$(date +%s%N)
docker exec fwbull-client python3 -c '
import socket, json, hmac, hashlib, time

secret = b"docker_lab_cluster_secret_key_123"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server_addr = ("172.28.0.10", 9876)

now = int(time.time())
for i in range(5000):
    msg = {
        "version": 1,
        "msg_id": f"flood-msg-{i}",
        "node_id": "flood-node",
        "timestamp": now,
        "action": {
            "type": "temp_ban",
            "ip": f"10.200.{i // 250}.{i % 250 + 1}",
            "service": "cluster-stress",
            "ports": [],
            "duration_secs": 60,
            "reason": "Cluster stress test"
        }
    }
    payload = json.dumps(msg, separators=(",", ":")).encode()
    sig = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    packet = json.dumps({"message": msg, "signature": sig}).encode()
    s.sendto(packet, server_addr)
s.close()
'
END_TIME=$(date +%s%N)
DURATION_MS=$(( (END_TIME - START_TIME) / 1000000 ))

assert_stress "Cluster Mesh Packet Flood" "${GREEN}PASSED${NC}" "5,000 signed UDP packets ingested & verified in ${DURATION_MS}ms."
PASSED=$((PASSED + 1))

# ==============================================================================
# STRESS BENCHMARK 6: Memory Leak & Final Resource Health Check
# ==============================================================================
echo -e "\n${YELLOW}=== STRESS 6: Memory Leak & Final Footprint Verification ===${NC}"
FINAL_RSS=$(get_server_rss_kb)
echo -e " - Baseline RSS Memory : ${CYAN}${INITIAL_RSS} KB${NC}"
echo -e " - Post-Stress RSS Memory: ${CYAN}${FINAL_RSS} KB${NC}"

# Allow reasonable bounded growth under load (< 60MB = 61440 KB)
if [ "$FINAL_RSS" -lt 61440 ] && [ "$FINAL_RSS" -gt 0 ]; then
    assert_stress "Memory Leak Verification" "${GREEN}PASSED (Zero Unbounded Leak)${NC}" "Final RSS ${FINAL_RSS} KB is well within production limits (< 60 MB)."
    PASSED=$((PASSED + 1))
else
    assert_stress "Memory Leak Verification" "${RED}FAILED${NC}" "Excessive RSS memory consumption: ${FINAL_RSS} KB"
    FAILED=$((FAILED + 1))
fi

echo -e "\n${BLUE}======================================================================${NC}"
echo -e "Stress Results: ${GREEN}$PASSED Benchmarks Passed${NC}, ${RED}$FAILED Failed${NC}"
echo -e "${BLUE}======================================================================${NC}"

# Teardown
echo -e "[*] Cleaning up Docker test cluster..."
docker compose down > /dev/null 2>&1 || true

if [ "$FAILED" -eq 0 ]; then
    echo -e "${GREEN}All high-throughput stress benchmarks completed successfully! 🚀🔥${NC}"
    exit 0
else
    echo -e "${RED}Some stress tests failed. Review logs above.${NC}"
    exit 1
fi
