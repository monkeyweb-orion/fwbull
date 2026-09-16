#!/usr/bin/env bash
set -e

# Configuration
API_URL="${API_URL:-http://127.0.0.1:8088}"
AUTH_TOKEN="${AUTH_TOKEN:-docker_lab_admin_token_secret_xyz}"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

PASSED_TESTS=0
FAILED_TESTS=0

log_info() {
    echo -e "${BLUE}[*]${NC} $1"
}

log_pass() {
    echo -e "${GREEN}[✓ PASS]${NC} $1"
    ((PASSED_TESTS++))
}

log_fail() {
    echo -e "${RED}[✗ FAIL]${NC} $1"
    ((FAILED_TESTS++))
}

echo "=========================================================="
echo "    🧪 fwbull Admin REST API Automated Test Suite        "
echo "=========================================================="
echo "API Endpoint: ${API_URL}"
echo "Auth Token:   ${AUTH_TOKEN:0:8}..."
echo "----------------------------------------------------------"

# Helper for HTTP checks
check_http_code() {
    local desc="$1"
    local expected_code="$2"
    local response_code="$3"
    local body="$4"

    if [[ "$response_code" == "$expected_code" ]]; then
        log_pass "$desc (HTTP $response_code)"
    else
        log_fail "$desc: Expected HTTP $expected_code, got HTTP $response_code. Body: $body"
    fi
}

# Test 1: Unauthenticated request to /api/v1/status
log_info "Test 1: Verifying authentication enforcement without token..."
resp=$(curl -s -w "\n%{http_code}" "${API_URL}/api/v1/status")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "Unauthenticated request rejection" "401" "$code" "$body"

# Test 2: Invalid Bearer token
log_info "Test 2: Verifying rejection of invalid Bearer token..."
resp=$(curl -s -w "\n%{http_code}" -H "Authorization: Bearer invalid_token_xyz" "${API_URL}/api/v1/status")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "Invalid token rejection" "401" "$code" "$body"

# Test 3: Authenticated GET /api/v1/status
log_info "Test 3: Querying system status with valid credentials..."
resp=$(curl -s -w "\n%{http_code}" -H "Authorization: Bearer ${AUTH_TOKEN}" "${API_URL}/api/v1/status")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "Authenticated GET /api/v1/status" "200" "$code" "$body"
if echo "$body" | grep -q "version"; then
    log_pass "Status response contains valid telemetry payload"
else
    log_fail "Status response missing 'version' field. Body: $body"
fi

# Test 4: Create Temporary Ban (POST /api/v1/bans)
log_info "Test 4: Creating temporary IP ban via REST..."
test_ip="172.28.0.215"
ban_payload="{\"ip\":\"${test_ip}\",\"permanent\":false,\"duration_secs\":60,\"reason\":\"API automated test temp ban\"}"
resp=$(curl -s -w "\n%{http_code}" -X POST -H "Authorization: Bearer ${AUTH_TOKEN}" -H "Content-Type: application/json" -d "$ban_payload" "${API_URL}/api/v1/bans")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "POST /api/v1/bans (Temp Ban)" "201" "$code" "$body"

# Test 5: List Bans (GET /api/v1/bans)
log_info "Test 5: Listing active bans to verify added IP..."
resp=$(curl -s -w "\n%{http_code}" -H "Authorization: Bearer ${AUTH_TOKEN}" "${API_URL}/api/v1/bans")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "GET /api/v1/bans" "200" "$code" "$body"
if echo "$body" | grep -q "${test_ip}"; then
    log_pass "Active bans list contains banned IP ${test_ip}"
else
    log_fail "Active bans list does NOT contain ${test_ip}. Body: $body"
fi

# Test 6: Create Permanent Ban (POST /api/v1/bans)
log_info "Test 6: Creating permanent IP ban via REST..."
perm_ip="172.28.0.225"
perm_payload="{\"ip\":\"${perm_ip}\",\"permanent\":true,\"reason\":\"API automated test permanent ban\"}"
resp=$(curl -s -w "\n%{http_code}" -X POST -H "Authorization: Bearer ${AUTH_TOKEN}" -H "Content-Type: application/json" -d "$perm_payload" "${API_URL}/api/v1/bans")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "POST /api/v1/bans (Permanent Ban)" "201" "$code" "$body"

# Test 7: Remove Bans (DELETE /api/v1/bans/{ip})
log_info "Test 7: Removing bans via DELETE endpoint..."
resp=$(curl -s -w "\n%{http_code}" -X DELETE -H "Authorization: Bearer ${AUTH_TOKEN}" "${API_URL}/api/v1/bans/${test_ip}")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "DELETE /api/v1/bans/${test_ip}" "200" "$code" "$body"

resp=$(curl -s -w "\n%{http_code}" -X DELETE -H "Authorization: Bearer ${AUTH_TOKEN}" "${API_URL}/api/v1/bans/${perm_ip}")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "DELETE /api/v1/bans/${perm_ip}" "200" "$code" "$body"

# Test 8: Reload Firewall (POST /api/v1/reload)
log_info "Test 8: Requesting atomic ruleset reload..."
resp=$(curl -s -w "\n%{http_code}" -X POST -H "Authorization: Bearer ${AUTH_TOKEN}" "${API_URL}/api/v1/reload")
body=$(echo "$resp" | head -n -1)
code=$(echo "$resp" | tail -n 1)
check_http_code "POST /api/v1/reload" "200" "$code" "$body"

echo "----------------------------------------------------------"
echo -e "Tests Completed: Passed: ${GREEN}${PASSED_TESTS}${NC} | Failed: ${RED}${FAILED_TESTS}${NC}"
echo "=========================================================="

if [[ $FAILED_TESTS -eq 0 ]]; then
    echo -e "${GREEN}🎉 All Admin REST API tests passed successfully!${NC}"
    exit 0
else
    echo -e "${RED}❌ Some API tests failed.${NC}"
    exit 1
fi
