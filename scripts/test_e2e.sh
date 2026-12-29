#!/usr/bin/env bash
#
# End-to-end live integration test harness (positive + adversarial negative) for simply_dns_list.
#
# All test fixtures strictly use RFC 2606 domains (example.com, example.org, example.net,
# *.example.test, localhost) and loopback / RFC 5737 / RFC 3849 IPs
# (127.0.0.1, ::1, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
export PATH="$HOME/.cargo/bin:$PATH"
cd -- "$PROJECT_ROOT" || exit 1

MASTER_KEY=$(openssl rand -hex 32) || exit 1
MASTER_SECRET=$(openssl rand -hex 32) || exit 1
E2E_ENCRYPTION_KEY=$(openssl rand -hex 32) || exit 1

declare -A SIGNING_SECRETS=()
SIGNING_SECRETS["$MASTER_KEY"]="$MASTER_SECRET"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/simply_dns_list_e2e.XXXXXX")"
DB_PATH="$WORK_DIR/dns_list.db"
SEC_DB_PATH="$WORK_DIR/sec_dns_list.db"
DAEMON_LOG="$WORK_DIR/daemon.log"
SEC_DAEMON_LOG="$WORK_DIR/sec_daemon.log"
MOCK_LOG="$WORK_DIR/mock_upstream.log"
HTTPS_MOCK_LOG="$WORK_DIR/https_mock_upstream.log"
RESP_BODY_FILE="$WORK_DIR/resp_body"
RESP_HDR_FILE="$WORK_DIR/resp_headers"
REQ_BODY_FILE="$WORK_DIR/req_body"

DAEMON_PID=""
SEC_DAEMON_PID=""
MOCK_PID=""
HTTPS_MOCK_PID=""
PASS_COUNT=0
FAIL_COUNT=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
RESET='\033[0m'

ts() { date +"%H:%M:%S.%3N"; }
log() { echo -e "$(ts) ${CYAN}[INFO]${RESET} $*" >&2; }
err() { echo -e "$(ts) ${RED}[ERROR]${RESET} $*" >&2; }
log_section() {
    echo "" >&2
    echo -e "$(ts) ${BOLD}${MAGENTA}=== $* ===${RESET}" >&2
}

stop_pid() {
    local pid="$1"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
}

stop_daemon() {
    stop_pid "$DAEMON_PID"
    DAEMON_PID=""
}

stop_sec_daemon() {
    stop_pid "$SEC_DAEMON_PID"
    SEC_DAEMON_PID=""
}

stop_mocks() {
    stop_pid "$MOCK_PID"
    stop_pid "$HTTPS_MOCK_PID"
    MOCK_PID=""
    HTTPS_MOCK_PID=""
}

cleanup() {
    stop_daemon
    stop_sec_daemon
    stop_mocks
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

hmac_sign() {
    local secret="$1" method="$2" target="$3" timestamp="$4" body="${5:-}"
    printf 'sha256=%s' "$(printf '%s\n%s\n%s\n%s' "$method" "$target" "$timestamp" "$body" \
        | openssl dgst -sha256 -hmac "$secret" \
        | sed 's/^.*= //')"
}

declare -A LAST_SIGNED_AT=()
next_timestamp() {
    local identity="$1"
    local now
    now=$(date -u +%s)
    local previous="${LAST_SIGNED_AT[$identity]:-0}"
    if [ "$now" -le "$previous" ]; then
        now=$((previous + 1))
    fi
    LAST_SIGNED_AT["$identity"]=$now
    SIGNED_TS=$now
}

api_call_url() {
    local base_url="$1" method="$2" path="$3" api_key="${4:-}" data="${5:-}" xff="${6:-}"
    local args=(-s --max-time 15 -D "$RESP_HDR_FILE" -o "$RESP_BODY_FILE" -w "%{http_code}" -X "$method")

    if [ -n "$api_key" ]; then
        next_timestamp "$base_url|$method|$path|$api_key|$data"
        local timestamp="$SIGNED_TS"
        local secret="${SIGNING_SECRETS[$api_key]:-missing_secret}"
        args+=(-H "X-API-Key: $api_key")
        args+=(-H "X-Timestamp: $timestamp")
        args+=(-H "X-Signature-256: $(hmac_sign "$secret" "$method" "$path" "$timestamp" "$data")")
    fi

    [ -n "$xff" ] && args+=(-H "X-Forwarded-For: $xff")
    if [ -n "$data" ]; then
        printf '%s' "$data" > "$REQ_BODY_FILE"
        args+=(-H "Content-Type: application/json" --data-binary "@$REQ_BODY_FILE")
    fi
    local rc=0
    RESP_STATUS=$(curl "${args[@]}" "$base_url$path") || rc=$?
    if [ "$rc" -ne 0 ]; then
        RESP_STATUS="CURL_ERR_$rc"
        RESP_BODY=""
        return 0
    fi
    RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
}

api_call() {
    api_call_url "$BASE_URL" "$@"
}

sec_api_call() {
    api_call_url "$SEC_BASE_URL" "$@"
}

raw_call_url() {
    local base_url="$1" method="$2" path="$3"
    shift 3
    local rc=0
    RESP_STATUS=$(curl -s --max-time 10 -D "$RESP_HDR_FILE" -o "$RESP_BODY_FILE" -w "%{http_code}" -X "$method" "$@" "$base_url$path") || rc=$?
    if [ "$rc" -ne 0 ]; then
        RESP_STATUS="CURL_ERR_$rc"
        RESP_BODY=""
        return 0
    fi
    RESP_BODY=""
    if ! awk 'tolower($1) == "content-type:" && tolower($2) ~ /^application\/gzip/ { seen=1 } END { exit !seen }' "$RESP_HDR_FILE"; then
        RESP_BODY=$(cat "$RESP_BODY_FILE" 2>/dev/null || true)
    fi
}

raw_call() {
    raw_call_url "$BASE_URL" "$@"
}

sec_raw_call() {
    raw_call_url "$SEC_BASE_URL" "$@"
}

record_pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    echo -e "$(ts)   ${GREEN}✓ PASS${RESET} $1" >&2
}

record_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo -e "$(ts)   ${RED}✗ FAIL${RESET} $1" >&2
}

check() {
    local expected="$1" description="$2"
    if [ "$RESP_STATUS" == "$expected" ]; then
        record_pass "$description (status $RESP_STATUS)"
    else
        record_fail "$description (expected $expected, got $RESP_STATUS: $RESP_BODY)"
    fi
}

check_jq() {
    local filter="$1" expected="$2" description="$3"
    local actual
    actual=$(printf '%s' "$RESP_BODY" | jq -r "$filter" 2>/dev/null || echo "JQ_ERR")
    if [ "$actual" == "$expected" ]; then
        record_pass "$description ('$actual')"
    else
        record_fail "$description (expected '$expected', got '$actual')"
    fi
}

check_jq_ge() {
    local filter="$1" min_val="$2" description="$3"
    local actual
    actual=$(printf '%s' "$RESP_BODY" | jq -r "$filter" 2>/dev/null || echo "JQ_ERR")
    if [[ "$actual" =~ ^[0-9]+$ ]] && [ "$actual" -ge "$min_val" ]; then
        record_pass "$description ($actual >= $min_val)"
    else
        record_fail "$description (expected >= $min_val, got '$actual')"
    fi
}

check_contains() {
    local haystack="$1" needle="$2" description="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        record_pass "$description"
    else
        record_fail "$description (missing '$needle')"
    fi
}

check_not_contains() {
    local haystack="$1" needle="$2" description="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        record_pass "$description"
    else
        record_fail "$description (unexpectedly found '$needle')"
    fi
}

check_file_has_line() {
    local expected_line="$1" description="$2"
    if grep -Fxq -- "$expected_line" "$RESP_BODY_FILE"; then
        record_pass "$description"
    else
        record_fail "$description (exact line '$expected_line' not found)"
    fi
}

check_file_lacks_line() {
    local forbidden_line="$1" description="$2"
    if grep -Fxq -- "$forbidden_line" "$RESP_BODY_FILE"; then
        record_fail "$description (unexpectedly found exact line '$forbidden_line')"
    else
        record_pass "$description"
    fi
}

check_file_lacks_substr() {
    local forbidden="$1" description="$2"
    if grep -Fq -- "$forbidden" "$RESP_BODY_FILE"; then
        record_fail "$description (unexpectedly found '$forbidden')"
    else
        record_pass "$description"
    fi
}

check_header_ge() {
    local header_name="$1" min_val="$2" description="$3"
    local val
    val=$(awk -v h="$(printf '%s' "$header_name" | tr '[:upper:]' '[:lower:]'):" \
        'tolower($1) == h { sub(/\r$/, "", $2); print $2; exit }' "$RESP_HDR_FILE")
    if [[ "$val" =~ ^[0-9]+$ ]] && [ "$val" -ge "$min_val" ]; then
        record_pass "$description ($header_name=$val)"
    else
        record_fail "$description (expected $header_name >= $min_val, got '$val')"
    fi
}

check_header_contains() {
    local header_name="$1" expected_sub="$2" description="$3"
    local val
    val=$(awk -v h="$(printf '%s' "$header_name" | tr '[:upper:]' '[:lower:]'):" \
        'tolower($1) == h { $1=""; sub(/^ /, ""); sub(/\r$/, ""); print; exit }' "$RESP_HDR_FILE")
    if [[ "$val" == *"$expected_sub"* ]]; then
        record_pass "$description ($header_name='$val')"
    else
        record_fail "$description (expected $header_name containing '$expected_sub', got '$val')"
    fi
}

check_header_absent() {
    local header_name="$1" description="$2"
    local val
    val=$(awk -v h="$(printf '%s' "$header_name" | tr '[:upper:]' '[:lower:]'):" \
        'tolower($1) == h { $1=""; sub(/^ /, ""); sub(/\r$/, ""); print; exit }' "$RESP_HDR_FILE")
    if [ -z "$val" ]; then
        record_pass "$description ($header_name absent)"
    else
        record_fail "$description (expected $header_name absent, got '$val')"
    fi
}

set_mock_mode() {
    local mode="$1"
    local st
    st=$(curl -s --max-time 5 -o /dev/null -w "%{http_code}" -X POST "$MOCK_URL/_control/mode/$mode" || echo "000")
    if [ "$st" != "200" ]; then
        record_fail "Mock upstream transition to mode '$mode' returned HTTP $st"
        exit 1
    fi
    record_pass "Mock upstream transitioned to mode '$mode'"
}

wait_http_200() {
    local label="$1" url="$2" pid="$3" logfile="$4"
    for _ in $(seq 1 60); do
        if ! kill -0 "$pid" 2>/dev/null; then
            err "$label exited prematurely. Log:"
            cat "$logfile" >&2
            exit 1
        fi
        local code
        code=$(curl -s --max-time 2 -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || true)
        [ "$code" == "200" ] && return 0
        sleep 0.25
    done
    err "$label did not become ready at $url. Log:"
    cat "$logfile" >&2
    exit 1
}

# SCHEDULER_TICK_SECONDS is pinned high on every daemon so the background scheduler never claims a
# group/source mid-check (409) while the harness drives deterministic manual refreshes.
launch_daemon() {
    local encryption_key="$1" log_file="$2"
    DATABASE_URL="sqlite://$DB_PATH?mode=rwc" \
    RUST_LOG=info,simply_dns_list=debug,tower_http=debug \
    SCHEDULER_TICK_SECONDS="86400" \
    BIND_HOST="127.0.0.1" \
    PORT="$DNS_LIST_PORT" \
    INITIAL_MASTER_KEY="$MASTER_KEY" \
    INITIAL_MASTER_SECRET="$MASTER_SECRET" \
    DNS_LIST_ENCRYPTION_KEY="$encryption_key" \
    DNS_LIST_REQUIRE_ENCRYPTION=true \
    TRUSTED_PROXIES="127.0.0.1" \
    EXPORT_DIR="$WORK_DIR/exports" \
    SIMPLY_DNS_PROTECTED_SUFFIXES="protected-stage6s.example.test" \
    ALLOW_PRIVATE_FEED_TARGETS="true" \
    FEED_RATE_LIMIT_MAX_REQUESTS="200" \
    SSL_CERT_FILE="$WORK_DIR/mock_ca.pem" \
    "$PROJECT_ROOT/target/debug/simply_dns_list" >>"$log_file" 2>&1 &
    DAEMON_PID=$!
}

start_daemon() {
    launch_daemon "$E2E_ENCRYPTION_KEY" "$DAEMON_LOG"
    wait_http_200 "simply_dns_list" "$BASE_URL/ready" "$DAEMON_PID" "$DAEMON_LOG"
}

start_sec_daemon() {
    DATABASE_URL="sqlite://$SEC_DB_PATH?mode=rwc" \
    RUST_LOG=info \
    SCHEDULER_TICK_SECONDS="86400" \
    BIND_HOST="127.0.0.1" \
    PORT="$SEC_PORT" \
    INITIAL_MASTER_KEY="$MASTER_KEY" \
    INITIAL_MASTER_SECRET="$MASTER_SECRET" \
    DNS_LIST_ENCRYPTION_KEY="$E2E_ENCRYPTION_KEY" \
    TRUSTED_PROXIES="" \
    ALLOW_PRIVATE_FEED_TARGETS="false" \
    MAX_DECOMPRESSED_BYTES="65536" \
    FEED_RATE_LIMIT_MAX_REQUESTS="4" \
    FEED_RATE_LIMIT_WINDOW_SECONDS="120" \
    SSL_CERT_FILE="$WORK_DIR/mock_ca.pem" \
    "$PROJECT_ROOT/target/debug/simply_dns_list" >>"$SEC_DAEMON_LOG" 2>&1 &
    SEC_DAEMON_PID=$!
    wait_http_200 "simply_dns_list_strict" "$SEC_BASE_URL/ready" "$SEC_DAEMON_PID" "$SEC_DAEMON_LOG"
}

# ── 1. Preflight, Build & Ephemeral Ports ────────────────────────────────────

log_section "1. Preflight, Build & Ephemeral Ports"
for bin in curl jq cargo openssl python3 grep awk; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        err "Missing required binary: $bin"
        exit 1
    fi
done

log "Running format, lint, Rust tests, audit, and shell syntax gates"
if ! "$PROJECT_ROOT/scripts/pre_push.sh" >"$WORK_DIR/preflight.log" 2>&1; then
    err "Preflight checks failed"
    cat "$WORK_DIR/preflight.log" >&2
    exit 1
fi

check_uncompiled() {
    local label="$1"; shift
    local out err_file err rc=0
    err_file="$(mktemp)"
    out="$(CARGO_TERM_COLOR=never "$@" 2>"$err_file")" || rc=$?
    err="$(cat "$err_file")"
    rm -f -- "$err_file"
    if [[ "$rc" -eq 0 ]]; then
        if [[ -n "$out" ]]; then
            err "Forbidden dependency '${label}' detected in dependency tree: $out"
            exit 1
        fi
        if [[ "$err" != *"warning: nothing to print."* ]]; then
            err "Unexpected empty output from '$*' (stderr: $err)"
            exit 1
        fi
    elif [[ "$rc" -eq 101 ]]; then
        if [[ "$err" != *"did not match any packages"* ]]; then
            err "Unexpected '$*' failure (rc=$rc): $err"
            exit 1
        fi
    else
        err "Unexpected '$*' exit code $rc: $err"
        exit 1
    fi
}
(
    cd "$PROJECT_ROOT"
    [ -f Cargo.lock ] || cargo generate-lockfile --quiet
    check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono
    check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow
)

log "Building simply_dns_list..."
if ! (cd "$PROJECT_ROOT" && cargo build --quiet 2>"$WORK_DIR/build.log"); then
    err "cargo build failed:"
    cat "$WORK_DIR/build.log" >&2
    exit 1
fi

read -r DNS_LIST_PORT SEC_PORT MOCK_PORT HTTPS_MOCK_PORT < <(python3 - <<'PY'
import socket
socks = []
ports = []
for _ in range(4):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    ports.append(str(s.getsockname()[1]))
    socks.append(s)
for s in socks:
    s.close()
print(" ".join(ports))
PY
)

BASE_URL="http://127.0.0.1:$DNS_LIST_PORT"
SEC_BASE_URL="http://127.0.0.1:$SEC_PORT"
MOCK_URL="http://127.0.0.1:$MOCK_PORT"
HTTPS_MOCK_URL="https://127.0.0.1:$HTTPS_MOCK_PORT"

cat > "$WORK_DIR/mock_cert.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOF
if ! (
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$WORK_DIR/mock_ca.key" -out "$WORK_DIR/mock_ca.pem" \
        -days 1 -subj "/CN=DNS List E2E Test CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign" &&
    openssl req -new -newkey rsa:2048 -nodes \
        -keyout "$WORK_DIR/mock_key.pem" -out "$WORK_DIR/mock_cert.csr" \
        -subj "/CN=localhost" &&
    openssl x509 -req -in "$WORK_DIR/mock_cert.csr" \
        -CA "$WORK_DIR/mock_ca.pem" -CAkey "$WORK_DIR/mock_ca.key" -CAcreateserial \
        -extfile "$WORK_DIR/mock_cert.ext" -days 1 -out "$WORK_DIR/mock_cert.pem"
) >"$WORK_DIR/tls_setup.log" 2>&1; then
    err "Could not create the local HTTPS fixture certificates:"
    cat "$WORK_DIR/tls_setup.log" >&2
    exit 1
fi

# ── 2. Local Python HTTP + HTTPS Mock Upstream Servers ───────────────────────

log_section "2. Starting Local Mock Upstreams ($MOCK_URL & $HTTPS_MOCK_URL)"

cat > "$WORK_DIR/mock_server.py" <<'PY'
import bz2
import email.utils
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
import secrets
import select
import socket
import ssl
import struct
import sys
import tarfile
import threading
import time
import zipfile
import zlib

MODE = "ok"
HITS = {}
STREAM_STATS = {}
ACTIVE_STREAMS = 0
LOCK = threading.Lock()
FLAKY_ATTEMPTS = 0

DOMAINS_TXT = b"# Plain onlydomains feed\nplain1.example.com\nplain2.example.org # inline comment\n"
WILDCARD_TXT = b"*.w1.example.com\n.w2.example.org # dot-prefix wildcard\n"
HOSTS_TXT = (
    b"0.0.0.0 hosts1.example.com hosts2.example.org # inline comment\n"
    b"127.0.0.1 hosts3.example.net localhost\n"
    b"::1 hosts4.example.test ip6-localhost\n"
    b"0.0.0.0 broadcasthost\n"
    b"0.0.0.0 0.0.0.0\n"
    b"192.0.2.50 non-sinkhole.example.test\n"
    b":: hosts5.example.com\n"
)
POISONED_TXT = (
    b"127.0.0.1 localhost\n"
    b"::1 ip6-localhost\n"
    b"0.0.0.0 broadcasthost\n"
    b"0.0.0.0 0.0.0.0\n"
    b"https://192.0.2.77/mal.exe\n"
    b"com\n"
    b"net\n"
    b"arpa\n"
    b"-bad.example.com\n"
    b"bad-.example.com\n"
    b"bad_under.example.com\n"
    b"poison-survivor.example.com\n"
)
ADBLOCK_TXT = (
    b"[Adblock Plus 2.0]\n"
    b"||abp-wild.example.com^$all\n"
    b"||abp-scoped.example.com^$third-party,important\n"
    b"||abp-domain.example.org^$domain=scope.example.net\n"
    b"||abp-script.example.net^$script\n"
    b"scriptlet.example.test#%#action()\n"
    b"||global-allow.example.org^\n"
    b"@@||allowed.example.com^\n"
    b"example.org##.ad-box\n"
    b"/^evil[0-9]+\\.example\\.com$/\n"
    b"||badfilter-rule.example.net^$badfilter\n"
)
DNSMASQ_TXT = (
    b"local=/masq1.example.com/\n"
    b"server=/masq2.example.org/\n"
    b"address=/masq3.example.net/0.0.0.0\n"
    b"server=/forward.example.test/#\n"
    b"server=/forward-ip.example.test/192.0.2.53\n"
)
RPZ_TXT = (
    b"$TTL 3600\n"
    b"@ SOA localhost. root.localhost. 1 28800 3600 259200 3600\n"
    b"  NS localhost.\n"
    b"rpz1.example.com CNAME .\n"
    b"*.rpz2.example.org CNAME .\n"
    b"passthru.example.net CNAME rpz-passthru.\n"
)
UNBOUND_TXT = (
    b'local-zone: "unb.example.com." always_nxdomain\n'
    b'local-data: "unb.example.com. A 0.0.0.0"\n'
    b'local-zone: "unb-refuse.example.org." always_refuse\n'
    b'local-zone: "unb-static.example.net." static\n'
    b'local-zone: "unb-redirect.example.test." redirect\n'
    b'local-zone: "unb-transparent.example.com." transparent\n'
    b'local-zone: "unb-inform.example.org." inform\n'
    b'local-zone: "unb-typetransparent.example.net." typetransparent\n'
)
URLS_TXT = (
    b"https://u1.example.com:8443/p\n"
    b"hxxps://u2.example.org/x\n"
    b"u3.example.net/y\n"
    b"http://192.0.2.99/ip-rejected.bin\n"
    b"http://[2001:db8::1]:8080/v6-rejected.sh\n"
    b"https://u4.example.com/Shared Files/index.html\n"
)
CSV_TXT = (
    b"phish_id,url,phish_detail_url,online\n"
    b'10,"https://csv-phish.example.com/login?a=1,b=2",https://phishtank.example.org/detail/10,yes\n'
)
JSON_ARRAY_BYTES = json.dumps([
    {"domain": "json-arr1.example.com", "reference": "https://ref.example.org/1"},
    {"url": "https://json-arr2.example.net/p"},
]).encode("utf-8")
THREATFOX_JSON_BYTES = json.dumps({
    "1001": [
        {"ioc_value": "tfox1.example.com", "ioc_type": "domain"},
        {"ioc_value": "http://192.0.2.88:8080/bot", "ioc_type": "url"},
    ]
}).encode("utf-8")
JSONL_BYTES = (
    b'[{"domain":"jsonl1.example.com"}]\n'
    b'{"fqdn":"*.jsonl2.example.org"}\n'
)
JSON_STRINGS_BYTES = json.dumps(["jstr1.example.com", "*.jstr2.example.test"]).encode("utf-8")
PLAIN_EDGE_BYTES = (
    b"# hash comment\n"
    b"! bang comment\n"
    b"; semicolon comment\n"
    b"\n"
    b"UPPER.Edge.Example.COM\n"
    b"trailing.edge.example.org.\n"
) + "b\u00fccher.edge.example.net\n".encode("utf-8")
ENCODING_HAZARDS_BYTES = (
    b"\xef\xbb\xbf# Latin-1 comment \xe9\xf1\xff\r\n"
    b"bom-crlf.example.com\r\n"
    b"b\xc3\xbccher.example.com\r\n"
)

GZ_BYTES = gzip.compress(b"gz-threat.example.net\n")
BZ2_BYTES = bz2.compress(
    b'phish_id,url,phish_detail_url,online\n1,"https://bz2-phish.example.com/login?a=1,b=2",https://phishtank.example.org/detail/1,yes\n'
)

zip_buf = BytesIO()
with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("part1.txt", "zip-threat.example.test\n")
    zf.writestr("part2.txt", "zip-member2.example.org\n")
ZIP_BYTES = zip_buf.getvalue()

single_zip_buf = BytesIO()
with zipfile.ZipFile(single_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("only.txt", "zip-single.example.net\n")
ZIP_SINGLE_BYTES = single_zip_buf.getvalue()

BOMB_RAW = "".join(f"bomb-{i}.example.com\n" for i in range(12000)).encode("utf-8")
BOMB_GZ = gzip.compress(BOMB_RAW)
BOMB_BZ2 = bz2.compress(BOMB_RAW)
bomb_zip_buf = BytesIO()
with zipfile.ZipFile(bomb_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("bomb.txt", BOMB_RAW)
BOMB_ZIP = bomb_zip_buf.getvalue()

# Truncated archive fixtures (~55% prefix cut before footer/CRC/EOS/EOCD)
TRUNC_GZ_SRC = gzip.compress(
    "".join(f"fault-trunc-gz-leak-{i}.example.com\n" for i in range(250)).encode("utf-8")
)
TRUNC_GZ_BYTES = TRUNC_GZ_SRC[: int(len(TRUNC_GZ_SRC) * 0.55)]

TRUNC_BZ2_SRC = bz2.compress(
    "".join(f"fault-trunc-bz2-leak-{i}.example.com\n" for i in range(250)).encode("utf-8")
)
TRUNC_BZ2_BYTES = TRUNC_BZ2_SRC[: int(len(TRUNC_BZ2_SRC) * 0.55)]

trunc_zip_buf = BytesIO()
with zipfile.ZipFile(trunc_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr(
        "part1.txt",
        "".join(f"fault-trunc-zip-leak-{i}.example.com\n" for i in range(250)),
    )
TRUNC_ZIP_SRC = trunc_zip_buf.getvalue()
TRUNC_ZIP_BYTES = TRUNC_ZIP_SRC[: int(len(TRUNC_ZIP_SRC) * 0.55)]

TRUNC_ARRAY_JSON = (
    b'[\n  {"domain": "fault-trunc-arr-leak.example.com"},\n  {"domain": "fault-half-cut'
)
TRUNC_JSONL = (
    b'{"domain": "fault-trunc-jsonl-leak.example.com"}\n{"domain": "fault-half-cut'
)
TRUNC_CONTROLD_JSON = (
    b'{"group":{"group":"Truncated Folder","action":{"do":0,"status":1}},'
    b'"rules":[{"PK":"fault-trunc-cd-leak.example.com","action":{"do":0,"status":1}},{"PK":"fault-half-cut'
)
TRUNC_CSV = (
    b"id,url,phish_detail_url\n"
    b"1,https://fault-trunc-csv-leak.example.com/a,https://phishtank.example.org/1\n"
    b'2,"https://fault-half-cut.example.net/login?a=1,b=2'
)

CONTROLD_BYTES = json.dumps({
    "group": {"group": "Upstream Threat Folder", "action": {"do": 0, "status": 1}},
    "rules": [
        {"PK": "*.cd-wild.example.com", "action": {"do": 0, "status": 1}},
        {"PK": "cd-parent.example.org", "action": {"do": 0, "status": 1}},
        {"PK": "cd-bypass.example.net", "action": {"do": 1, "status": 1}},
        {"PK": "cd-spoof.example.net", "action": {"do": 2, "status": 1}},
        {"PK": "cd-redirect.example.net", "action": {"do": 3, "status": 1}},
        {"PK": "cd-disabled.example.test", "action": {"do": 0, "status": 0}},
    ],
}).encode("utf-8")

CONTROLD_DISABLED_FOLDER_BYTES = json.dumps({
    "group": {"group": "Disabled Folder", "action": {"do": 0, "status": 0}},
    "rules": [
        {"PK": "cd-folder-disabled.example.com", "action": {"do": 0, "status": 1}},
    ],
}).encode("utf-8")

HTML_CHALLENGE = (
    b"<!DOCTYPE html><html><head><title>Challenge</title></head>"
    b"<body>cf-browser-verification<script>alert(1)</script></body></html>"
)

GITHUB_BLOB_HTML = (
    b"<!DOCTYPE html>\n"
    b'<html lang="en" data-color-mode="auto">\n'
    b'<head><meta charset="utf-8"><title>list.txt at main</title></head>\n'
    b'<body><div class="repository-content">blob wrapper</div></body></html>\n'
)

HTTP_TARGET_URL = ""

RNG = secrets.SystemRandom()
RND_TLDS = ("example.com", "example.org", "example.net", "example.test")
RND_EXTS = [".txt", ".bin", ".dat", ".json", ".csv", ".hosts", ".list", ""]


def rand_dom(tag):
    return f"rnd-{tag}-{secrets.token_hex(4)}.{RNG.choice(RND_TLDS)}"


def rand_route(stem, ext=None):
    if ext is None:
        ext = RNG.choice(RND_EXTS)
    return f"/r/{secrets.token_hex(6)}/{stem}-{secrets.token_hex(4)}{ext}"


def build_zip_bytes(entries):
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def build_dynamic_fixtures():
    routes = {}
    bombs = []
    unwanted = []
    valid_feeds = []

    def add_bomb(key, payload, leak, ext=None):
        path = rand_route(key, ext)
        routes[path] = ("text/plain", payload)
        bombs.append({"key": key, "path": path, "leak": leak})

    def add_unwanted(key, payload, leak, content_type="text/plain", ext=".txt"):
        path = rand_route(key, ext)
        routes[path] = (content_type, payload)
        unwanted.append({"key": key, "path": path, "leak": leak})

    def add_valid(key, payload, domain, content_type="text/plain", ext=None):
        path = rand_route(key, ext)
        routes[path] = (content_type, payload)
        valid_feeds.append({"key": key, "path": path, "domain": domain})

    lkg_dom = rand_dom("lkg")
    lkg_path = rand_route("seed-lkg", RNG.choice([".txt", ""]))
    routes[lkg_path] = ("text/plain", f"{lkg_dom}\n".encode("utf-8"))

    # 1. High-ratio >1000:1 deflate ZIP bomb (> 65536 bytes) at extensionless/txt route
    zb_leak = rand_dom("zipbomb-leak")
    zb_raw = (b"# " + b"A" * 200000 + b"\n" + zb_leak.encode("utf-8") + b"\n")
    add_bomb("zip_bomb_1000x", build_zip_bytes([(f"b-{secrets.token_hex(3)}.txt", zb_raw)]), zb_leak, RNG.choice([".txt", ""]))

    # 2. Many-entry ZIP bomb (210 entries > MAX_ZIP_ENTRIES=64)
    many_leak = rand_dom("manyzip-leak")
    many_entries = [(f"e{i:03d}.txt", f"{many_leak}\n".encode("utf-8")) for i in range(210)]
    add_bomb("zip_many_entries", build_zip_bytes(many_entries), many_leak)

    # 3. Nested ZIP-in-ZIP and GZ-in-ZIP
    ziz_leak = rand_dom("zipinzip-leak")
    inner_zip = build_zip_bytes([("inner.txt", f"{ziz_leak}\n".encode("utf-8"))])
    add_bomb("zip_in_zip", build_zip_bytes([(f"inner-{secrets.token_hex(2)}.zip", inner_zip)]), ziz_leak)

    giz_leak = rand_dom("gzinzip-leak")
    inner_gz = gzip.compress(f"{giz_leak}\n".encode("utf-8"))
    add_bomb("gz_in_zip", build_zip_bytes([(f"inner-{secrets.token_hex(2)}.gz", inner_gz)]), giz_leak)

    # 4. High-ratio GZIP & BZIP2 bombs (> 65536 bytes)
    gzb_leak = rand_dom("gzbomb-leak")
    gzb_raw = b"# " + b"B" * 200000 + b"\n" + gzb_leak.encode("utf-8") + b"\n"
    add_bomb("gz_bomb", gzip.compress(gzb_raw), gzb_leak, RNG.choice([".list", ""]))

    bzb_leak = rand_dom("bz2bomb-leak")
    bzb_raw = b"# " + b"C" * 200000 + b"\n" + bzb_leak.encode("utf-8") + b"\n"
    add_bomb("bz2_bomb", bz2.compress(bzb_raw), bzb_leak, RNG.choice([".list", ""]))

    # 5. Randomized truncation cuts (40%..70%) on dynamic gz, bz2, zip
    cut_pct = RNG.randint(40, 70) / 100.0
    tgz_leak = rand_dom("truncgz-leak")
    tgz_src = gzip.compress(("".join(f"{tgz_leak}\n" for _ in range(300))).encode("utf-8"))
    add_bomb("trunc_gz", tgz_src[: int(len(tgz_src) * cut_pct)], tgz_leak)

    tbz_leak = rand_dom("truncbz2-leak")
    tbz_src = bz2.compress(("".join(f"{tbz_leak}\n" for _ in range(300))).encode("utf-8"))
    add_bomb("trunc_bz2", tbz_src[: int(len(tbz_src) * cut_pct)], tbz_leak)

    tzip_leak = rand_dom("trunczip-leak")
    tzip_src = build_zip_bytes([("part.txt", "".join(f"{tzip_leak}\n" for _ in range(300)))])
    add_bomb("trunc_zip", tzip_src[: int(len(tzip_src) * cut_pct)], tzip_leak)

    # 6. Oversized chunked streaming raw body (> 65536 bytes)
    stream_leak = rand_dom("stream-leak")
    chunked_path = rand_route("chunked-oversize")

    # 7. Unwanted binary/document/executable/unsupported-archive payloads laced with decoy domains
    for key, prefix in [
        ("pdf", b"%PDF-1.7\n1 0 obj\n("),
        ("png", b"\x89PNG\r\n\x1a\n"),
        ("jpeg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"),
        ("gif", b"GIF89a\x01\x00\x01\x00\x00"),
        ("elf", b"\x7fELF\x02\x01\x01\x00\x00libc.so.6\n"),
        ("pe_mz", b"MZ\x90\x00\x03\x00\x00\x00"),
        ("wasm", b"\x00asm\x01\x00\x00\x00"),
        ("sqlite", b"SQLite format 3\x00"),
        ("7z", b"7z\xbc\xaf\x27\x1c\x00\x04"),
        ("rar", b"Rar!\x1a\x07\x01\x00"),
        ("xz", b"\xfd7zXZ\x00"),
        ("zstd", b"\x28\xb5\x2f\xfd"),
        ("nul_blob", b"ns.example.com\n\x00"),
    ]:
        leak = rand_dom(f"{key}-leak")
        add_unwanted(key, prefix + leak.encode("utf-8") + b"\n", leak, "text/plain", RNG.choice([".txt", ""]))

    tar_leak = rand_dom("tar-leak")
    tar_blob = bytearray(b" " * 512)
    tar_blob[0 : len(tar_leak)] = tar_leak.encode("utf-8")
    tar_blob[257:263] = b"ustar\x00"
    add_unwanted("tar", bytes(tar_blob), tar_leak, "text/plain", RNG.choice([".txt", ""]))

    # 8. Unwanted SVG / XML / HTML / Atom payloads served with Content-Type: text/plain
    for key, body_tpl in [
        ("svg", '<svg xmlns="https://example.org/ns/svg"><text>{d}</text></svg>'),
        ("xml", '<?xml version="1.0"?><error>{d}</error>'),
        ("html_plain", '<!DOCTYPE html><html><body>{d}</body></html>'),
        ("atom", '<feed xmlns="https://specs.example.org/atom"><title>{d}</title></feed>'),
    ]:
        leak = rand_dom(f"{key}-leak")
        add_unwanted(key, body_tpl.format(d=leak).encode("utf-8"), leak, "text/plain", ".txt")

    # 9. Randomized valid multi-format feeds at misleading / extensionless paths
    d_gz = rand_dom("vgz")
    add_valid("valid_gz", gzip.compress(f"{d_gz}\n".encode("utf-8")), d_gz, "text/plain", RNG.choice([".bin", ""]))
    d_bz2 = rand_dom("vbz2")
    add_valid("valid_bz2", bz2.compress(f"{d_bz2}\n".encode("utf-8")), d_bz2, "text/plain", RNG.choice([".dat", ""]))
    d_zip = rand_dom("vzip")
    add_valid("valid_zip", build_zip_bytes([(f"m-{secrets.token_hex(2)}.txt", f"{d_zip}\n".encode("utf-8"))]), d_zip, "application/octet-stream", RNG.choice([".hosts", ""]))
    d_cd = rand_dom("vcd")
    cd_payload = json.dumps({"group": {"group": "RndFolder", "action": {"do": 0, "status": 1}}, "rules": [{"PK": d_cd, "action": {"do": 0, "status": 1}}]}).encode("utf-8")
    add_valid("valid_controld", cd_payload, d_cd, "text/plain", RNG.choice([".txt", ""]))
    d_abp = rand_dom("vabp")
    add_valid("valid_adblock", f"[Adblock Plus 2.0]\n||{d_abp}^\n".encode("utf-8"), d_abp, "text/plain", RNG.choice([".json", ""]))
    d_rpz = rand_dom("vrpz")
    add_valid("valid_rpz", f"$TTL 3600\n@ SOA localhost. root.localhost. 1 28800 3600 259200 3600\n  NS localhost.\n{d_rpz} CNAME .\n".encode("utf-8"), d_rpz, "text/plain", RNG.choice([".csv", ""]))
    d_plain = rand_dom("vplain")
    add_valid("valid_onlydomains", f"# random plain\n{d_plain}\n".encode("utf-8"), d_plain, "text/plain", RNG.choice([".bin", ""]))

    manifest = {
        "lkg_path": lkg_path,
        "lkg_domain": lkg_dom,
        "chunked_oversize": {"path": chunked_path, "leak": stream_leak},
        "bombs": bombs,
        "unwanted": unwanted,
        "valid_feeds": valid_feeds,
        "cut_pct": cut_pct,
    }
    return routes, manifest


DYNAMIC_ROUTES, DYNAMIC_MANIFEST = build_dynamic_fixtures()

STREAM_EXTS = [".txt", ".dat", ".bin", ".list", ".zip", ".gz", ".bz2", ""]


def rand_stream_route(stem, ext=None):
    if ext is None:
        ext = RNG.choice(STREAM_EXTS)
    return f"/stream-gen/{secrets.token_hex(6)}/{stem}-{secrets.token_hex(4)}{ext}"


def split_chunks(blob, num_chunks):
    if not blob:
        return [b""]
    step = max(1, (len(blob) + num_chunks - 1) // num_chunks)
    return [blob[i : i + step] for i in range(0, len(blob), step)]


def make_sync_gzip_chunks(prefix_bytes, tail_blocks=24):
    comp = zlib.compressobj(6, zlib.DEFLATED, 31)
    chunk0 = comp.compress(prefix_bytes) + comp.flush(zlib.Z_SYNC_FLUSH)
    chunks = [chunk0]
    for idx in range(tail_blocks):
        noise = bytes(
            0x21 + (((idx * 131 + b * 17) & 0xFF) % 90) for b in range(1024)
        )
        flush_mode = zlib.Z_FINISH if idx + 1 == tail_blocks else zlib.Z_SYNC_FLUSH
        chunks.append(comp.compress(noise) + comp.flush(flush_mode))
    return chunks


def make_data_descriptor_zip_bytes(inner_name, payload_bytes):
    raw_comp = zlib.compressobj(6, zlib.DEFLATED, -15)
    deflated = raw_comp.compress(payload_bytes) + raw_comp.flush()
    crc_val = zlib.crc32(payload_bytes) & 0xFFFFFFFF
    comp_len = len(deflated)
    uncomp_len = len(payload_bytes)
    name_b = inner_name.encode("utf-8")

    local_hdr = struct.pack(
        "<4sHHHHHIIIHH",
        b"PK\x03\x04",
        20,
        0x0008,
        8,
        0,
        0,
        0,
        0,
        0,
        len(name_b),
        0,
    )
    data_desc = struct.pack("<4sIII", b"PK\x07\x08", crc_val, comp_len, uncomp_len)
    cd_offset = len(local_hdr) + len(name_b) + comp_len + len(data_desc)
    central_hdr = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        b"PK\x01\x02",
        20,
        20,
        0x0008,
        8,
        0,
        0,
        crc_val,
        comp_len,
        uncomp_len,
        len(name_b),
        0,
        0,
        0,
        0,
        0,
        0,
    ) + name_b
    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        1,
        1,
        len(central_hdr),
        cd_offset,
        0,
    )
    return local_hdr + name_b + deflated + data_desc + central_hdr + eocd


def make_raw_local_zip_chunks(inner_name, flags, method, uncomp_size, decoy):
    name_b = inner_name.encode("utf-8")
    body = (decoy.encode("utf-8") + b"\n") + (b"X" * (24 * 1024))
    crc_val = zlib.crc32(body) & 0xFFFFFFFF
    local_hdr = (
        struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04",
            20,
            flags,
            method,
            0,
            0,
            crc_val,
            len(body),
            uncomp_size,
            len(name_b),
            0,
        )
        + name_b
    )
    cd_offset = len(local_hdr) + len(body)
    central_hdr = (
        struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02",
            20,
            20,
            flags,
            method,
            0,
            0,
            crc_val,
            len(body),
            uncomp_size,
            len(name_b),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + name_b
    )
    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        1,
        1,
        len(central_hdr),
        cd_offset,
        0,
    )
    return [local_hdr] + split_chunks(body + central_hdr + eocd, 24)


def build_stream_gen_specs():
    specs = {}
    ok_list = []
    bad_list = []

    lkg_dom = rand_dom("s3e-lkg")
    lkg_path = rand_stream_route("seed-lkg", RNG.choice([".txt", ""]))
    specs[lkg_path] = {"kind": "seed_lkg", "domains": [lkg_dom]}

    def reg_ok(kind, count, ext=None):
        slug = kind.replace("_", "-")
        doms = [rand_dom(f"s3e-{slug}-{i}") for i in range(count)]
        inners = [f"lists/part-{i}-{secrets.token_hex(3)}.txt" for i in range(count)]
        path = rand_stream_route(kind, ext)
        spec = {
            "kind": kind,
            "path": path,
            "domains": doms,
            "inners": inners,
            "ctype": RNG.choice(["application/octet-stream", "text/plain"]),
        }
        specs[path] = spec
        ok_list.append({"kind": kind, "path": path, "domains": doms})

    # 7 OK streamed archive variants
    reg_ok("ok_zip_single_deflated", 2, "")
    reg_ok("ok_zip_multi_deflated", 4)
    reg_ok("ok_zip_stored", 2)
    reg_ok("ok_zip_data_descriptor", 2)
    reg_ok("ok_gz_adblock", 2)
    reg_ok("ok_gz_multimember", 2)
    reg_ok("ok_bz2_multistream", 2)
    for suffix, extension in (("tar", ".tar"), ("tar_gz", ".tar.gz"),
                              ("tgz", ".tgz"), ("tar_bz2", ".tar.bz2")):
        reg_ok(f"ok_{suffix}", 2, extension)

    def reg_bad(kind, flag, early_abort, zero_bytes=False, ctype=None, ext=None):
        decoy = rand_dom(f"s3e-leak-{kind.replace('_', '-')}")
        path = rand_stream_route(kind, ext)
        spec = {
            "kind": kind,
            "path": path,
            "flag": flag,
            "decoy": decoy,
            "inner": f"item-{secrets.token_hex(3)}.txt",
            "ctype": ctype or RNG.choice(["text/plain", "application/octet-stream"]),
        }
        specs[path] = spec
        bad_list.append(
            {
                "kind": kind,
                "path": path,
                "flag": flag,
                "decoy": decoy,
                "expect_early_abort": early_abort,
                "expect_zero_bytes": zero_bytes,
            }
        )

    # Hostile streams, including cases that must close the connection before EOF.
    reg_bad("bad_gz_bomb", "[FLAG:DECOMPRESSED_TOO_LARGE]", True)
    reg_bad("bad_bz2_bomb", "[FLAG:DECOMPRESSED_TOO_LARGE]", True)
    reg_bad("bad_gz_elf", "[FLAG:UNWANTED_BINARY]", True)
    reg_bad("bad_gz_nested_zip", "[FLAG:NESTED_ARCHIVE]", True)
    reg_bad("bad_gz_html", "[FLAG:HTML_OR_MARKUP]", True)
    reg_bad("bad_plain_xml", "[FLAG:HTML_OR_MARKUP]", True)
    reg_bad("bad_plain_utf16", "[FLAG:UNWANTED_BINARY]", True)
    reg_bad("bad_gz_nul", "[FLAG:UNWANTED_BINARY]", True)
    reg_bad("bad_bz2_utf32", "[FLAG:UNWANTED_BINARY]", True)
    reg_bad("bad_plain_pdf", "[FLAG:UNWANTED_BINARY]", True, False, "text/plain")
    reg_bad("bad_content_type_png", "[FLAG:UNWANTED_CONTENT_TYPE]", True, True, "image/png", ".txt")
    reg_bad("bad_content_length_huge", "[FLAG:CONTENT_LENGTH_TOO_LARGE]", True, True, "text/plain")
    reg_bad("bad_zip_huge_header", "[FLAG:ZIP_BOMB_SIZE]", True)
    reg_bad("bad_zip_spoofed_tiny_header", "[FLAG:ZIP_BOMB_SIZE]", True)
    reg_bad("bad_zip_too_many_entries", "[FLAG:ZIP_TOO_MANY_ENTRIES]", True)
    reg_bad("bad_zip_path_traversal", "[FLAG:ZIP_PATH_TRAVERSAL]", True)
    reg_bad("bad_zip_encrypted", "[FLAG:ZIP_ENCRYPTED]", True)
    reg_bad("bad_zip_unsupported_method", "[FLAG:ZIP_UNSUPPORTED_METHOD]", True)
    reg_bad("bad_zip_symlink", "[FLAG:ZIP_UNSUPPORTED_ENTRY]", True)
    reg_bad("bad_zip_empty", "[FLAG:EMPTY_ARCHIVE]", False)
    reg_bad("bad_zip_corrupt_crc", "[FLAG:CORRUPT_OR_TRUNCATED_ARCHIVE]", True)
    reg_bad("bad_gz_corrupt_crc", "[FLAG:CORRUPT_OR_TRUNCATED_ARCHIVE]", False)
    reg_bad("bad_zip_truncated", "[FLAG:CORRUPT_OR_TRUNCATED_ARCHIVE]", False)
    reg_bad("bad_gz_truncated", "[FLAG:CORRUPT_OR_TRUNCATED_ARCHIVE]", False)
    reg_bad("bad_bz2_truncated", "[FLAG:CORRUPT_OR_TRUNCATED_ARCHIVE]", False)
    for suffix, extension in (("tar", ".tar"), ("tar_gz", ".tar.gz"),
                              ("tar_bz2", ".tar.bz2")):
        reg_bad(f"bad_{suffix}_path", "[FLAG:ZIP_PATH_TRAVERSAL]", True, ext=extension)
        limit_flag = "STREAM_TOO_LARGE" if suffix == "tar" else "DECOMPRESSED_TOO_LARGE"
        reg_bad(f"bad_{suffix}_size", f"[FLAG:{limit_flag}]", True, ext=extension)
    reg_bad("bad_tar_link", "[FLAG:TAR_UNSUPPORTED_ENTRY]", True, ext=".tar")
    reg_bad("bad_tar_bz2_entries", "[FLAG:ZIP_TOO_MANY_ENTRIES]", True, ext=".tar.bz2")
    reg_bad("bad_tar_gz_binary", "[FLAG:UNWANTED_BINARY]", True, ext=".tar.gz")
    reg_bad("bad_tgz_html", "[FLAG:HTML_OR_MARKUP]", True, ext=".tgz")


    manifest = {
        "lkg_path": lkg_path,
        "lkg_domain": lkg_dom,
        "ok_archives": ok_list,
        "bad_archives": bad_list,
    }
    return specs, manifest


def make_tar_bytes(entries):
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, body, kind in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(body)
            if kind == tarfile.SYMTYPE:
                info.linkname = "target.txt"
            archive.addfile(info, BytesIO(body))
    return buf.getvalue()


def tar_stream(spec):
    kind = spec["kind"]
    if kind.startswith("ok_"):
        entries = [
            (name, f"{domain}\n".encode(), tarfile.REGTYPE)
            for name, domain in zip(spec["inners"], spec["domains"])
        ]
        entries.insert(0, ("lists/", b"", tarfile.DIRTYPE))
    else:
        payload = (spec["decoy"] + "\n").encode()
        name, member_type, count = spec["inner"], tarfile.REGTYPE, 1
        if kind.endswith("_path"):
            name = "../outside.txt"
        elif kind.endswith("_size"):
            payload *= 70000
        elif kind.endswith("_entries"):
            count = 2049
            payload = b""
        elif kind.endswith("_binary"):
            payload = b"\x7fELF\x00" + payload
        elif kind.endswith("_html"):
            payload = b"<html>" + payload + b"</html>"
        elif kind.endswith("_link"):
            payload, member_type = b"", tarfile.SYMTYPE
        entries = [(name, payload, member_type)] * count
    raw = make_tar_bytes(entries)
    encode = gzip.compress if "_gz" in kind or "tgz" in kind else (
        bz2.compress if "_bz2" in kind else bytes
    )
    chunks = split_chunks(encode(raw), 20)
    if kind.startswith("bad_"):
        # Trailing TAR block padding keeps bytes pending even when the compressed
        # decoder needs a complete member before it can inspect the bad entry.
        pad = encode(bytes(4096))
        chunks.extend([pad] * 10)
    return "application/x-tar", None, 0.0, 0.012, chunks


def generate_stream_on_the_fly(spec):
    kind = spec["kind"]
    ctype = spec.get("ctype", "application/octet-stream")
    if kind == "seed_lkg":
        body = (spec["domains"][0] + "\n").encode("utf-8")
        return "text/plain", None, 0.0, 0.0, [body]

    if kind == "ok_zip_single_deflated":
        payload = "".join(f"{d}\n" for d in spec["domains"]).encode("utf-8")
        raw = build_zip_bytes([(spec["inners"][0], payload)])
        return ctype, None, 0.0, 0.001, split_chunks(raw, 18)

    if kind == "ok_zip_multi_deflated":
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(zipfile.ZipInfo("lists/"), b"")
            for idx, (inner, dom) in enumerate(zip(spec["inners"], spec["domains"])):
                data = dom.encode("utf-8") if idx == 0 else f"{dom}\n".encode("utf-8")
                zf.writestr(inner, data)
        return ctype, None, 0.0, 0.001, split_chunks(buf.getvalue(), 20)

    if kind == "ok_zip_stored":
        buf = BytesIO()
        hosts_body = (
            f"0.0.0.0 {spec['domains'][0]}\n127.0.0.1 {spec['domains'][1]}\n"
        ).encode("utf-8")
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr(spec["inners"][0], hosts_body)
        return ctype, None, 0.0, 0.001, split_chunks(buf.getvalue(), 16)

    if kind == "ok_zip_data_descriptor":
        payload = "".join(f"{d}\n" for d in spec["domains"]).encode("utf-8")
        raw = make_data_descriptor_zip_bytes(spec["inners"][0], payload)
        return ctype, None, 0.0, 0.001, split_chunks(raw, 16)

    if kind == "ok_gz_adblock":
        abp = (
            "[Adblock Plus 2.0]\n"
            + "".join(f"! pad {i}\n" for i in range(40))
            + f"||{spec['domains'][0]}^\n||{spec['domains'][1]}^$important\n"
        ).encode("utf-8")
        return ctype, None, 0.0, 0.001, split_chunks(gzip.compress(abp), 18)

    if kind == "ok_gz_multimember":
        first = f"{spec['domains'][0]}\n{spec['domains'][1].split('.', 1)[0]}".encode()
        rest = ("." + spec["domains"][1].split(".", 1)[1] + "\n").encode()
        raw = gzip.compress(first) + gzip.compress(rest)
        return ctype, None, 0.0, 0.001, split_chunks(raw, 18)

    if kind == "ok_bz2_multistream":
        record = json.dumps([{"domain": domain} for domain in spec["domains"]]).encode()
        split = len(record) // 2
        raw = bz2.compress(record[:split]) + bz2.compress(record[split:])
        return ctype, None, 0.0, 0.001, split_chunks(raw, 18)

    if kind.startswith(("ok_tar", "ok_tgz", "bad_tar", "bad_tgz")):
        return tar_stream(spec)

    decoy = spec["decoy"]
    if kind == "bad_gz_bomb":
        raw_text = b"# " + (b"A" * 4_200_000) + b"\n" + decoy.encode("utf-8") + b"\n"
        gz = gzip.compress(raw_text, compresslevel=6)
        return ctype, None, 0.0, 0.015, split_chunks(gz, 28)

    if kind == "bad_bz2_bomb":
        unit = bz2.compress(
            b"# " + (b"B" * 100_000) + b"\n" + decoy.encode("utf-8") + b"\n",
            compresslevel=1,
        )
        return ctype, None, 0.0, 0.015, [unit for _ in range(24)]

    if kind == "bad_gz_elf":
        prefix = b"\x7fELF\x02\x01\x01\x00libc.so.6\n" + decoy.encode("utf-8") + b"\n"
        return ctype, None, 0.0, 0.015, make_sync_gzip_chunks(prefix, 24)

    if kind == "bad_gz_nested_zip":
        inner_zip = build_zip_bytes([("nested.txt", f"{decoy}\n".encode("utf-8"))])
        return ctype, None, 0.0, 0.015, make_sync_gzip_chunks(inner_zip, 24)

    if kind == "bad_gz_html":
        html = f"<!DOCTYPE html><html><head><title>Err</title></head><body>{decoy}</body></html>\n".encode("utf-8")
        return ctype, None, 0.0, 0.015, make_sync_gzip_chunks(html, 24)

    if kind == "bad_plain_xml":
        xml = f"<custom-root>\n{decoy}\n</custom-root>\n".encode()
        return ctype, None, 0.0, 0.015, [xml] + [b" " * 1024 for _ in range(24)]

    if kind == "bad_plain_utf16":
        prefix = b"\xff\xfe" + f"{decoy}\n".encode("utf-16-le")
        prefix += b"\x00\xd8a\x00"  # Unpaired high surrogate before a complete code unit.
        return ctype, None, 0.0, 0.015, split_chunks(prefix, 3) + [b"a\x00" * 512 for _ in range(24)]

    if kind == "bad_gz_nul":
        prefix = f"{decoy}\nbad".encode() + b"\x00text\n"
        return ctype, None, 0.0, 0.015, make_sync_gzip_chunks(prefix)

    if kind == "bad_bz2_utf32":
        prefix = b"\x00\x00\xfe\xff" + f"{decoy}\n".encode("utf-32-be")
        prefix += b"\x00\x11\x00\x00"  # Outside the Unicode scalar range.
        tail = bz2.compress("tail.example.test\n".encode("utf-32-be"))
        return ctype, None, 0.0, 0.015, [bz2.compress(prefix)] + [tail for _ in range(24)]

    if kind == "bad_plain_pdf":
        c0 = f"%PDF-1.7\n1 0 obj\n({decoy})\n".encode("utf-8")
        return "text/plain", None, 0.0, 0.015, [c0] + [b"%" * 1024 for _ in range(24)]

    if kind == "bad_content_type_png":
        chunk = (decoy + "\n").encode("utf-8") * 40
        return "image/png", None, 0.12, 0.015, [chunk for _ in range(20)]

    if kind == "bad_content_length_huge":
        chunk = (decoy + "\n").encode("utf-8") * 40
        return "text/plain", 104_857_600, 0.12, 0.015, [chunk for _ in range(20)]

    if kind == "bad_zip_huge_header":
        return ctype, None, 0.0, 0.015, make_raw_local_zip_chunks(spec["inner"], 0, 8, 50_000_000, decoy)

    if kind == "bad_zip_spoofed_tiny_header":
        big = (f"{decoy}\n" * 70000).encode("utf-8")
        raw = bytearray(build_zip_bytes([(spec["inner"], big)]))
        struct.pack_into("<I", raw, 22, 32)
        cd_off = struct.unpack_from("<I", raw, len(raw) - 6)[0]
        struct.pack_into("<I", raw, cd_off + 24, 32)
        return ctype, None, 0.0, 0.002, split_chunks(bytes(raw), 16)

    if kind == "bad_zip_too_many_entries":
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            for idx in range(90):
                zf.writestr(f"e-{idx:03d}.txt", f"# pad {'Z' * 480}\n{decoy}\n")
        return ctype, None, 0.0, 0.012, split_chunks(buf.getvalue(), 25)

    if kind == "bad_zip_path_traversal":
        return ctype, None, 0.0, 0.015, make_raw_local_zip_chunks("../../etc/passwd", 0, 8, 64, decoy)

    if kind == "bad_zip_encrypted":
        return ctype, None, 0.0, 0.015, make_raw_local_zip_chunks(spec["inner"], 0x0001, 8, 64, decoy)

    if kind == "bad_zip_unsupported_method":
        return ctype, None, 0.0, 0.015, make_raw_local_zip_chunks(spec["inner"], 0, 99, 64, decoy)

    if kind == "bad_zip_symlink":
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            link = zipfile.ZipInfo(spec["inner"])
            link.create_system = 3
            link.external_attr = 0o120777 << 16
            zf.writestr(link, decoy)
        raw = buf.getvalue()
        return ctype, None, 0.0, 0.015, split_chunks(raw[:-22], 12) + [raw[-22:]]

    if kind == "bad_zip_empty":
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(zipfile.ZipInfo("lists/"), b"")
        return ctype, None, 0.0, 0.002, split_chunks(buf.getvalue(), 4)

    if kind == "bad_zip_corrupt_crc":
        raw = bytearray(build_zip_bytes([(spec["inner"], (f"{decoy}\n" * 80).encode("utf-8"))]))
        orig_crc = struct.unpack_from("<I", raw, 14)[0]
        bad_crc = orig_crc ^ 0xFFFFFFFF
        struct.pack_into("<I", raw, 14, bad_crc)
        cd_off = struct.unpack_from("<I", raw, len(raw) - 6)[0]
        return ctype, None, 0.0, 0.015, split_chunks(bytes(raw[:cd_off]), 16) + split_chunks(bytes(raw[cd_off:]), 4)

    if kind == "bad_gz_corrupt_crc":
        raw = bytearray(gzip.compress((f"{decoy}\n" * 120).encode("utf-8")))
        raw[-8] ^= 0xFF
        return ctype, None, 0.0, 0.002, split_chunks(bytes(raw), 16)

    if kind == "bad_zip_truncated":
        full = build_zip_bytes([(spec["inner"], "".join(f"{decoy}\n" for _ in range(300)).encode("utf-8"))])
        cut = full[: max(32, int(len(full) * 0.55))]
        return ctype, None, 0.0, 0.002, split_chunks(cut, 16)

    if kind == "bad_gz_truncated":
        full = gzip.compress("".join(f"{idx}-{decoy}\n" for idx in range(400)).encode("utf-8"))
        cut = full[: max(18, int(len(full) * 0.55))]
        return ctype, None, 0.0, 0.002, split_chunks(cut, 16)

    if kind == "bad_bz2_truncated":
        full = bz2.compress("".join(f"{idx}-{decoy}\n" for idx in range(400)).encode("utf-8"))
        cut = full[: max(12, int(len(full) * 0.55))]
        return ctype, None, 0.0, 0.002, split_chunks(cut, 16)

    return "text/plain", None, 0.0, 0.0, [b""]


def socket_closed_by_peer(sock, timeout_sec):
    if timeout_sec <= 0.0:
        return False
    try:
        readable, _, _ = select.select([sock], [], [], timeout_sec)
        if not readable:
            return False
        peek = sock.recv(1, socket.MSG_PEEK)
        return len(peek) == 0
    except OSError:
        return True


def serve_stream_gen(handler, spec):
    global ACTIVE_STREAMS
    with LOCK:
        ACTIVE_STREAMS += 1
    try:
        ctype, declared_cl, hdr_wait, chunk_delay, chunks = generate_stream_on_the_fly(spec)
        total_bytes = sum(len(c) for c in chunks)
        sock = handler.connection
        handler.close_connection = True
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        if declared_cl is not None:
            hdr = (
                "HTTP/1.1 200 OK\r\n"
                f"Content-Type: {ctype}\r\n"
                f"Content-Length: {declared_cl}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
        else:
            hdr = (
                "HTTP/1.1 200 OK\r\n"
                f"Content-Type: {ctype}\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")

        sent = 0
        aborted = False
        try:
            sock.sendall(hdr)
            if hdr_wait > 0.0 and socket_closed_by_peer(sock, hdr_wait):
                aborted = True
            else:
                for idx, chunk in enumerate(chunks):
                    if idx > 0 and socket_closed_by_peer(sock, chunk_delay):
                        aborted = True
                        break
                    if declared_cl is not None:
                        frame = chunk
                    else:
                        frame = f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n"
                    sock.sendall(frame)
                    sent += len(chunk)
                if not aborted and declared_cl is None:
                    sock.sendall(b"0\r\n\r\n")
        except OSError:
            aborted = True

        with LOCK:
            prev = STREAM_STATS.get(handler.path, {}).get("requests", 0)
            STREAM_STATS[handler.path] = {
                "requests": prev + 1,
                "bytes_sent": sent,
                "total_bytes": total_bytes,
                "aborted_early": bool(aborted or sent < total_bytes),
            }
    finally:
        with LOCK:
            ACTIVE_STREAMS -= 1


STREAM_SPECS, STREAM_MANIFEST = build_stream_gen_specs()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def serve_stage_3f(self):
        route = self.path
        if route.startswith("/stage3f/redirect"):
            scoped = self.headers.get_all("X-Feed-Token") or []
            agents = self.headers.get_all("User-Agent") or []
            on_origin = route != "/stage3f/redirect-off"
            correct = scoped == (["synthetic-token"] if on_origin else [])
            correct = correct and len(agents) == 1 and (agents[0] == "stage-3f") == on_origin
            if not correct:
                self.send_error(422)
                return
            if route == "/stage3f/redirect-start":
                location = f"http://localhost:{self.server.server_port}/stage3f/redirect-off"
            elif route == "/stage3f/redirect-off":
                location = f"http://127.0.0.1:{self.server.server_port}/stage3f/redirect-return"
            else:
                location = None
            if location:
                self.send_response(302)
                self.send_header("Location", location)
                self.end_headers()
                return
        if route in ("/stage3f/retry-seconds", "/stage3f/retry-date"):
            with LOCK:
                first = HITS[route] == 1
            if first:
                self.send_response(429 if route.endswith("seconds") else 503)
                retry_after = "1" if route.endswith("seconds") else email.utils.formatdate(time.time() + 2, usegmt=True)
                self.send_header("Retry-After", retry_after)
                self.end_headers()
                return
        if route == "/stage3f/retry-over-budget":
            self.send_response(503)
            self.send_header("Retry-After", "120")
            self.end_headers()
            return

        body = {
            "/stage3f/utf16": ("\ufeffwide.example.org\rsecond.example.net\r").encode("utf-16-le"),
            "/stage3f/refang": b"hxxps[:]//ioc[.]example[.]org/path\rquery.example.net?target=http://other.example.com\r",
            "/stage3f/otx": b"Indicator type,Indicator,Description\rURL,hxxp://otx(.)example(.)org/path,example\rHash,ignored.example.com,unused\r",
            "/stage3f/rpz": b"$ORIGIN zone.example.test.\r@ IN CNAME rpz-drop.\rapex.example.org CNAME .\r*.wild.example.net AAAA ::\rname.example.com.zone.example.test. A 0.0.0.0\r",
            "/stage3f/large": b"".join(f"d{i}.large.example.test\n".encode() for i in range(120)),
            "/stage3f/shrunk": b"one.large.example.test\n",
            "/stage3f/empty": b"# feed is empty\n",
            "/stage3f/wire-gzip": gzip.compress(b"wire.example.org\n"),
        }.get(route, b"stage3f.example.com\n")
        self.send_response(200)
        if route == "/stage3f/wire-gzip":
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        global MODE, FLAKY_ATTEMPTS
        if self.path == "/_control/mode/ok":
            MODE = "ok"
        elif self.path == "/_control/mode/500":
            MODE = "500"
        elif self.path == "/_control/mode/html":
            MODE = "html"
        elif self.path == "/_control/mode/bomb":
            MODE = "bomb"
        elif self.path == "/_control/reset-flaky":
            with LOCK:
                FLAKY_ATTEMPTS = 0
        elif self.path == "/_control/reset-stream-stats":
            with LOCK:
                STREAM_STATS.clear()
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(MODE.encode("utf-8"))

    def do_GET(self):
        global FLAKY_ATTEMPTS
        with LOCK:
            HITS[self.path] = HITS.get(self.path, 0) + 1
        if self.path == "/_health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path == "/_control/manifest":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(DYNAMIC_MANIFEST).encode("utf-8"))
            return
        if self.path == "/_control/stream-manifest":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(STREAM_MANIFEST).encode("utf-8"))
            return
        if self.path == "/_control/stream-stats":
            for _ in range(100):
                with LOCK:
                    busy = ACTIVE_STREAMS
                if busy == 0:
                    break
                time.sleep(0.005)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            with LOCK:
                payload = json.dumps(STREAM_STATS).encode("utf-8")
            self.wfile.write(payload)
            return
        if self.path.startswith("/stage3f/"):
            self.serve_stage_3f()
            return
        if self.path in STREAM_SPECS:
            serve_stream_gen(self, STREAM_SPECS[self.path])
            return
        if self.path == DYNAMIC_MANIFEST["chunked_oversize"]["path"]:
            leak_line = (DYNAMIC_MANIFEST["chunked_oversize"]["leak"] + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                sent = 0
                chunk = leak_line * 64
                hdr = f"{len(chunk):x}\r\n".encode("ascii")
                while sent < 131072:
                    self.wfile.write(hdr + chunk + b"\r\n")
                    self.wfile.flush()
                    sent += len(chunk)
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                pass
            return
        if self.path in DYNAMIC_ROUTES:
            ctype, body = DYNAMIC_ROUTES[self.path]
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/_control/hits":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            with LOCK:
                payload = json.dumps(HITS).encode("utf-8")
            self.wfile.write(payload)
            return
        if self.path == "/downgrade":
            self.send_response(302)
            self.send_header("Location", f"{HTTP_TARGET_URL}/downgrade-target.txt")
            self.end_headers()
            return
        if self.path == "/redirect-loop":
            self.send_response(302)
            self.send_header("Location", "/redirect-loop")
            self.end_headers()
            return
        if self.path == "/html-error.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(HTML_CHALLENGE)
            return
        if self.path == "/oversize.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(BOMB_RAW)
            return
        if self.path == "/bomb.gz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(BOMB_GZ)
            return
        if self.path == "/bomb.bz2":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(BOMB_BZ2)
            return
        if self.path == "/bomb.zip":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(BOMB_ZIP)
            return
        if self.path == "/bomb-switch.txt":
            if MODE == "bomb":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(BOMB_GZ)
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok-before-bomb.example.com\n")
            return

        if self.path in ("/stage6s.tar", "/stage6s.tar.gz", "/stage6s.tgz"):
            payload = make_tar_bytes([
                ("remote/category/domains", (
                    "example.com\nsub.example.com\na.b.example.com\n"
                    "example.org\napp.example.org\nupdates.app.example.org\nsafe.example.org\n"
                    "exact.example.org\nunder.exact.example.org\n"
                    "bücher.example.test\nz.a.example.net\na.z.example.net\n"
                    "# comment\n192.0.2.23\n2001:db8::23\n"
                ).encode(), tarfile.REGTYPE),
                ("remote/category/usage", b"usage-metadata.example.test\n", tarfile.REGTYPE),
                ("remote/category/ReAdMe.md", b"<html>metadata</html>", tarfile.REGTYPE),
                ("remote/LICENSE", b"license-metadata.example.test\n", tarfile.REGTYPE),
                ("remote/copyright", b"copyright-metadata.example.test\n", tarfile.REGTYPE),
                ("CATEGORIES", b"categories-metadata.example.test\n", tarfile.REGTYPE),
                ("manual.PDF", b"%PDF-1.6\x00", tarfile.REGTYPE),
                ("manual.DOC", b"\xd0\xcf\x11\xe0\x00", tarfile.REGTYPE),
            ])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(payload if self.path == "/stage6s.tar" else gzip.compress(payload))
            return
        if self.path == "/stage6s-small.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"fresh-stage6s.example.org\nprotected-stage6s.example.test\n")
            return
        if self.path == "/excl-src.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"plain1.example.com\n")
            return

        # Fault injection endpoints
        if self.path == "/fault/seed-lkg.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"fault-lkg-anchor.example.com\n")
            return
        if self.path == "/fault/tcp-cut-content-length":
            raw = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: 65536\r\n"
                b"Connection: close\r\n\r\n"
                b"fault-tcp-cut-leak.example.com\n"
                b"fault-tcp-half"
            )
            self.connection.sendall(raw)
            self.close_connection = True
            return
        if self.path == "/fault/chunked-cut":
            chunk1 = b"fault-chunked-leak.example.com\n"
            hdr1 = f"{len(chunk1):x}\r\n".encode("ascii")
            raw = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n"
                + hdr1
                + chunk1
                + b"\r\n"
            )
            self.connection.sendall(raw)
            self.close_connection = True
            return
        if self.path == "/fault/drop-on-connect":
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        if self.path == "/fault/flaky-once":
            with LOCK:
                FLAKY_ATTEMPTS += 1
                attempt_num = FLAKY_ATTEMPTS
            if attempt_num == 1:
                raw = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 65536\r\n"
                    b"Connection: close\r\n\r\n"
                    b"fault-flaky-attempt1-leak.example.com\n"
                )
                self.connection.sendall(raw)
                self.close_connection = True
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(
                b"fault-flaky-recovered.example.com\nfault-lkg-anchor.example.com\n"
            )
            return
        if self.path == "/fault/slow-body-stall":
            first = b"fault-stall-leak.example.com\n"
            last = b"slow-complete.example.test\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(first) + len(last)))
            self.end_headers()
            self.wfile.write(first)
            self.wfile.flush()
            time.sleep(4)
            try:
                self.wfile.write(last)
            except OSError:
                pass  # Client timed out during the stall.
            return
        if self.path == "/fault/truncated.gz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(TRUNC_GZ_BYTES)
            return
        if self.path == "/fault/truncated.bz2":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(TRUNC_BZ2_BYTES)
            return
        if self.path == "/fault/truncated.zip":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(TRUNC_ZIP_BYTES)
            return
        if self.path == "/fault/truncated-array.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(TRUNC_ARRAY_JSON)
            return
        if self.path == "/fault/truncated.jsonl":
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            self.wfile.write(TRUNC_JSONL)
            return
        if self.path == "/fault/truncated-controld.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(TRUNC_CONTROLD_JSON)
            return
        if self.path == "/fault/truncated.csv":
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.end_headers()
            self.wfile.write(TRUNC_CSV)
            return
        if self.path == "/fault/seed-allowlist.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"plain2.example.org\n")
            return
        if self.path == "/fault/partial-content.txt":
            self.send_response(206)
            self.end_headers()
            self.wfile.write(b"partial.example.test\n")
            return
        if self.path in (
            "/fault/status-404",
            "/fault/status-410",
            "/fault/status-429",
            "/fault/status-500",
        ):
            code = int(self.path.rsplit("-", 1)[1])
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"upstream failure body")
            return
        if self.path == "/fault/status-204":
            self.send_response(204)
            self.end_headers()
            return
        if self.path == "/fault/empty-body.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/fault/github-blob-wrapper.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(GITHUB_BLOB_HTML)
            return
        if self.path == "/fault/empty-feed.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"# No valid domains\n")
            return

        if MODE == "500":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"Internal Server Error")
            return
        if MODE == "html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(HTML_CHALLENGE)
            return

        if self.path == "/convergence-credential.txt?credential=synthetic-source-url-e2e" and (
            self.headers.get("X-Feed-Key") == "synthetic-source-header-e2e"
            and self.headers.get("User-Agent") == "synthetic-source-agent-e2e"
        ):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"credential-fixture.example.test\n")
        elif self.path == "/domains.txt":
            if self.headers.get("If-None-Match") == '"mock-domains-v1"':
                self.send_response(304)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("ETag", '"mock-domains-v1"')
            self.send_header("Last-Modified", "Wed, 25 Nov 2026 00:00:00 GMT")
            self.end_headers()
            self.wfile.write(DOMAINS_TXT)
        elif self.path == "/synth/wildcard.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(WILDCARD_TXT)
        elif self.path == "/hosts.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(HOSTS_TXT)
        elif self.path == "/poisoned.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(POISONED_TXT)
        elif self.path == "/adblock.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(ADBLOCK_TXT)
        elif self.path == "/synth/dnsmasq.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(DNSMASQ_TXT)
        elif self.path == "/synth/rpz.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(RPZ_TXT)
        elif self.path == "/synth/unbound.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(UNBOUND_TXT)
        elif self.path == "/synth/urls.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(URLS_TXT)
        elif self.path == "/synth/csv.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.end_headers()
            self.wfile.write(CSV_TXT)
        elif self.path == "/synth/json-array.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(JSON_ARRAY_BYTES)
        elif self.path == "/synth/threatfox.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(THREATFOX_JSON_BYTES)
        elif self.path == "/synth/json-strings.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(JSON_STRINGS_BYTES)
        elif self.path == "/synth/plain-edge.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(PLAIN_EDGE_BYTES)
        elif self.path == "/synth/feed.jsonl":
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            self.wfile.write(JSONL_BYTES)
        elif self.path == "/synth/encoding-hazards.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(ENCODING_HAZARDS_BYTES)
        elif self.path == "/feed.txt.gz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(GZ_BYTES)
        elif self.path == "/feed.csv.bz2":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(BZ2_BYTES)
        elif self.path == "/feed-single.zip":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(ZIP_SINGLE_BYTES)
        elif self.path == "/feed.zip":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(ZIP_BYTES)
        elif self.path == "/controld.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(CONTROLD_BYTES)
        elif self.path == "/controld-disabled-folder.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(CONTROLD_DISABLED_FOLDER_BYTES)
        elif self.path == "/downgrade-target.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"downgraded.example.com\n")
        elif self.path == "/ssrf-probe.txt":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ssrf-probe.example.com\n")
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    mode_proto = sys.argv[1]
    port = int(sys.argv[2])
    HTTP_TARGET_URL = sys.argv[3]
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if mode_proto == "https":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=sys.argv[4], keyfile=sys.argv[5])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
PY

python3 "$WORK_DIR/mock_server.py" http "$MOCK_PORT" "$MOCK_URL" >"$MOCK_LOG" 2>&1 &
MOCK_PID=$!
wait_http_200 "mock_upstream" "$MOCK_URL/_health" "$MOCK_PID" "$MOCK_LOG"

python3 "$WORK_DIR/mock_server.py" https "$HTTPS_MOCK_PORT" "$MOCK_URL" "$WORK_DIR/mock_cert.pem" "$WORK_DIR/mock_key.pem" >"$HTTPS_MOCK_LOG" 2>&1 &
HTTPS_MOCK_PID=$!
for _ in $(seq 1 40); do
    code=$(curl -s --max-time 2 --cacert "$WORK_DIR/mock_ca.pem" -o /dev/null -w "%{http_code}" "$HTTPS_MOCK_URL/_health" 2>/dev/null || true)
    [ "$code" == "200" ] && break
    sleep 0.2
done
if [ "$code" != "200" ]; then
    err "Local HTTPS mock did not serve its health route with a valid certificate."
    cat "$HTTPS_MOCK_LOG" >&2
    exit 1
fi

# ── 3. Boot Daemon, Probes, CANONICAL_V1 Auth, Anti-Replay & Input Hygiene ───

log_section "3. Daemon Boot, Probes, CANONICAL_V1 Auth & Input Validation"
start_daemon

for probe in "/health" "/healthz" "/ready" "/readyz"; do
    raw_call GET "$probe"
    check "200" "GET $probe returns 200 OK"
done
check_jq ".hydrated" "true" "/readyz reports hydrated=true"

raw_call GET "/api/groups"
check "401" "Unsigned GET /api/groups returns 401"

api_call GET "/api/auth/me" "$MASTER_KEY"
check "200" "CANONICAL_V1 signed GET /api/auth/me returns 200"
check_jq ".is_master" "true" "Master key reports is_master=true"

# Exact replay
REPLAY_TS=$(date -u +%s)
REPLAY_SIG=$(hmac_sign "$MASTER_SECRET" "GET" "/api/settings" "$REPLAY_TS" "")
raw_call GET "/api/settings" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $REPLAY_TS" -H "X-Signature-256: $REPLAY_SIG"
check "200" "First use of signed GET /api/settings succeeds"
raw_call GET "/api/settings" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $REPLAY_TS" -H "X-Signature-256: $REPLAY_SIG"
check "401" "Exact replay of accepted signature is rejected with 401"

# Wrong HMAC
WRONG_TS=$((REPLAY_TS + 1))
printf -v WRONG_SIG 'sha256=%064d' 0
raw_call GET "/api/settings" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $WRONG_TS" -H "X-Signature-256: $WRONG_SIG"
check "401" "Wrong HMAC signature is rejected with 401"

# Tampered body
TAMPER_TS=$((REPLAY_TS + 2))
SIGNED_BODY='{"name":"signed-group"}'
TAMPER_SIG=$(hmac_sign "$MASTER_SECRET" "POST" "/api/groups" "$TAMPER_TS" "$SIGNED_BODY")
raw_call POST "/api/groups" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $TAMPER_TS" -H "X-Signature-256: $TAMPER_SIG" -H "Content-Type: application/json" --data '{"name":"tampered-group"}'
check "401" "Tampered JSON body against valid HMAC is rejected with 401"

# Tampered query string vs OriginalUri + stripped path
Q_TS=$((REPLAY_TS + 3))
Q_SIG=$(hmac_sign "$MASTER_SECRET" "GET" "/api/audit-logs?limit=1" "$Q_TS" "")
raw_call GET "/api/audit-logs?limit=2" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $Q_TS" -H "X-Signature-256: $Q_SIG"
check "401" "Tampered query string vs OriginalUri is rejected with 401"

STRIP_TS=$((REPLAY_TS + 4))
STRIP_SIG=$(hmac_sign "$MASTER_SECRET" "GET" "/auth/me" "$STRIP_TS" "")
raw_call GET "/api/auth/me" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $STRIP_TS" -H "X-Signature-256: $STRIP_SIG"
check "401" "Signature over stripped nested path (/auth/me vs /api/auth/me) is rejected with 401"

# Expired, future, and extreme timestamps
EXPIRED_TS=$((REPLAY_TS - 400))
EXPIRED_SIG=$(hmac_sign "$MASTER_SECRET" "GET" "/api/settings" "$EXPIRED_TS" "")
raw_call GET "/api/settings" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $EXPIRED_TS" -H "X-Signature-256: $EXPIRED_SIG"
check "401" "Expired timestamp (-400s) is rejected with 401"

FUTURE_TS=$((REPLAY_TS + 400))
FUTURE_SIG=$(hmac_sign "$MASTER_SECRET" "GET" "/api/settings" "$FUTURE_TS" "")
raw_call GET "/api/settings" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $FUTURE_TS" -H "X-Signature-256: $FUTURE_SIG"
check "401" "Future timestamp (+400s) is rejected with 401"

EXTREME_TS="-9223372036854775808"
EXTREME_SIG=$(hmac_sign "$MASTER_SECRET" "GET" "/api/settings" "$EXTREME_TS" "")
raw_call GET "/api/settings" -H "X-API-Key: $MASTER_KEY" -H "X-Timestamp: $EXTREME_TS" -H "X-Signature-256: $EXTREME_SIG"
check "401" "Extreme i64::MIN timestamp is rejected with 401 without panic"

# deny_unknown_fields & CRLF injection in names
api_call POST "/api/groups" "$MASTER_KEY" '{"name":"bad-unknown","unexpected_field":1}'
check "400" "Unknown JSON field on POST /api/groups is rejected with 400"

api_call POST "/api/keys" "$MASTER_KEY" '{"name":"esc-key","is_master":true}'
check "400" "Unknown is_master field on POST /api/keys is rejected with 400"

api_call POST "/api/groups" "$MASTER_KEY" '{"name":"evil\r\nmal.example.org"}'
check "400" "CRLF injection in group name is rejected with 400"

api_call POST "/api/endpoints" "$MASTER_KEY" '{"name":"evil\r\nmal.example.com"}'
check "400" "CRLF injection in endpoint name is rejected with 400"

# ── 4. Strict SSRF, Redirects, Archive Bombs, Untrusted XFF & Rate Limiting ──

log_section "4. Secondary Strict Daemon: SSRF, Archive Bombs, Spoofed XFF & Rate Limiting"
start_sec_daemon

# Rejected schemes & SSRF targets
SSRF_LINKLOCAL=$(printf 'http://%s.%s.%s.%s/latest/meta-data/' 169 254 169 254)
SSRF_CGNAT=$(printf 'http://%s.%s.%s.%s/feed.txt' 100 64 0 1)
SSRF_V4MAPPED=$(printf 'http://[::%s:%s.%s.%s.%s]/feed.txt' ffff 127 0 0 1)
SSRF_V4COMPAT=$(printf 'http://[::%s.%s.%s.%s]/feed.txt' 127 0 0 1)
SSRF_6TO4=$(printf 'http://[%s:%s:%s::1]/feed.txt' 2002 7f00 1)
for bad_url in \
    "file:///etc/passwd" \
    "ftp://feeds.example.org/list.txt" \
    "http://[::1]/latest" \
    "http://192.0.2.1/feed.txt" \
    "http://[2001:db8::1]/feed.txt" \
    "$SSRF_LINKLOCAL" \
    "$SSRF_CGNAT" \
    "$SSRF_V4MAPPED" \
    "$SSRF_V4COMPAT" \
    "$SSRF_6TO4" \
    "https://user:pass@feeds.example.org/list.txt" \
    "https://feeds.example.org/\r\nX-Injected: 1" \
    "$MOCK_URL/ssrf-probe.txt"
do
    sec_api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$bad_url\"}"
    check "400" "Strict SSRF/scheme rejects $bad_url with 400"
done

sec_api_call POST "/api/sources/test-fetch" "$MASTER_KEY" '{"source_url":"https://feeds.example.org/list.txt","user_agent":"ua\r\nX-Test: 1"}'
check "400" "CRLF in test-fetch user_agent rejected with 400"

# Verify /ssrf-probe.txt received ZERO upstream requests
HITS_JSON=$(curl -s --max-time 5 "$MOCK_URL/_control/hits")
SSRF_HITS=$(printf '%s' "$HITS_JSON" | jq -r '.["/ssrf-probe.txt"] // 0')
if [ "$SSRF_HITS" == "0" ]; then
    record_pass "SSRF-blocked /ssrf-probe.txt received 0 upstream connections"
else
    record_fail "SSRF-blocked /ssrf-probe.txt received $SSRF_HITS connections!"
fi

# HTTPS -> HTTP redirect downgrade & >5 redirect loop (run on main daemon where 127.0.0.1 upstream is allowed)
api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$HTTPS_MOCK_URL/downgrade\"}"
check "200" "test-fetch HTTPS->HTTP downgrade returns diagnostic 200"
check_jq ".total_domains_count" "0" "HTTPS->HTTP downgrade yields 0 domains"
check_contains "$RESP_BODY" "downgrade" "HTTPS->HTTP downgrade reports downgrade block"

HITS_JSON=$(curl -s --max-time 5 "$MOCK_URL/_control/hits")
DOWNGRADE_HITS=$(printf '%s' "$HITS_JSON" | jq -r '.["/downgrade-target.txt"] // 0')
if [ "$DOWNGRADE_HITS" == "0" ]; then
    record_pass "Downgraded HTTP target received 0 connections"
else
    record_fail "Downgraded HTTP target unexpectedly received $DOWNGRADE_HITS connections"
fi

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/redirect-loop\"}"
check "200" "test-fetch >5 redirect loop returns diagnostic 200"
check_jq ".total_domains_count" "0" "Redirect loop yields 0 domains"
check_contains "$RESP_BODY" "too many redirects" "Redirect loop reports >5 hop rejection"

# Restart sec daemon with ALLOW_PRIVATE_FEED_TARGETS=true + MAX_DECOMPRESSED_BYTES=65536 + FETCH_TIMEOUT_SECONDS=2 + TRUSTED_PROXIES="" + FEED_RATE_LIMIT_MAX_REQUESTS=4
stop_sec_daemon
rm -f "$SEC_DB_PATH"
DATABASE_URL="sqlite://$SEC_DB_PATH?mode=rwc" \
RUST_LOG=info \
SCHEDULER_TICK_SECONDS="86400" \
BIND_HOST="127.0.0.1" \
PORT="$SEC_PORT" \
INITIAL_MASTER_KEY="$MASTER_KEY" \
INITIAL_MASTER_SECRET="$MASTER_SECRET" \
DNS_LIST_ENCRYPTION_KEY="$E2E_ENCRYPTION_KEY" \
TRUSTED_PROXIES="" \
ALLOW_PRIVATE_FEED_TARGETS="true" \
MAX_DECOMPRESSED_BYTES="65536" \
FETCH_TIMEOUT_SECONDS="2" \
FEED_RATE_LIMIT_MAX_REQUESTS="4" \
FEED_RATE_LIMIT_WINDOW_SECONDS="120" \
"$PROJECT_ROOT/target/debug/simply_dns_list" >>"$SEC_DAEMON_LOG" 2>&1 &
SEC_DAEMON_PID=$!
wait_http_200 "simply_dns_list_bounded" "$SEC_BASE_URL/ready" "$SEC_DAEMON_PID" "$SEC_DAEMON_LOG"

for bomb_path in "/oversize.txt" "/bomb.gz" "/bomb.bz2" "/bomb.zip"; do
    sec_api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$bomb_path\"}"
    check "200" "test-fetch archive bomb $bomb_path returns diagnostic 200"
    check_jq ".total_domains_count" "0" "Archive bomb $bomb_path extracts 0 domains"
    check_contains "$RESP_BODY" "MAX_DECOMPRESSED_BYTES" "Archive bomb $bomb_path rejected at MAX_DECOMPRESSED_BYTES"
done

RESP_BODY=$(curl -fsS --max-time 5 "$MOCK_URL/_control/hits")
check_jq 'all(.["/oversize.txt", "/bomb.gz", "/bomb.bz2", "/bomb.zip"]; . == 1)' "true" "Size limits abort on the first attempt for plain and compressed bodies"

# LKG preservation when source transitions to archive bomb
sec_api_call POST "/api/groups" "$MASTER_KEY" '{"name":"bomb-lkg-group","refresh_interval_seconds":600}'
check "201" "Created bomb-lkg-group on bounded daemon"
BOMB_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

sec_api_call POST "/api/groups/$BOMB_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"bomb-switch\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$MOCK_URL/bomb-switch.txt\"}"
check "201" "Created bomb-switch source"
BOMB_SRC_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

sec_api_call POST "/api/groups/$BOMB_GRP_ID/refresh" "$MASTER_KEY"
check "200" "Initial refresh of bomb-switch succeeds"
check_jq ".status" "SUCCESS" "Initial bomb-switch status is SUCCESS"

sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"bomb-lkg-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$BOMB_GRP_ID\"]}"
check "201" "Created bomb-lkg-ep"
BOMB_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

set_mock_mode "bomb"
sec_api_call POST "/api/groups/$BOMB_GRP_ID/refresh" "$MASTER_KEY"
check "200" "Group refresh under 256 KiB archive bomb completes without crash"
check_jq ".status" "DEGRADED" "Group refresh under archive bomb reports DEGRADED"

sec_raw_call GET "/feed/v1/$BOMB_TOKEN/list.txt"
check "200" "Feed still returns 200 OK after archive bomb outage"
check_file_has_line "ok-before-bomb.example.com" "LKG preserves ok-before-bomb.example.com after archive bomb"
check_file_lacks_substr "bomb-1.example.com" "Archive bomb entries never leaked into feed"
set_mock_mode "ok"

# Randomized zip-bomb, many-entry/nested zip, unwanted binary/markup, and misleading-path valid feeds
MANIFEST_JSON=$(curl -fsS --max-time 5 "$MOCK_URL/_control/manifest")
printf '%s' "$MANIFEST_JSON" > "$WORK_DIR/random_manifest.json"
RND_LKG_PATH=$(printf '%s' "$MANIFEST_JSON" | jq -r '.lkg_path')
RND_LKG_DOM=$(printf '%s' "$MANIFEST_JSON" | jq -r '.lkg_domain')

sec_api_call POST "/api/groups" "$MASTER_KEY" '{"name":"rnd-lkg-group","refresh_interval_seconds":600}'
check "201" "Created rnd-lkg-group on bounded daemon"
RND_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

sec_api_call POST "/api/groups/$RND_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"rnd-lkg-src\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$MOCK_URL$RND_LKG_PATH\"}"
check "201" "Created rnd-lkg-src at randomized path $RND_LKG_PATH"
RND_SRC_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

sec_api_call POST "/api/groups/$RND_GRP_ID/refresh" "$MASTER_KEY"
check "200" "Initial refresh of rnd-lkg-src succeeds"
check_jq ".status" "SUCCESS" "Initial rnd-lkg-src status is SUCCESS"

sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"rnd-lkg-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$RND_GRP_ID\"]}"
check "201" "Created rnd-lkg-ep"
RND_EP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
RND_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

# Exercise all randomized zip bombs, many-entry/nested zips, truncations, streaming oversize, and unwanted binaries/markup
RND_HOSTILE_CASES=$(printf '%s' "$MANIFEST_JSON" | jq -r '
    (["chunked_oversize|" + .chunked_oversize.path + "|" + .chunked_oversize.leak]
    + [.bombs[] | .key + "|" + .path + "|" + .leak]
    + [.unwanted[] | .key + "|" + .path + "|" + .leak]) | .[]
')
while IFS='|' read -r hkey hpath hleak; do
    [ -z "$hkey" ] && continue
    sec_api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$hpath\"}"
    check "200" "test-fetch hostile $hkey ($hpath) returns diagnostic 200"
    check_jq ".total_domains_count" "0" "test-fetch hostile $hkey extracts 0 domains"
    check_jq '(.error | type == "string" and length > 0)' "true" "test-fetch hostile $hkey reports error"

    sec_api_call PUT "/api/sources/$RND_SRC_ID" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$hpath\"}"
    check "200" "Pointed rnd-lkg-src to hostile $hkey"
    sec_api_call POST "/api/sources/$RND_SRC_ID/refresh" "$MASTER_KEY"
    check "200" "Live refresh of hostile $hkey completes cleanly"
    check_jq ".status" "DEGRADED" "Live refresh of hostile $hkey records DEGRADED"

    sec_api_call GET "/api/endpoints/$RND_EP_ID/preview?format=onlydomains" "$MASTER_KEY"
    check "200" "Preview stays 200 OK after hostile $hkey"
    check_contains "$RESP_BODY" "$RND_LKG_DOM" "Preview LKG $RND_LKG_DOM preserved after hostile $hkey"
    check_not_contains "$RESP_BODY" "$hleak" "Decoy leak $hleak blocked from preview after $hkey"
    check_not_contains "$RESP_BODY" "libc.so.6" "No ELF string libc.so.6 leaked after $hkey"
done <<< "$RND_HOSTILE_CASES"

sec_raw_call GET "/feed/v1/$RND_TOKEN/onlydomains/list.txt"
check "200" "Live /feed/v1/* stays 200 OK after all 28 hostile bomb/binary/markup runs"
check_file_has_line "$RND_LKG_DOM" "Live /feed/v1/* preserves LKG $RND_LKG_DOM"
check_file_lacks_substr "libc.so.6" "Live /feed/v1/* has zero libc.so.6 leakage"
check_file_lacks_substr "-leak-" "Live /feed/v1/* has zero decoy -leak- domain leakage"

# Exercise all randomized valid multi-format feeds at misleading/extensionless paths
sec_api_call POST "/api/groups" "$MASTER_KEY" '{"name":"rnd-valid-group","refresh_interval_seconds":600}'
check "201" "Created rnd-valid-group on bounded daemon"
RND_VAL_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

RND_VALID_CASES=$(printf '%s' "$MANIFEST_JSON" | jq -r '.valid_feeds[] | .key + "|" + .path + "|" + .domain')
while IFS='|' read -r vkey vpath vdom; do
    [ -z "$vkey" ] && continue
    sec_api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$vpath\"}"
    check "200" "test-fetch randomized $vkey ($vpath) returns 200"
    check_jq ".total_domains_count" "1" "Randomized $vkey extracts 1 domain"
    check_jq "((.exact_sample + .wildcard_sample) | index(\"$vdom\") != null)" "true" "Randomized $vkey extracts $vdom"

    sec_api_call POST "/api/groups/$RND_VAL_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"src-$vkey\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$MOCK_URL$vpath\"}"
    check "201" "Created randomized valid source src-$vkey"
done <<< "$RND_VALID_CASES"

sec_api_call POST "/api/groups/$RND_VAL_GRP_ID/refresh" "$MASTER_KEY"
check "200" "Refreshed rnd-valid-group"
check_jq ".status" "SUCCESS" "rnd-valid-group refresh is SUCCESS"

sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"rnd-valid-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$RND_VAL_GRP_ID\"]}"
check "201" "Created rnd-valid-ep"
RND_VAL_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')
sec_raw_call GET "/feed/v1/$RND_VAL_TOKEN/onlydomains/list.txt"
check "200" "Exported randomized multi-format feed returns 200"
while IFS='|' read -r vkey vpath vdom; do
    [ -z "$vkey" ] && continue
    check_file_has_line "$vdom" "Exported feed contains per-run random $vkey domain ($vdom)"
done <<< "$RND_VALID_CASES"

# Mid-transfer slow body stall timeout (FETCH_TIMEOUT_SECONDS=2) preserves Last-Known-Good
sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"stall-lkg-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$BOMB_GRP_ID\"]}"
check "201" "Created stall-lkg-ep on bounded daemon"
STALL_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

sec_api_call PUT "/api/sources/$BOMB_SRC_ID" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/fault/slow-body-stall\"}"
check "200" "Pointed bomb-switch source to /fault/slow-body-stall"

sec_api_call POST "/api/sources/$BOMB_SRC_ID/refresh" "$MASTER_KEY"
check "200" "Refresh under /fault/slow-body-stall times out cleanly without crash"
check_jq ".status" "DEGRADED" "/fault/slow-body-stall refresh records DEGRADED"

sec_raw_call GET "/ready"
check "200" "Bounded daemon /ready remains 200 OK after slow-body-stall timeout"

sec_raw_call GET "/feed/v1/$STALL_TOKEN/onlydomains/list.txt"
check "200" "Feed endpoint still returns 200 OK after slow-body-stall timeout"
check_file_has_line "ok-before-bomb.example.com" "LKG preserves ok-before-bomb.example.com after slow-body-stall timeout"
check_file_lacks_substr "fault-stall-leak.example.com" "Partial stalled line never enters feed output"

# Slow-loris isolation: a stalled upstream refresh must not block concurrent group refreshes or /feed/v1/* reads.
sec_api_call POST "/api/groups" "$MASTER_KEY" '{"name":"concurrent-fast-group","refresh_interval_seconds":600}'
check "201" "Created concurrent-fast-group on bounded daemon"
CONC_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
sec_api_call POST "/api/groups/$CONC_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"concurrent-fast-src\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$MOCK_URL/fault/seed-lkg.txt\"}"
check "201" "Created concurrent-fast-src"
sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"concurrent-fast-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$CONC_GRP_ID\"]}"
check "201" "Created concurrent-fast-ep"
CONC_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

STALL_BG_STATUS_FILE="$WORK_DIR/stall_bg_status"
STALL_BG_BODY_FILE="$WORK_DIR/stall_bg_body"
rm -f "$STALL_BG_STATUS_FILE" "$STALL_BG_BODY_FILE"
(
    RESP_BODY_FILE="$WORK_DIR/stall_bg_resp_body"
    RESP_HDR_FILE="$WORK_DIR/stall_bg_resp_headers"
    REQ_BODY_FILE="$WORK_DIR/stall_bg_req_body"
    api_call_url "$SEC_BASE_URL" POST "/api/sources/$BOMB_SRC_ID/refresh" "$MASTER_KEY"
    printf '%s' "$RESP_BODY" > "$STALL_BG_BODY_FILE"
    printf '%s' "$RESP_STATUS" > "$STALL_BG_STATUS_FILE"
) &
STALL_BG_PID=$!
sleep 0.4

CONC_START_NS=$(date +%s%N)
sec_api_call POST "/api/groups/$CONC_GRP_ID/refresh" "$MASTER_KEY"
check "200" "Concurrent group refresh completes while another source is stalled"
check_jq ".status" "SUCCESS" "Concurrent group refresh is SUCCESS during upstream stall"
sec_raw_call GET "/feed/v1/$CONC_TOKEN/onlydomains/list.txt"
check "200" "Concurrent /feed/v1 read is served during upstream stall"
check_file_has_line "fault-lkg-anchor.example.com" "Concurrent feed read contains the freshly refreshed domain"
sec_raw_call GET "/feed/v1/$STALL_TOKEN/onlydomains/list.txt"
check "200" "Stalled group's LKG feed is served during its own upstream stall"
check_file_has_line "ok-before-bomb.example.com" "Stalled group's LKG domain stays readable during the stall"
sec_raw_call GET "/ready"
check "200" "/ready stays 200 during upstream stall"
CONC_ELAPSED_MS=$(( ($(date +%s%N) - CONC_START_NS) / 1000000 ))
if kill -0 "$STALL_BG_PID" 2>/dev/null && [ "$CONC_ELAPSED_MS" -lt 1800 ]; then
    record_pass "Concurrent refresh + reads finished in ${CONC_ELAPSED_MS}ms while the stalled refresh was still in flight"
else
    record_fail "Concurrent refresh + reads were serialized behind the stalled upstream (${CONC_ELAPSED_MS}ms or stall already finished)"
fi
wait "$STALL_BG_PID" 2>/dev/null || true
RESP_STATUS=$(cat "$STALL_BG_STATUS_FILE" 2>/dev/null || echo "missing")
RESP_BODY=$(cat "$STALL_BG_BODY_FILE" 2>/dev/null || echo "")
check "200" "Backgrounded stalled refresh finally returns 200"
check_jq ".status" "DEGRADED" "Backgrounded stalled refresh records DEGRADED"

# Spoofed X-Forwarded-For ignored when TRUSTED_PROXIES=""
sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"strict-xff-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"bound_ips\":\"192.0.2.0/24\",\"group_ids\":[\"$BOMB_GRP_ID\"]}"
check "201" "Created bound_ips endpoint on untrusted-proxy daemon"
XFF_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

sec_raw_call GET "/feed/v1/$XFF_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "403" "Spoofed X-Forwarded-For from untrusted peer is ignored and blocked (403)"
check_header_contains "X-Content-Type-Options" "nosniff" "403 feed response includes X-Content-Type-Options: nosniff"

sec_raw_call GET "/feed/v1/$STALL_TOKEN/hosts/list.txt?unexpected=1"
check "400" "StrictQuery rejects unexpected query param on /feed/v1/* with 400"
check_header_contains "X-Content-Type-Options" "nosniff" "400 feed response includes X-Content-Type-Options: nosniff"

sec_raw_call GET "/feed/v1/$STALL_TOKEN/hosts/list.txt"
check "200" "Valid feed response returns 200 for ETag/nosniff check"
check_header_contains "X-Content-Type-Options" "nosniff" "200 feed response includes X-Content-Type-Options: nosniff"
STALL_ETAG=$(awk 'tolower($1) == "etag:" { $1=""; sub(/^ /, ""); sub(/\r$/, ""); print; exit }' "$RESP_HDR_FILE")
sec_raw_call GET "/feed/v1/$STALL_TOKEN/hosts/list.txt" -H "If-None-Match: $STALL_ETAG"
check "304" "Matching If-None-Match returns 304 Not Modified"
check_header_contains "X-Content-Type-Options" "nosniff" "304 feed response includes X-Content-Type-Options: nosniff"

# Burst across all 11 formats succeeds (3 <= 4), 5th same-format hits 429 + Retry-After, 5th bad-token hits 429
for fmt in onlydomains wildcard adblock dnsmasq rpz hosts unbound controld squid squiddot squidguard; do
    case "$fmt" in
        controld) ext="json" ;;
        squid|squiddot) ext="acl" ;;
        squidguard) ext="tar.gz" ;;
        *) ext="txt" ;;
    esac
    for attempt in 1 2 3; do
        sec_raw_call GET "/feed/v1/$BOMB_TOKEN/$fmt/list.$ext"
        if [ "$RESP_STATUS" != "200" ]; then
            record_fail "Burst request #$attempt on $fmt failed with $RESP_STATUS"
            break
        fi
    done
    [ "$RESP_STATUS" == "200" ] && record_pass "Burst 3/4 on format $fmt succeeded (200)"
done

sec_raw_call GET "/feed/v1/$BOMB_TOKEN/onlydomains/list.txt"
check "429" "5th request to same (ip, ep, onlydomains) hits 429"
check_header_ge "Retry-After" 1 "429 response includes Retry-After >= 1"
check_header_contains "X-Content-Type-Options" "nosniff" "429 response includes X-Content-Type-Options: nosniff"

# Verify other format still has headroom (independent bucket)
sec_raw_call GET "/feed/v1/$BOMB_TOKEN/wildcard/list.txt"
check "200" "4th request to independent wildcard bucket still succeeds (200)"

# Bad-token flood hits per-IP 429 (4 hits from previous checks? Let's send until 429 up to 5 requests)
BAD_HIT_429="false"
for idx in 1 2 3 4 5; do
    sec_raw_call GET "/feed/v1/bad-token-probe-$idx/list.txt"
    if [ "$RESP_STATUS" == "429" ]; then
        BAD_HIT_429="true"
        break
    fi
done
if [ "$BAD_HIT_429" == "true" ]; then
    record_pass "Bad-token probe flood hits 429"
    check_header_ge "Retry-After" 1 "Bad-token 429 includes Retry-After >= 1"
else
    record_fail "Bad-token probe flood did not trigger 429"
fi

stop_sec_daemon

# ── 5. Dry-Run Parser Checks & Provisioning on Main Daemon ───────────────────

log_section "5. Dry-Run Parser Checks & Provisioning on Main Daemon"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/fault/empty-body.txt\"}"
check "200" "test-fetch empty upstream response returns diagnostic 200"
check_jq ".http_status" "200" "test-fetch reports the upstream HTTP 200"
check_jq ".total_domains_count" "0" "test-fetch empty upstream response has zero domains"
check_jq ".error" "upstream returned 0 valid domains; verify the feed URL and parser settings or explicitly enable allow_empty" "test-fetch rejects the empty upstream response with the refresh diagnostic"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/fault/empty-body.txt\",\"parser_config_json\":\"{\\\"allow_empty\\\":true}\"}"
check "200" "test-fetch empty upstream response with allow_empty returns 200"
check_jq ".total_domains_count" "0" "test-fetch with allow_empty has zero domains"
check_jq 'has("error") and .error == null' "true" "test-fetch with allow_empty accepts the empty upstream response"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/domains.txt\"}"
check "200" "test-fetch plain domains.txt returns 200"
check_jq ".detected_format" "DOMAINS" "detects DOMAINS format"
check_jq ".exact_domains_count" "2" "parses 2 plain domains"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/wildcard.txt\"}"
check "200" "test-fetch wildcard.txt returns 200"
check_jq ".detected_format" "WILDCARD" "detects WILDCARD format"
check_jq ".wildcard_domains_count" "2" "parses 2 wildcard domains (*.w1 and .w2)"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/hosts.txt\"}"
check "200" "test-fetch hosts.txt returns 200"
check_jq ".detected_format" "HOSTS" "detects HOSTS format"
check_jq ".exact_domains_count" "5" "parses 5 sinkhole hosts across 0.0.0.0, 127.0.0.1, ::1, and :: (multi-host + inline comment) while rejecting localhost/broadcasthost"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/adblock.txt\"}"
check "200" "test-fetch adblock.txt returns 200"
check_jq ".detected_format" "ADBLOCK" "detects ADBLOCK format"
check_jq ".wildcard_domains_count" "2" "extracts 2 adblock domains while skipping @@, ##, /regex/, and \$badfilter"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/dnsmasq.txt\"}"
check "200" "test-fetch dnsmasq.txt returns 200"
check_jq ".detected_format" "DNSMASQ" "detects DNSMASQ format"
check_jq ".wildcard_domains_count" "3" "parses local=/, server=/, and address=/ dnsmasq rules"
check_jq ".skipped_lines_count" "2" "skips dnsmasq server=/x/# default-upstream and server=/x/<ip> forwarders"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/rpz.txt\"}"
check "200" "test-fetch rpz.txt returns 200"
check_jq ".detected_format" "RPZ" "detects RPZ format"
check_jq ".exact_domains_count" "1" "extracts 1 exact RPZ CNAME . rule"
check_jq ".wildcard_domains_count" "1" "extracts 1 wildcard RPZ CNAME . rule"
check_jq ".skipped_lines_count" "1" "skips rpz-passthru. rule"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/unbound.txt\"}"
check "200" "test-fetch unbound.txt returns 200"
check_jq ".detected_format" "UNBOUND" "detects UNBOUND format"
check_jq ".wildcard_domains_count" "4" "extracts unbound always_nxdomain, always_refuse, static, and redirect local-zones"
check_jq ".skipped_lines_count" "3" "skips unbound transparent, inform, and typetransparent local-zones"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/urls.txt\"}"
check "200" "test-fetch urls.txt returns 200"
check_jq ".detected_format" "URLS" "detects URLS format"
check_jq ".exact_domains_count" "4" "extracts https://, hxxps://, schemeless, and literal-space-path URL hosts (port stripped)"
check_jq ".skipped_lines_count" "2" "rejects IPv4-literal and IPv6-literal URLs"
check_jq '([.exact_sample[]] | index("u4.example.com") != null and index("u1.example.com") != null)' "true" "URL host extraction keeps u1 (port 8443 stripped) and u4 (spaces in path)"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/csv.txt\"}"
check "200" "test-fetch csv.txt returns 200"
check_jq ".detected_format" "CSV" "detects RFC 4180 CSV format"
check_jq ".exact_domains_count" "1" "extracts 1 quoted CSV url domain"
check_jq ".exact_sample[0]" "csv-phish.example.com" "CSV selects url column and ignores phish_detail_url"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/json-array.json\"}"
check "200" "test-fetch json-array.json returns 200"
check_jq ".detected_format" "JSON" "detects JSON array format"
check_jq ".exact_domains_count" "2" "extracts 2 domains from JSON array ignoring reference URL"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/json-strings.json\"}"
check "200" "test-fetch json-strings.json returns 200"
check_jq ".detected_format" "JSON" "detects JSON array-of-strings format"
check_jq ".exact_domains_count" "1" "extracts 1 exact domain from JSON array of strings"
check_jq ".wildcard_domains_count" "1" "extracts 1 wildcard domain from JSON array of strings"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/plain-edge.txt\"}"
check "200" "test-fetch plain-edge.txt returns 200"
check_jq ".detected_format" "DOMAINS" "detects DOMAINS format with #, !, ; comments"
check_jq ".exact_domains_count" "3" "plain feed normalizes uppercase, trailing dot, and IDN while skipping #, !, ; comments"
check_jq ".skipped_lines_count" "0" "plain feed comments and blank lines are not counted as skipped"
check_jq '([.exact_sample[]] | sort == ["trailing.edge.example.org","upper.edge.example.com","xn--bcher-kva.edge.example.net"])' "true" "plain feed canonical lowercase, dot-less, punycode output"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/threatfox.json\"}"
check "200" "test-fetch threatfox.json returns 200"
check_jq ".detected_format" "JSON" "detects ThreatFox keyed-map JSON format"
check_jq ".exact_domains_count" "1" "extracts 1 ioc_value domain from keyed map"
check_jq ".skipped_lines_count" "1" "skips IP-literal ioc_value in ThreatFox JSON"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/feed.jsonl\"}"
check "200" "test-fetch feed.jsonl returns 200"
check_jq ".detected_format" "JSON" "detects JSONL format"
check_jq ".exact_domains_count" "1" "extracts 1 exact domain from JSONL"
check_jq ".wildcard_domains_count" "1" "extracts 1 wildcard domain from JSONL"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/feed.txt.gz\"}"
check "200" "test-fetch .gz feed returns 200"
check_jq ".detected_format" "DOMAINS" "detects DOMAINS format after gzip decompression"
check_jq ".exact_domains_count" "1" "extracts 1 domain from .gz archive"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/feed.csv.bz2\"}"
check "200" "test-fetch .bz2 CSV returns 200"
check_jq ".detected_format" "CSV" "detects CSV format after bzip2 decompression"
check_jq ".exact_domains_count" "1" "extracts 1 phish URL domain"
check_jq ".exact_sample[0]" "bz2-phish.example.com" "CSV selects url column (bz2-phish.example.com) and ignores phish_detail_url"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/feed.zip\"}"
check "200" "test-fetch multi-member .zip returns 200"
check_jq ".detected_format" "DOMAINS" "detects DOMAINS format after multi-member zip decompression"
check_jq ".exact_domains_count" "2" "extracts domains across both zip archive members"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/feed-single.zip\"}"
check "200" "test-fetch single-member .zip returns 200"
check_jq ".exact_domains_count" "1" "extracts 1 domain from single-member zip archive"
check_jq ".exact_sample[0]" "zip-single.example.net" "single-member zip yields zip-single.example.net"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/synth/encoding-hazards.txt\"}"
check "200" "test-fetch encoding-hazards.txt returns 200"
check_jq ".detected_format" "DOMAINS" "detects DOMAINS format with UTF-8 BOM, CRLF, Latin-1 comment, and IDNA"
check_jq ".exact_domains_count" "2" "extracts 2 domains including IDNA punycode"
check_jq '([.exact_sample[]] | index("xn--bcher-kva.example.com") != null)' "true" "converts IDNA bücher.example.com to xn--bcher-kva.example.com"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/controld.json\"}"
check "200" "test-fetch controld.json returns 200"
check_jq ".detected_format" "CONTROLD" "detects CONTROLD format"
check_jq ".wildcard_domains_count" "2" "extracts 2 active block rules"
check_jq ".skipped_lines_count" "4" "skips bypass, spoof, redirect, and disabled Control D rules"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/controld-disabled-folder.json\"}"
check "200" "test-fetch disabled Control D folder returns 200"
check_jq ".total_domains_count" "0" "disabled Control D folder yields 0 domains"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/html-error.txt\"}"
check "200" "test-fetch HTML error page returns diagnostic response"
check_jq ".total_domains_count" "0" "HTML error page extracts 0 domains"
check_contains "$RESP_BODY" "[FLAG:UNWANTED_CONTENT_TYPE]" "HTTP text/html is rejected before body analysis"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/poisoned.txt\"}"
check "200" "test-fetch poisoned.txt returns 200"
check_jq ".exact_domains_count" "1" "poisoned.txt retains only poison-survivor.example.com"
check_jq ".exact_sample[0]" "poison-survivor.example.com" "exact_sample[0] is poison-survivor.example.com"
check_jq ".skipped_lines_count" "8" "Poisoned IP aliases, URL IPs, TLDs, local names, and malformed labels are skipped"

# Create primary group + all 21 remote sources (all formats + archives + encodings + poisoned + disabled ControlD folder) + manual
api_call POST "/api/groups" "$MASTER_KEY" '{"name":"core-threats","description":"E2E threat feeds","refresh_interval_seconds":600}'
check "201" "Created list group core-threats"
GROUP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

for spec in \
    "src-domains|$MOCK_URL/domains.txt" \
    "src-wildcard|$MOCK_URL/synth/wildcard.txt" \
    "src-hosts|$MOCK_URL/hosts.txt" \
    "src-adblock|$MOCK_URL/adblock.txt" \
    "src-dnsmasq|$MOCK_URL/synth/dnsmasq.txt" \
    "src-rpz|$MOCK_URL/synth/rpz.txt" \
    "src-unbound|$MOCK_URL/synth/unbound.txt" \
    "src-urls|$MOCK_URL/synth/urls.txt" \
    "src-csv|$MOCK_URL/synth/csv.txt" \
    "src-json-array|$MOCK_URL/synth/json-array.json" \
    "src-threatfox|$MOCK_URL/synth/threatfox.json" \
    "src-jsonl|$MOCK_URL/synth/feed.jsonl" \
    "src-json-strings|$MOCK_URL/synth/json-strings.json" \
    "src-plain-edge|$MOCK_URL/synth/plain-edge.txt" \
    "src-zip-single|$MOCK_URL/feed-single.zip" \
    "src-encoding|$MOCK_URL/synth/encoding-hazards.txt" \
    "src-gz|$MOCK_URL/feed.txt.gz" \
    "src-bz2|$MOCK_URL/feed.csv.bz2" \
    "src-zip|$MOCK_URL/feed.zip" \
    "src-controld|$MOCK_URL/controld.json" \
    "src-poisoned|$MOCK_URL/poisoned.txt"
do
    IFS='|' read -r sname surl <<< "$spec"
    api_call POST "/api/groups/$GROUP_ID/sources" "$MASTER_KEY" "{\"name\":\"$sname\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$surl\"}"
    check "201" "Created REMOTE_URL source $sname"
done

MANUAL_PAYLOAD='{"name":"src-manual","source_kind":"MANUAL","manual_content":"sub.cd-parent.example.org\nexact-parent.example.com\nchild.exact-parent.example.com\nep-exact-allow.example.net\nsub.ep-exact-allow.example.net\n"}'
api_call POST "/api/groups/$GROUP_ID/sources" "$MASTER_KEY" "$MANUAL_PAYLOAD"
check "201" "Created MANUAL source src-manual"

# Verify manual source hydrated BEFORE group refresh
api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"pre-refresh-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$GROUP_ID\"]}"
check "201" "Created temporary pre-refresh endpoint"
PRE_EP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
PRE_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

raw_call GET "/feed/v1/$PRE_TOKEN/list.txt"
check "200" "Manual source is immediately live before group refresh"
check_file_has_line "exact-parent.example.com" "Manual domain present before group refresh"

api_call DELETE "/api/endpoints/$PRE_EP_ID" "$MASTER_KEY"
check "204" "Deleted temporary pre-refresh endpoint"

# Refresh group (1st sync)
api_call POST "/api/groups/$GROUP_ID/refresh" "$MASTER_KEY"
check "200" "Refreshed group core-threats"
check_jq ".status" "SUCCESS" "Group refresh status is SUCCESS"

# Conditional 304 on second refresh of /domains.txt
api_call GET "/api/groups/$GROUP_ID" "$MASTER_KEY"
DOMAINS_SRC_ID=$(printf '%s' "$RESP_BODY" | jq -r '.sources[] | select(.name=="src-domains") | .id')
api_call POST "/api/sources/$DOMAINS_SRC_ID/refresh" "$MASTER_KEY"
check "200" "Second refresh of src-domains returns 200"
check_jq ".status" "NOT_MODIFIED" "src-domains second refresh records NOT_MODIFIED (304 ETag)"

# Global and per-endpoint exclusions
api_call POST "/api/exclusions" "$MASTER_KEY" '{"name":"global-allowlist","is_global":true}'
check "201" "Created global exclusion group"
GLOBAL_EXCL_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call POST "/api/exclusions/$GLOBAL_EXCL_ID/entries" "$MASTER_KEY" '{"domains":["global-allow.example.org"],"match_subdomains":true}'
check "201" "Added global-allow.example.org (match_subdomains=true)"

api_call POST "/api/exclusions" "$MASTER_KEY" '{"name":"endpoint-allowlist","is_global":false}'
check "201" "Created per-endpoint exclusion group"
EP_EXCL_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call POST "/api/exclusions/$EP_EXCL_ID/entries" "$MASTER_KEY" '{"domains":["ep-exact-allow.example.net"],"match_subdomains":false}'
check "201" "Added ep-exact-allow.example.net (match_subdomains=false)"

api_call POST "/api/exclusions/$EP_EXCL_ID/entries" "$MASTER_KEY" '{"domains":["login.cd-parent.example.org"],"match_subdomains":true}'
check "201" "Added a subtree exclusion beneath a Control D wildcard block"

# Create main exporter AND unattached second endpoint (to prove global exclusion applies without explicit link, while ep exclusion stays local)
api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"main-exporter\",\"default_format\":\"onlydomains\",\"dedupe_subdomains_on_plain\":false,\"include_header_comments\":true,\"group_ids\":[\"$GROUP_ID\"],\"exclusion_group_ids\":[\"$EP_EXCL_ID\"]}"
check "201" "Created export endpoint main-exporter"
MAIN_EP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
MAIN_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"global-only-ep\",\"default_format\":\"onlydomains\",\"dedupe_subdomains_on_plain\":false,\"include_header_comments\":false,\"group_ids\":[\"$GROUP_ID\"]}"
check "201" "Created second endpoint with no explicit exclusion_group_ids"
GLOBAL_ONLY_EP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
GLOBAL_ONLY_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

raw_call GET "/feed/v1/$GLOBAL_ONLY_TOKEN/list.txt"
check "200" "Global-only endpoint returns 200"
check_file_lacks_line "global-allow.example.org" "Global exclusion applies automatically even when NOT linked"
check_file_has_line "ep-exact-allow.example.net" "Per-endpoint exclusion does NOT affect unlinked endpoint"

# ── 6. All 11 Formats, Unwanted Token Absence, Toggles, Preview & Rotation ────

log_section "6. All 11 Formats, Unwanted Token Absence, Toggles, Preview & Rotation"

raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt"
check "200" "GET /feed/v1/{token}/list.txt (onlydomains) returns 200"
check_header_contains "Content-Type" "text/plain" "onlydomains returns text/plain"
check_contains "$RESP_BODY" "# Title: simply_dns_list - main-exporter" "include_header_comments=true emits # Title header"

# Positive membership across all 15+ ingested file types & encodings
for good_dom in \
    "plain1.example.com" \
    "plain2.example.org" \
    "w1.example.com" \
    "w2.example.org" \
    "hosts1.example.com" \
    "hosts2.example.org" \
    "hosts3.example.net" \
    "hosts4.example.test" \
    "hosts5.example.com" \
    "abp-wild.example.com" \
    "masq1.example.com" \
    "masq2.example.org" \
    "masq3.example.net" \
    "rpz1.example.com" \
    "rpz2.example.org" \
    "unb.example.com" \
    "unb-refuse.example.org" \
    "unb-static.example.net" \
    "unb-redirect.example.test" \
    "u1.example.com" \
    "u4.example.com" \
    "u2.example.org" \
    "u3.example.net" \
    "csv-phish.example.com" \
    "json-arr1.example.com" \
    "json-arr2.example.net" \
    "tfox1.example.com" \
    "jsonl1.example.com" \
    "jsonl2.example.org" \
    "jstr1.example.com" \
    "jstr2.example.test" \
    "upper.edge.example.com" \
    "trailing.edge.example.org" \
    "xn--bcher-kva.edge.example.net" \
    "zip-single.example.net" \
    "bom-crlf.example.com" \
    "xn--bcher-kva.example.com" \
    "gz-threat.example.net" \
    "bz2-phish.example.com" \
    "zip-threat.example.test" \
    "zip-member2.example.org" \
    "cd-wild.example.com" \
    "cd-parent.example.org" \
    "sub.cd-parent.example.org" \
    "poison-survivor.example.com" \
    "exact-parent.example.com" \
    "child.exact-parent.example.com" \
    "sub.ep-exact-allow.example.net"
do
    check_file_has_line "$good_dom" "onlydomains contains $good_dom"
done

# Unwanted / hostile token absence (exact-line checks for bare TLDs & exact-only exclusions, substring checks for everything else)
for bad_line in \
    "localhost" \
    "ip6-localhost" \
    "broadcasthost" \
    "0.0.0.0" \
    "com" \
    "net" \
    "arpa" \
    "-bad.example.com" \
    "bad-.example.com" \
    "bad_under.example.com" \
    "global-allow.example.org" \
    "ep-exact-allow.example.net" \
    "forward.example.test" \
    "forward-ip.example.test" \
    "unb-transparent.example.com" \
    "unb-inform.example.org" \
    "unb-typetransparent.example.net"
do
    check_file_lacks_line "$bad_line" "onlydomains excludes unwanted line '$bad_line'"
done

for bad_tok in \
    "localhost" \
    "ip6-localhost" \
    "broadcasthost" \
    "0.0.0.0" \
    "192.0.2.77" \
    "192.0.2.50" \
    "192.0.2.88" \
    "192.0.2.99" \
    "arpa" \
    "-bad.example.com" \
    "bad-.example.com" \
    "bad_under.example.com" \
    "phishtank.example.org" \
    "ref.example.org" \
    "passthru.example.net" \
    "cd-bypass.example.net" \
    "cd-spoof.example.net" \
    "cd-redirect.example.net" \
    "cd-disabled.example.test" \
    "cd-folder-disabled.example.com" \
    "v6-rejected.sh" \
    "UPPER.Edge.Example.COM" \
    "allowed.example.com" \
    "ad-box" \
    "badfilter-rule.example.net" \
    "global-allow.example.org" \
    "login.cd-parent.example.org" \
    "cf-browser-verification" \
    "<script"
do
    check_file_lacks_substr "$bad_tok" "onlydomains excludes unwanted token '$bad_tok'"
done

# ETag & 304
FEED_ETAG=$(awk 'tolower($1) == "etag:" { sub(/\r$/, "", $2); print $2 }' "$RESP_HDR_FILE")
raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt" -H "If-None-Match: $FEED_ETAG"
check "304" "Matching If-None-Match returns 304 Not Modified"

# Resolver and cloud formats via leaf, tagged, and query routes.
for fmt in onlydomains wildcard adblock dnsmasq rpz hosts unbound; do
    raw_call GET "/feed/v1/$MAIN_TOKEN/$fmt.txt"
    check "200" "Short leaf /$fmt.txt returns 200"
    raw_call GET "/feed/v1/$MAIN_TOKEN/$fmt/list.txt"
    check "200" "Tagged route /$fmt/list.txt returns 200"
    raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt?format=$fmt"
    check "200" "Query override /list.txt?format=$fmt returns 200"
done

raw_call GET "/feed/v1/$MAIN_TOKEN/wildcard/list.txt"
check_file_has_line "*.exact-parent.example.com" "wildcard renders *.exact-parent.example.com"
check_file_lacks_substr "child.exact-parent.example.com" "wildcard folds child.exact-parent.example.com"
check_file_lacks_substr "login.cd-parent.example.org" "Wildcard omits the excluded subtree"
check_file_has_line "*.cd-parent.example.org" "Wildcard Cas B retains parent wildcard when companion exceptions.txt is available"
check_file_lacks_line "*.sub.cd-parent.example.org" "Wildcard Cas B folds explicit child into *.cd-parent.example.org"

raw_call GET "/feed/v1/$MAIN_TOKEN/adblock/list.txt"
check_file_has_line "[Adblock Plus]" "adblock includes [Adblock Plus]"
check_file_has_line "||exact-parent.example.com^" "adblock renders ||exact-parent.example.com^"
check_file_lacks_substr "child.exact-parent.example.com" "adblock folds child.exact-parent.example.com"
check_file_has_line "@@||login.cd-parent.example.org^" "adblock bypasses the excluded child"
check_file_lacks_substr "@@||ep-exact-allow.example.net^" "adblock omits a directly excluded rule without a blocked ancestor"

raw_call GET "/feed/v1/$MAIN_TOKEN/dnsmasq/list.txt"
check_file_has_line "local=/exact-parent.example.com/" "dnsmasq renders local=/exact-parent.example.com/"
check_file_has_line "server=/login.cd-parent.example.org/#" "dnsmasq forwards the excluded child normally"

raw_call GET "/feed/v1/$MAIN_TOKEN/rpz/list.txt"
check_file_has_line "\$TTL 3600" "rpz includes \$TTL 3600"
check_file_has_line "exact-parent.example.com CNAME ." "rpz includes apex CNAME ."
check_file_has_line "*.exact-parent.example.com CNAME ." "rpz includes wildcard CNAME ."
check_file_lacks_line "ep-exact-allow.example.net CNAME ." "rpz omits an exact-only exclusion"
check_file_has_line "*.ep-exact-allow.example.net CNAME ." "rpz preserves descendants of an exact-only exclusion"
check_file_has_line "rpz1.example.com CNAME ." "RPZ preserves an upstream apex-only block"
check_file_lacks_line "*.rpz1.example.com CNAME ." "RPZ emits no wildcard for an upstream apex-only block"
check_file_has_line "*.rpz2.example.org CNAME ." "RPZ preserves an upstream wildcard-only block"
check_file_lacks_line "rpz2.example.org CNAME ." "RPZ emits no apex for an upstream wildcard-only block"
check_file_has_line "login.cd-parent.example.org CNAME rpz-passthru." "rpz bypasses the excluded child"
check_file_has_line "*.login.cd-parent.example.org CNAME rpz-passthru." "rpz bypasses its descendants"

raw_call GET "/feed/v1/$MAIN_TOKEN/hosts/list.txt"
check_file_has_line "0.0.0.0 child.exact-parent.example.com" "hosts preserves child when dedupe=false"
check_file_has_line "0.0.0.0 sub.cd-parent.example.org" "hosts preserves an explicit child under a wildcard parent"
check_file_lacks_substr "login.cd-parent.example.org" "hosts omits bypass directives"

raw_call GET "/feed/v1/$MAIN_TOKEN/unbound/list.txt"
check_file_has_line 'local-zone: "exact-parent.example.com." always_nxdomain' "unbound renders local-zone always_nxdomain"
check_file_has_line 'local-zone: "login.cd-parent.example.org." transparent' "unbound bypasses the excluded child"

for cd_path in "/feed/v1/$MAIN_TOKEN/controld.json" "/feed/v1/$MAIN_TOKEN/controld/list.json" "/feed/v1/$MAIN_TOKEN/list.json?format=controld"; do
    raw_call GET "$cd_path"
    check "200" "Control D JSON route returns 200"
    check_header_contains "Content-Type" "application/json" "Control D returns application/json"
    check_file_lacks_substr "#" "Control D JSON NEVER contains # comment headers"
    check_jq ".group.group" "main-exporter" "Control D group.group matches endpoint name"
    check_jq ".group.action" "null" "Mixed Control D folder uses per-rule actions"
    check_jq '([.rules[].PK] | index("exact-parent.example.com") != null)' "true" "Control D contains exact-parent.example.com"
    check_jq '([.rules[].PK] | index("child.exact-parent.example.com") == null)' "true" "Control D folds child.exact-parent.example.com"
    check_jq '([.rules[] | select(.action.do == 1)] == [{"PK":"login.cd-parent.example.org","action":{"do":1,"status":1}}])' "true" "Control D emits the native enabled bypass rule"
    check_jq '([.rules[] | select(.PK != "login.cd-parent.example.org") | .action] | all(.do == 0 and .status == 1))' "true" "Other Control D rules are enabled blocks"
done

for mismatch in controld/list.txt hosts/list.json controld.txt hosts.json list.json "list.txt?format=controld" "list.json?format=hosts"; do
    raw_call GET "/feed/v1/$MAIN_TOKEN/$mismatch"
    check "404" "Mismatched extension on $mismatch returns 404"
done

log_section "6S. Squid ACLs, SquidGuard categories, snapshot floor, and atomic export"

for arch in tar tar.gz tgz; do
    api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/stage6s.$arch\",\"parser_mode\":\"DOMAINS\"}"
    check "200" "UT1 test-fetch accepts .$arch"
    check_jq '.error' 'null' "UT1 skips descriptive and binary documentation in .$arch"
    check_jq '.total_domains_count' '12' "UT1 .$arch parses only the domains member"
done

api_call POST "/api/groups" "$MASTER_KEY" '{"name":"Category A"}'
check "201" "Created first SquidGuard category"
SQUID_GROUP_A=$(jq -r '.id' "$RESP_BODY_FILE")
api_call POST "/api/groups" "$MASTER_KEY" '{"name":"../Category B!"}'
check "201" "Created second category with punctuation to sanitize"
SQUID_GROUP_B=$(jq -r '.id' "$RESP_BODY_FILE")
api_call POST "/api/groups/$SQUID_GROUP_A/sources" "$MASTER_KEY" "{\"name\":\"UT1 category\",\"source_url\":\"$MOCK_URL/stage6s.tar.gz\",\"parser_mode\":\"DOMAINS\",\"parser_config_json\":\"{\\\"min_domains\\\":12,\\\"allow_empty\\\":true,\\\"allow_shrink\\\":true}\"}"
check "201" "Created UT1 source with a 12-domain floor"
SQUID_SOURCE=$(jq -r '.id' "$RESP_BODY_FILE")
api_call POST "/api/sources/$SQUID_SOURCE/refresh" "$MASTER_KEY"
check_jq '.status' 'SUCCESS' "UT1 seed meets min_domains exactly"
api_call POST "/api/groups/$SQUID_GROUP_B/sources" "$MASTER_KEY" '{"name":"Second category source","source_kind":"MANUAL","manual_content":"other.example.test\nsub.example.com\n"}'
check "201" "Seeded a second category with an independently retained child"
SQUID_MANUAL_SOURCE=$(jq -r '.id' "$RESP_BODY_FILE")

api_call POST "/api/exclusions" "$MASTER_KEY" '{"name":"Squid exemptions"}'
check "201" "Created scoped Squid exemption group"
SQUID_EXCL=$(jq -r '.id' "$RESP_BODY_FILE")
api_call POST "/api/exclusions/$SQUID_EXCL/entries" "$MASTER_KEY" '{"domain":"app.example.org","match_subdomains":true}'
check "201" "Excluded app.example.org subtree"
api_call POST "/api/exclusions/$SQUID_EXCL/entries" "$MASTER_KEY" '{"domain":"exact.example.org","match_subdomains":false}'
check "201" "Excluded exact.example.org apex"

SQUID_LINKS="\"group_ids\":[\"$SQUID_GROUP_A\",\"$SQUID_GROUP_B\"],\"exclusion_group_ids\":[\"$SQUID_EXCL\"]"
api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"Squid ACL\",\"default_format\":\"opnsense-squid\",$SQUID_LINKS}"
check "201" "Created OPNsense Squid endpoint"
SQUID_EP=$(jq -r '.id' "$RESP_BODY_FILE")
SQUID_TOKEN=$(jq -r '.token_secret' "$RESP_BODY_FILE")
check_jq '.format_paths | length' '11' "Issued URLs for 11 formats"
check_jq '.feed_path | split("/")[-1]' 'list.acl' "Advertised Squid default .acl"
check_jq '.format_paths.squidguard | split("/")[-1]' 'squidguard.tar.gz' "Advertised SquidGuard .tar.gz override"
api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"Dotted ACL\",\"default_format\":\"dstdomain\",$SQUID_LINKS}"
check "201" "Created native leading-dot ACL endpoint"
check_jq '.feed_path | split("/")[-1]' 'list.acl' "Advertised SquidDot default .acl"
SQUID_DOT_TOKEN=$(jq -r '.token_secret' "$RESP_BODY_FILE")
api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"License\",\"default_format\":\"ut1\",$SQUID_LINKS}"
check "201" "Created SquidGuard endpoint with a reserved filename"
check_jq '.feed_path | split("/")[-1]' 'list.tar.gz' "Advertised SquidGuard default .tar.gz"
SQUIDGUARD_TOKEN=$(jq -r '.token_secret' "$RESP_BODY_FILE")

raw_call GET "/feed/v1/$SQUID_TOKEN/list.acl"
check "200" "Squid default route downloads a bare ACL"
check_header_contains "Content-Type" "text/plain; charset=utf-8" "Squid ACL Content-Type"
check_header_contains "Content-Disposition" 'inline; filename="squid-acl.acl"' "Squid ACL inline safe filename"
SQUID_BARE_ETAG=$(awk 'tolower($1) == "etag:" { sub(/\r$/, "", $2); print $2 }' "$RESP_HDR_FILE")
cp "$RESP_BODY_FILE" "$WORK_DIR/squid-bare.acl"
for route in squid.acl squid/list.acl opnsense-squid.domains squid-acl/list.domains squidacl.acl 'list.acl?format=squid'; do
    raw_call GET "/feed/v1/$SQUID_TOKEN/$route"
    check "200" "Squid downloads through $route"
done
raw_call GET "/feed/v1/$SQUID_TOKEN/squid/list.acl?leading_dot=true" -H "If-None-Match: $SQUID_BARE_ETAG"
check "200" "Bare Squid validator never returns 304 for the leading-dot variant"
SQUID_DOT_ETAG=$(awk 'tolower($1) == "etag:" { sub(/\r$/, "", $2); print $2 }' "$RESP_HDR_FILE")
cp "$RESP_BODY_FILE" "$WORK_DIR/squid-dot.acl"
raw_call GET "/feed/v1/$SQUID_TOKEN/squid/list.acl?leading_dot=true" -H "If-None-Match: $SQUID_DOT_ETAG"
check "304" "The leading-dot variants have their own validator"
raw_call GET "/feed/v1/$SQUID_TOKEN/squid/list.acl?leading_dot=false" -H "If-None-Match: $SQUID_BARE_ETAG"
check "304" "Explicit false reuses the bare validator"
for route in list.acl list.domains 'squiddot/list.acl?leading_dot=true' dstdomain.domains squid-dot/list.acl 'list.acl?format=squid_dstdomain'; do
    raw_call GET "/feed/v1/$SQUID_DOT_TOKEN/$route"
    check "200" "SquidDot downloads through $route"
    if cmp -s "$RESP_BODY_FILE" "$WORK_DIR/squid-dot.acl"; then
        record_pass "SquidDot always matches the leading-dot ACL content"
    else
        record_fail "SquidDot content did not match $route"
    fi
done
raw_call GET "/feed/v1/$SQUID_DOT_TOKEN/squiddot/list.acl?leading_dot=false"
check "400" "SquidDot rejects a false leading_dot query"
for ext in txt pdf doc json; do
    for route in "list.$ext" "squid.$ext" "squid/list.$ext" "squiddot/list.$ext" "squidguard/list.$ext"; do
        raw_call GET "/feed/v1/$SQUID_TOKEN/$route"
        check "404" "Squid-family route rejects $route after authorization"
    done
done
api_call PUT "/api/endpoints/$SQUID_EP" "$MASTER_KEY" '{"bound_ips":"192.0.2.1"}'
check "200" "Restricted Squid endpoint client IP"
raw_call GET "/feed/v1/$SQUID_TOKEN/squid/list.pdf?leading_dot=invalid"
check "403" "Squid IP denial precedes invalid extension and query"
api_call PUT "/api/endpoints/$SQUID_EP" "$MASTER_KEY" '{"bound_ips":""}'
check "200" "Cleared Squid endpoint IP restriction"

for route in list.tar.gz squidguard.tar.gz squidguard/list.tar.gz ut1/list.tar.gz 'list.tar.gz?format=squid_guard'; do
    raw_call GET "/feed/v1/$SQUIDGUARD_TOKEN/$route"
    check "200" "SquidGuard downloads through $route"
    check_header_contains "Content-Type" "application/gzip" "SquidGuard archive Content-Type"
    check_header_contains "Content-Disposition" 'attachment; filename="blocklist.tar.gz"' "SquidGuard uses a safe attachment filename"
done
cp "$RESP_BODY_FILE" "$WORK_DIR/squidguard.tar.gz"

if python3 - "$WORK_DIR" <<'PY_SQUID_VALIDATE'
from pathlib import Path
import ipaddress
import re
import sys
import tarfile

root = Path(sys.argv[1])
label = rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
fqdn = re.compile(label + rb"(?:\." + label + rb")+")

def validate(body, dotted=False):
    assert body.endswith(b"\n") and b"\n\n" not in body
    assert not any(token in body for token in (b"#", b";", b"/", b"|", b":", b" ", b"\r", b"\xef\xbb\xbf"))
    raw = body[:-1].split(b"\n")
    assert all(line.startswith(b".") == dotted for line in raw)
    names = [line[1:] if dotted else line for line in raw]
    assert all(len(line) <= 253 and fqdn.fullmatch(line) for line in names)
    keys = [tuple(reversed(name.split(b"."))) for name in names]
    assert keys == sorted(set(keys)), keys
    # In reverse-label order, descendants are contiguous and a parent heads its subtree.
    assert all(right[:len(left)] != left for left, right in zip(keys, keys[1:]))
    for name in names:
        try:
            ipaddress.ip_address(name.decode("ascii"))
        except ValueError:
            continue
        raise AssertionError(f"raw IP in ACL: {name!r}")
    return names

bare = validate((root / "squid-bare.acl").read_bytes())
dotted = validate((root / "squid-dot.acl").read_bytes(), dotted=True)
assert bare == dotted == [
    b"example.com", b"z.a.example.net", b"a.z.example.net",
    b"under.exact.example.org", b"safe.example.org",
    b"other.example.test", b"xn--bcher-kva.example.test",
], bare

with tarfile.open(root / "squidguard.tar.gz", mode="r:gz") as archive:
    assert archive.getnames() == ["second-category-source/domains", "ut1-category/domains"]
    for member in archive:
        assert member.isfile()
        content = archive.extractfile(member)
        assert content is not None
        actual = validate(content.read())
        expected = ([name for name in bare if name != b"other.example.test"]
                    if member.name == "ut1-category/domains" else
                    [b"sub.example.com", b"other.example.test"])
        assert actual == expected
assert (root / "exports/squid-acl.acl").read_bytes() == (root / "squid-bare.acl").read_bytes()
assert (root / "exports/dotted-acl.acl").read_bytes() == (root / "squid-dot.acl").read_bytes()
assert (root / "exports/blocklist.tar.gz").read_bytes() == (root / "squidguard.tar.gz").read_bytes()
PY_SQUID_VALIDATE
then
    record_pass "Python verified strict FQDNs, splay safety, exclusions, USTAR member contents, and disk export bytes"
else
    record_fail "Python Squid payload and disk export validation"
fi

if command -v squid >/dev/null 2>&1; then
    cat > "$WORK_DIR/squid.conf" <<EOF_SQUID
visible_hostname proxy.example.test
http_port 127.0.0.1:3128
pid_filename none
cache_log $WORK_DIR/squid-cache.log
acl bare dstdomain "$WORK_DIR/squid-bare.acl"
acl dotted dstdomain "$WORK_DIR/squid-dot.acl"
http_access deny all
EOF_SQUID
    # ssl::server_name is exposed by OpenSSL-enabled builds.
    if squid -v 2>&1 | grep -Eq -- '--with-openssl|--enable-ssl'; then
        printf 'acl tls_hosts ssl::server_name "%s/squid-dot.acl"\n' "$WORK_DIR" >> "$WORK_DIR/squid.conf"
    fi
    if squid -k parse -f "$WORK_DIR/squid.conf" >"$WORK_DIR/squid-parse.log" 2>&1 &&
        ! grep -Eqi 'WARNING|FATAL|subdomain of' "$WORK_DIR/squid-parse.log"; then
        record_pass "Squid parses the bare and dotted ACLs without overlap warnings"
    else
        cat "$WORK_DIR/squid-parse.log" >&2
        record_fail "squid -k parse"
    fi
else
    log "Squid executable unavailable. Python performed the unconditional ACL checks."
fi

api_call PUT "/api/sources/$SQUID_SOURCE" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/stage6s-small.txt\"}"
check "200" "Changed source URL while retaining the configured minimum"
api_call POST "/api/sources/$SQUID_SOURCE/refresh" "$MASTER_KEY"
check_jq '.status' 'DEGRADED' "Below-minimum remote refresh preserves LKG"
check_jq '.error_message' 'found 1 valid domains, below min_domains (12)' "Source minimum counts after protected suffix filtering"
raw_call GET "/feed/v1/$SQUID_TOKEN/list.acl" -H "If-None-Match: $SQUID_BARE_ETAG"
check "304" "Rejected refresh preserves the served ACL and validator"
if cmp -s "$WORK_DIR/squid-bare.acl" "$WORK_DIR/exports/squid-acl.acl"; then
    record_pass "Rejected refresh preserves the local ACL"
else
    record_fail "Rejected refresh changed the local ACL"
fi

if ln "$WORK_DIR/exports/squid-acl.acl" "$WORK_DIR/previous-export.acl"; then
    api_call PUT "/api/sources/$SQUID_MANUAL_SOURCE" "$MASTER_KEY" '{"manual_content":"next-stage6s.example.test\nother.example.test\nsub.example.com\n"}'
    check "200" "Updated a linked source to trigger local export replacement"
    if cmp -s "$WORK_DIR/previous-export.acl" "$WORK_DIR/squid-bare.acl" &&
        [ ! "$WORK_DIR/previous-export.acl" -ef "$WORK_DIR/exports/squid-acl.acl" ] &&
        grep -Fxq 'next-stage6s.example.test' "$WORK_DIR/exports/squid-acl.acl" &&
        [ "$(find "$WORK_DIR/exports" -mindepth 1 -maxdepth 1 | wc -l)" -eq 3 ]; then
        record_pass "Recompile atomically replaces the disk export and leaves no temporary files"
    else
        record_fail "Recompile did not replace the export atomically"
    fi
else
    record_fail "Could not retain old export inode for atomic replacement check"
fi

# Malformed query/path format checks
raw_call GET "/feed/v1/nonexistent-token-000/list.txt"
check "404" "Wrong feed token returns 404"

raw_call GET "/feed/v1/$MAIN_TOKEN/rpz.txt?format=hosts"
check "400" "Conflicting /rpz.txt?format=hosts returns 400"

raw_call GET "/feed/v1/$MAIN_TOKEN/rpz/list.txt?format=hosts"
check "400" "Conflicting /rpz/list.txt?format=hosts returns 400"

raw_call GET "/feed/v1/$MAIN_TOKEN/unknownfmt.txt"
check "400" "Unknown format tag /unknownfmt.txt returns 400"

raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt?bogus=1"
check "400" "Unknown query parameter ?bogus=1 returns 400"

# Toggleable flags live: dedupe_subdomains_on_plain=true + include_header_comments=false
api_call PUT "/api/endpoints/$MAIN_EP_ID" "$MASTER_KEY" '{"dedupe_subdomains_on_plain":true,"include_header_comments":false}'
check "200" "Toggled dedupe_subdomains_on_plain=true and include_header_comments=false"

raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt"
check "200" "onlydomains returns 200 after toggle"
check_file_has_line "exact-parent.example.com" "onlydomains keeps parent when dedupe=true"
check_file_lacks_line "child.exact-parent.example.com" "onlydomains absorbs child when dedupe=true"
check_file_lacks_line "sub.cd-parent.example.org" "onlydomains folds the explicit child under a wildcard parent when dedupe=true"
check_file_lacks_substr "#" "include_header_comments=false omits # comment headers"

raw_call GET "/feed/v1/$MAIN_TOKEN/hosts/list.txt"
check "200" "hosts returns 200 after toggle"
check_file_has_line "0.0.0.0 exact-parent.example.com" "hosts keeps parent when dedupe=true"
check_file_has_line "0.0.0.0 child.exact-parent.example.com" "hosts keeps explicit child subdomain even when dedupe=true"
check_file_lacks_line "0.0.0.0 global-allow.example.org" "hosts omits excluded domain"
check_file_lacks_substr "#" "hosts omits # headers when include_header_comments=false"

raw_call GET "/feed/v1/$MAIN_TOKEN/wildcard/list.txt"
check_file_has_line "*.cd-parent.example.org" "Wildcard Cas B still retains parent wildcard with plain deduplication enabled"
check_file_lacks_line "*.sub.cd-parent.example.org" "Wildcard Cas B still folds child into *.cd-parent.example.org"

# Control D remains clean JSON with comments toggled either way
raw_call GET "/feed/v1/$MAIN_TOKEN/controld/list.json"
check "200" "controld remains valid JSON with comments=false"
check_file_lacks_substr "#" "controld has no # comments"

# Re-enable comments & keep dedupe=false for preview/hydration checks
api_call PUT "/api/endpoints/$MAIN_EP_ID" "$MASTER_KEY" '{"dedupe_subdomains_on_plain":false,"include_header_comments":true}'
check "200" "Restored dedupe=false and include_header_comments=true"

log_section "6W. Exclusion Sources, Companion Exceptions, Standalone Mode, and Conditional/Gzip HTTP"

# Cas B: companion exceptions.txt
for exc_route in onlydomains/exceptions.txt wildcard/exceptions.txt exceptions.txt; do
    raw_call GET "/feed/v1/$MAIN_TOKEN/$exc_route"
    check "200" "Companion $exc_route returns 200"
    check_file_has_line "login.cd-parent.example.org" "$exc_route exposes effective Cas B exception"
    check_file_lacks_line "global-allow.example.org" "$exc_route omits non-ancestor global exclusion"
    check_file_lacks_line "ep-exact-allow.example.net" "$exc_route omits exact-only exclusion without blocked ancestor"
done

for bad_exc in hosts/exceptions.txt rpz/exceptions.txt adblock/exceptions.txt; do
    raw_call GET "/feed/v1/$MAIN_TOKEN/$bad_exc"
    check "404" "Unsupported companion $bad_exc returns 404"
done

api_call PUT "/api/endpoints/$MAIN_EP_ID" "$MASTER_KEY" '{"bound_ips":"192.0.2.1"}'
check "200" "Restricted main-exporter client IP for 403-before-404 check"
raw_call GET "/feed/v1/$MAIN_TOKEN/hosts/exceptions.txt"
check "403" "IP denial (403) precedes unsupported exceptions.txt format (404)"
api_call PUT "/api/endpoints/$MAIN_EP_ID" "$MASTER_KEY" '{"bound_ips":""}'
check "200" "Cleared main-exporter client IP restriction"

# Cas C: ?mode=standalone
raw_call GET "/feed/v1/$MAIN_TOKEN/wildcard/list.txt?mode=standalone"
check "200" "wildcard?mode=standalone returns 200"
check_file_has_line "cd-parent.example.org" "wildcard?mode=standalone retains bare apex cd-parent.example.org"
check_file_lacks_line "*.cd-parent.example.org" "wildcard?mode=standalone omits *.cd-parent.example.org"
check_file_has_line "*.sub.cd-parent.example.org" "wildcard?mode=standalone retains safe child *.sub.cd-parent.example.org"
check_file_lacks_substr "login.cd-parent.example.org" "wildcard?mode=standalone omits excluded subtree"

raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt?mode=standalone"
check "200" "onlydomains?mode=standalone returns 200"
check_file_lacks_line "cd-parent.example.org" "onlydomains?mode=standalone omits unsafe apex cd-parent.example.org"
check_file_has_line "sub.cd-parent.example.org" "onlydomains?mode=standalone retains safe child sub.cd-parent.example.org"
check_file_lacks_substr "login.cd-parent.example.org" "onlydomains?mode=standalone omits excluded subtree"

raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt?mode=bogus"
check "400" "Invalid ?mode=bogus returns 400"
raw_call GET "/feed/v1/$MAIN_TOKEN/hosts/list.txt?mode=standalone"
check "400" "Unsupported hosts?mode=standalone returns 400"
raw_call GET "/feed/v1/$MAIN_TOKEN/wildcard/exceptions.txt?mode=standalone"
check "400" "exceptions.txt?mode=standalone returns 400"

# Conditional HTTP (Last-Modified, Vary, Cache-Control, 304) & Pre-Compressed Gzip Cache
raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt"
check "200" "Baseline fetch for conditional/gzip headers returns 200"
check_header_contains "Last-Modified" "GMT" "Feed response includes Last-Modified HTTP-date"
check_header_contains "Vary" "Accept-Encoding" "Feed response includes Vary: Accept-Encoding"
check_header_contains "Cache-Control" "private, no-cache" "Feed response includes Cache-Control: private, no-cache"
check_header_absent "Content-Encoding" "Uncompressed request has no Content-Encoding"
cp "$RESP_BODY_FILE" "$WORK_DIR/plain_uncompressed.txt"
FEED_ETAG_6W=$(awk 'tolower($1) == "etag:" { sub(/\r$/, "", $2); print $2 }' "$RESP_HDR_FILE")
FEED_LM_6W=$(awk 'tolower($1) == "last-modified:" { $1=""; sub(/^ /, ""); sub(/\r$/, ""); print; exit }' "$RESP_HDR_FILE")

raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt" -H "If-None-Match: $FEED_ETAG_6W"
check "304" "If-None-Match returns 304 Not Modified"
raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt" -H "If-Modified-Since: $FEED_LM_6W"
check "304" "If-Modified-Since without If-None-Match returns 304 Not Modified"

raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt" -H "Accept-Encoding: gzip"
check "200" "Accept-Encoding: gzip returns 200"
check_header_contains "Content-Encoding" "gzip" "Accept-Encoding: gzip returns Content-Encoding: gzip"
check_header_contains "Vary" "Accept-Encoding" "Gzip response includes Vary: Accept-Encoding"
if gzip -dc "$RESP_BODY_FILE" > "$WORK_DIR/plain_decompressed.txt" 2>/dev/null && cmp -s "$WORK_DIR/plain_uncompressed.txt" "$WORK_DIR/plain_decompressed.txt"; then
    record_pass "Gzip payload decompresses identically to uncompressed feed"
else
    record_fail "Gzip payload decompression mismatch"
fi

raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt" -H "Accept-Encoding: gzip;q=0"
check "200" "Accept-Encoding: gzip;q=0 returns 200"
check_header_absent "Content-Encoding" "Accept-Encoding: gzip;q=0 returns uncompressed response"
check_file_has_line "plain1.example.com" "Uncompressed q=0 body is plain text"

raw_call GET "/feed/v1/$SQUIDGUARD_TOKEN/list.tar.gz" -H "Accept-Encoding: gzip"
check "200" "SquidGuard archive with Accept-Encoding: gzip returns 200"
check_header_contains "Content-Type" "application/gzip" "SquidGuard keeps application/gzip Content-Type"
check_header_absent "Content-Encoding" "SquidGuard .tar.gz never sets Content-Encoding: gzip"

# Mutation invalidates ETag
api_call PUT "/api/endpoints/$MAIN_EP_ID" "$MASTER_KEY" '{"include_header_comments":false}'
check "200" "Mutated main-exporter include_header_comments=false"
raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt" -H "If-None-Match: $FEED_ETAG_6W"
check "200" "Endpoint mutation invalidates prior ETag (returns 200 instead of 304)"
NEW_ETAG_6W=$(awk 'tolower($1) == "etag:" { sub(/\r$/, "", $2); print $2 }' "$RESP_HDR_FILE")
if [ -n "$NEW_ETAG_6W" ] && [ "$NEW_ETAG_6W" != "$FEED_ETAG_6W" ]; then
    record_pass "Mutated endpoint produces a distinct ETag"
else
    record_fail "Mutated endpoint did not change ETag ($FEED_ETAG_6W -> $NEW_ETAG_6W)"
fi
api_call PUT "/api/endpoints/$MAIN_EP_ID" "$MASTER_KEY" '{"include_header_comments":true}'
check "200" "Restored main-exporter include_header_comments=true"

# Exclusion Sources CRUD, Refresh, Activation, and LKG Preservation
api_call POST "/api/exclusions" "$MASTER_KEY" '{"name":"excl-src-grp","is_global":false}'
check "201" "Created exclusion group for remote exclusion source tests"
EXCL_SRC_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"excl-src-ep\",\"default_format\":\"onlydomains\",\"group_ids\":[\"$GROUP_ID\"],\"exclusion_group_ids\":[\"$EXCL_SRC_GRP_ID\"]}"
check "201" "Created endpoint linked to remote exclusion source group"
EXCL_SRC_EP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
EXCL_SRC_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

raw_call GET "/feed/v1/$EXCL_SRC_TOKEN/list.txt"
check "200" "excl-src-ep baseline feed returns 200"
check_file_has_line "plain1.example.com" "plain1.example.com present before exclusion source activation"

api_call POST "/api/exclusions/$EXCL_SRC_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"remote-allow-src\",\"source_url\":\"$MOCK_URL/excl-src.txt\",\"is_active\":false}"
check "201" "Created inactive exclusion source via POST /api/exclusions/{id}/sources"
EXCL_SRC_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
check_jq ".is_active" "false" "New exclusion source is initially inactive"

api_call GET "/api/exclusions/$EXCL_SRC_GRP_ID/sources" "$MASTER_KEY"
check "200" "Listed exclusion sources via GET /api/exclusions/{id}/sources"
check_jq "([.[] | select(.id == \"$EXCL_SRC_ID\")] | length)" "1" "Created exclusion source appears in list"

api_call GET "/api/exclusion-sources/$EXCL_SRC_ID" "$MASTER_KEY"
check "200" "Fetched exclusion source via GET /api/exclusion-sources/{id}"
check_jq ".name" "remote-allow-src" "GET /api/exclusion-sources/{id} returns expected name"

api_call POST "/api/exclusion-sources/$EXCL_SRC_ID/refresh" "$MASTER_KEY"
check "200" "Refreshed inactive exclusion source via POST /api/exclusion-sources/{id}/refresh"
check_jq ".status" "SUCCESS" "Exclusion source refresh succeeded"

raw_call GET "/feed/v1/$EXCL_SRC_TOKEN/list.txt"
check "200" "Feed returns 200 while exclusion source is inactive"
check_file_has_line "plain1.example.com" "Inactive exclusion source does not exclude plain1.example.com"

api_call PUT "/api/exclusion-sources/$EXCL_SRC_ID" "$MASTER_KEY" '{"is_active":true}'
check "200" "Activated exclusion source via PUT /api/exclusion-sources/{id}"
check_jq ".is_active" "true" "Exclusion source is now active"

raw_call GET "/feed/v1/$EXCL_SRC_TOKEN/list.txt"
check "200" "Feed returns 200 after activating exclusion source"
check_file_lacks_line "plain1.example.com" "Activated exclusion source immediately excludes plain1.example.com"

api_call PUT "/api/exclusion-sources/$EXCL_SRC_ID" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/fault/status-500\"}"
check "200" "Pointed exclusion source at upstream HTTP 500 fault route"
api_call POST "/api/exclusion-sources/$EXCL_SRC_ID/refresh" "$MASTER_KEY"
check "200" "Refresh on upstream 500 returns diagnostic response"
check_jq ".status" "DEGRADED" "Exclusion source refresh reports DEGRADED on upstream 500"

raw_call GET "/feed/v1/$EXCL_SRC_TOKEN/list.txt"
check "200" "Feed still returns 200 after degraded exclusion source refresh"
check_file_lacks_line "plain1.example.com" "LKG exclusion snapshot preserved on upstream 500"

api_call DELETE "/api/exclusion-sources/$EXCL_SRC_ID" "$MASTER_KEY"
check "204" "Deleted exclusion source via DELETE /api/exclusion-sources/{id}"
api_call DELETE "/api/endpoints/$EXCL_SRC_EP_ID" "$MASTER_KEY"
check "204" "Deleted excl-src-ep"
api_call DELETE "/api/exclusions/$EXCL_SRC_GRP_ID" "$MASTER_KEY"
check "204" "Deleted excl-src-grp"

# Preview & token rotation
api_call GET "/api/endpoints/$MAIN_EP_ID/preview?format=onlydomains&limit=50" "$MASTER_KEY"
check "200" "GET /api/endpoints/{id}/preview returns 200"
check_jq ".format" "onlydomains" "Preview reports format=onlydomains"
check_contains "$RESP_BODY" "plain1.example.com" "Preview contains plain1.example.com"

api_call GET "/api/endpoints/$MAIN_EP_ID/preview?format=controld&limit=100" "$MASTER_KEY"
check "200" "Control D preview returns 200"
check_jq '(.preview_text | fromjson | [.rules[] | select(.action.do == 1) | .PK] == ["login.cd-parent.example.org"])' "true" "Preview includes the same Control D bypass as the feed"

OLD_MAIN_TOKEN="$MAIN_TOKEN"
api_call POST "/api/endpoints/$MAIN_EP_ID/rotate" "$MASTER_KEY"
check "200" "POST /api/endpoints/{id}/rotate returns 200"
MAIN_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

raw_call GET "/feed/v1/$OLD_MAIN_TOKEN/list.txt"
check "404" "Rotated old token immediately returns 404"

raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt"
check "200" "New rotated token immediately serves 200"

# CRUD PUT/DELETE lifecycle on scratch group, source, exclusion, endpoint
api_call POST "/api/groups" "$MASTER_KEY" '{"name":"scratch-grp","refresh_interval_seconds":600}'
check "201" "Created scratch group"
SCRATCH_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call PUT "/api/groups/$SCRATCH_GRP_ID" "$MASTER_KEY" '{"name":"scratch-grp-renamed","is_active":false}'
check "200" "Updated scratch group via PUT"

api_call POST "/api/groups/$SCRATCH_GRP_ID/sources" "$MASTER_KEY" '{"name":"scratch-src","source_kind":"MANUAL","manual_content":"scratch.example.com\n"}'
check "201" "Created scratch source"
SCRATCH_SRC_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call PUT "/api/sources/$SCRATCH_SRC_ID" "$MASTER_KEY" '{"manual_content":"scratch2.example.com\n"}'
check "200" "Updated scratch source via PUT"

api_call DELETE "/api/sources/$SCRATCH_SRC_ID" "$MASTER_KEY"
check "204" "Deleted scratch source via DELETE"

api_call DELETE "/api/groups/$SCRATCH_GRP_ID" "$MASTER_KEY"
check "204" "Deleted scratch group via DELETE"

api_call POST "/api/exclusions" "$MASTER_KEY" '{"name":"scratch-excl","is_global":false}'
check "201" "Created scratch exclusion"
SCRATCH_EXCL_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call PUT "/api/exclusions/$SCRATCH_EXCL_ID" "$MASTER_KEY" '{"description":"updated"}'
check "200" "Updated scratch exclusion via PUT"

api_call DELETE "/api/exclusions/$SCRATCH_EXCL_ID" "$MASTER_KEY"
check "204" "Deleted scratch exclusion via DELETE"

api_call DELETE "/api/endpoints/$GLOBAL_ONLY_EP_ID" "$MASTER_KEY"
check "204" "Deleted global-only-ep via DELETE"

# ── 7. Daughter RBAC, bound_ips, Disabled Resources & Live Revocation ────────

log_section "7. Daughter RBAC, bound_ips, Disabled Resources & Live Revocation"

api_call POST "/api/groups" "$MASTER_KEY" '{"name":"ungranted-group","refresh_interval_seconds":600}'
check "201" "Created ungranted-group"
UNGRANTED_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call POST "/api/keys" "$MASTER_KEY" '{"name":"DMZ Daughter Key"}'
check "201" "Created Daughter API key"
DAUGHTER_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
DAUGHTER_KEY=$(printf '%s' "$RESP_BODY" | jq -r '.api_key')
DAUGHTER_SECRET=$(printf '%s' "$RESP_BODY" | jq -r '.signing_secret')
SIGNING_SECRETS["$DAUGHTER_KEY"]="$DAUGHTER_SECRET"

# Daughter denied on Master-only routes and non-privileged probing (403 before 404)
for mroute in "GET|/api/keys" "GET|/api/audit-logs" "GET|/api/settings"; do
    IFS='|' read -r mth mpth <<< "$mroute"
    api_call "$mth" "$mpth" "$DAUGHTER_KEY"
    check "403" "Daughter key denied (403) on Master-only $mth $mpth"
done
FAKE_UUID="00000000-0000-0000-0000-000000000000"
for probe in \
    "GET|/api/groups/$FAKE_UUID" \
    "GET|/api/groups/$FAKE_UUID/sources" \
    "GET|/api/sources/$FAKE_UUID" \
    "PUT|/api/sources/$FAKE_UUID" \
    "DELETE|/api/sources/$FAKE_UUID" \
    "POST|/api/sources/$FAKE_UUID/refresh" \
    "GET|/api/exclusions/$FAKE_UUID" \
    "GET|/api/exclusions/$FAKE_UUID/entries" \
    "GET|/api/endpoints/$FAKE_UUID" \
    "GET|/api/endpoints/$FAKE_UUID/preview" \
    "POST|/api/endpoints/$FAKE_UUID/preview" \
    "PUT|/api/keys/$FAKE_UUID"
do
    IFS='|' read -r pmth ppth <<< "$probe"
    if [ "$pmth" == "PUT" ]; then
        api_call "$pmth" "$ppth" "$DAUGHTER_KEY" '{"name":"probe"}'
    else
        api_call "$pmth" "$ppth" "$DAUGHTER_KEY"
    fi
    check "403" "Non-privileged Daughter probing nonexistent $pmth $ppth gets 403 (never 404)"
done
api_call POST "/api/groups" "$DAUGHTER_KEY" '{"name":"daughter-attempt"}'
check "403" "Daughter key denied (403) on POST /api/groups"

api_call POST "/api/keys/$DAUGHTER_ID/permissions" "$MASTER_KEY" "{\"list_group_id\":\"$GROUP_ID\",\"can_manage_sources\":false,\"can_export\":true}"
check "200" "Granted Daughter key can_export=true, can_manage_sources=false on core-threats"
PERM_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

# Daughter without can_manage_sources denied on creating source
api_call POST "/api/groups/$GROUP_ID/sources" "$DAUGHTER_KEY" '{"name":"unauth-src","source_kind":"MANUAL","manual_content":"bad.example.com\n"}'
check "403" "Daughter without can_manage_sources denied (403) on POST source"

# Daughter linking ungranted group denied
api_call POST "/api/endpoints" "$DAUGHTER_KEY" "{\"name\":\"ungranted-ep\",\"group_ids\":[\"$UNGRANTED_GRP_ID\"]}"
check "403" "Daughter linking ungranted group denied with 403"

# Daughter creates bound_ips endpoint
api_call POST "/api/endpoints" "$DAUGHTER_KEY" "{\"name\":\"daughter-dmz-feed\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"bound_ips\":\"192.0.2.0/24\",\"group_ids\":[\"$GROUP_ID\"]}"
check "201" "Daughter key created export endpoint bound to 192.0.2.0/24"
DMZ_EP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
DMZ_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "200" "Feed request from allowed bound_ips (192.0.2.50) succeeds"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 198.51.100.50"
check "403" "Feed request from disallowed IP (198.51.100.50) returns 403"

# Disabled endpoint immediately returns 403
api_call PUT "/api/endpoints/$DMZ_EP_ID" "$DAUGHTER_KEY" '{"is_active":false}'
check "200" "Disabled DMZ endpoint"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "403" "Disabled endpoint immediately returns 403"

api_call PUT "/api/endpoints/$DMZ_EP_ID" "$DAUGHTER_KEY" '{"is_active":true}'
check "200" "Re-enabled DMZ endpoint"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "200" "Re-enabled endpoint immediately serves 200"

# Disabled group removes domains from compiled feed immediately
api_call PUT "/api/groups/$GROUP_ID" "$MASTER_KEY" '{"is_active":false}'
check "200" "Disabled group core-threats"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "200" "Feed returns 200 when linked group is disabled"
check_file_lacks_line "plain1.example.com" "Disabled group domains removed from exported feed"

api_call PUT "/api/groups/$GROUP_ID" "$MASTER_KEY" '{"is_active":true}'
check "200" "Re-enabled group core-threats"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "200" "Re-enabled group domains return immediately"
check_file_has_line "plain1.example.com" "Re-enabled group restores plain1.example.com"

# Live permission revocation blocks BOTH /feed/v1/* AND /api/endpoints/{id}/preview!
api_call DELETE "/api/keys/$DAUGHTER_ID/permissions/$PERM_ID" "$MASTER_KEY"
check "204" "Revoked Daughter key group permission"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "403" "Live permission revocation immediately blocks Daughter feed with 403"

api_call GET "/api/endpoints/$DMZ_EP_ID/preview" "$DAUGHTER_KEY"
check "403" "Live permission revocation immediately blocks Daughter preview with 403"

api_call POST "/api/endpoints/$DMZ_EP_ID/preview" "$DAUGHTER_KEY"
check "403" "Live permission revocation immediately blocks POST Daughter preview with 403"

api_call POST "/api/keys/$DAUGHTER_ID/permissions" "$MASTER_KEY" "{\"list_group_id\":\"$GROUP_ID\",\"can_manage_sources\":false,\"can_export\":true}"
check "200" "Re-granted Daughter key can_export permission"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "200" "Daughter feed immediately recovers after permission re-grant"

api_call GET "/api/endpoints/$DMZ_EP_ID/preview" "$DAUGHTER_KEY"
check "200" "Daughter preview immediately recovers after permission re-grant"

# Deactivated Daughter key blocks BOTH /feed/v1/* (403) AND signed /api/* (401)
api_call PUT "/api/keys/$DAUGHTER_ID" "$MASTER_KEY" '{"is_active":false}'
check "200" "Deactivated Daughter key"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "403" "Deactivated Daughter key immediately blocks owned feed with 403"

api_call GET "/api/auth/me" "$DAUGHTER_KEY"
check "401" "Deactivated Daughter key immediately rejected (401) on signed /api/auth/me"

# ── 8. Last-Known-Good Resilience on Upstream 500 & HTML Challenge ───────────

log_section "8. Last-Known-Good Resilience on Upstream 500 & HTML Challenge"

set_mock_mode "500"
api_call POST "/api/groups/$GROUP_ID/refresh" "$MASTER_KEY"
check "200" "Group refresh completes under upstream HTTP 500"
check_jq ".status" "DEGRADED" "Group refresh reports DEGRADED under upstream 500"

raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt"
check "200" "Feed still returns 200 OK during upstream 500 outage"
check_file_has_line "plain1.example.com" "LKG preserves plain1.example.com during 500 outage"
check_file_has_line "bz2-phish.example.com" "LKG preserves bz2-phish.example.com during 500 outage"

set_mock_mode "html"
api_call POST "/api/groups/$GROUP_ID/refresh" "$MASTER_KEY"
check "200" "Group refresh completes under upstream HTML challenge page"
check_jq ".status" "DEGRADED" "Group refresh reports DEGRADED under HTML challenge page"

raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt"
check "200" "onlydomains feed still returns 200 OK after HTML challenge"
check_file_has_line "plain1.example.com" "LKG preserves plain1.example.com after HTML challenge"
check_file_lacks_substr "cf-browser-verification" "HTML challenge never leaks into feed"
check_file_lacks_substr "<html" "HTML tags never leak into feed"

raw_call GET "/feed/v1/$MAIN_TOKEN/controld/list.json"
check "200" "Control D JSON feed still returns 200 OK after HTML challenge outage"
check_jq '([.rules[].PK] | index("plain1.example.com") != null)' "true" "Control D JSON still serves LKG plain1.example.com"

set_mock_mode "ok"

# ── 8B. Live Network Cuts, Stalls & Truncated Archives/JSON Fault Matrix ─────

log_section "8B. Live Network Cuts, Drops, Retries & Truncated Archives/JSON/CSV Fault Matrix"

# Dry-run test-fetch against truncated archives, truncated JSON/JSONL/ControlD, and truncated CSV
for trunc_spec in \
    "/fault/truncated.gz|failed to read compressed payload" \
    "/fault/truncated.bz2|failed to read compressed payload" \
    "/fault/truncated.zip|zip" \
    "/fault/truncated-array.json|malformed feed payload" \
    "/fault/truncated.jsonl|malformed feed payload" \
    "/fault/truncated-controld.json|malformed feed payload" \
    "/fault/truncated.csv|malformed feed payload"
do
    IFS='|' read -r tpath terr <<< "$trunc_spec"
    api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$tpath\"}"
    check "200" "test-fetch $tpath returns diagnostic 200"
    check_jq ".total_domains_count" "0" "test-fetch $tpath ingests 0 partial domains"
    check_contains "$RESP_BODY" "$terr" "test-fetch $tpath reports expected truncation error ($terr)"
done

# Seed Last-Known-Good anchor source and endpoint for the live fault matrix
api_call POST "/api/groups" "$MASTER_KEY" '{"name":"fault-matrix-group","refresh_interval_seconds":600}'
check "201" "Created fault-matrix-group"
FAULT_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call POST "/api/groups/$FAULT_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"fault-matrix-src\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$MOCK_URL/fault/seed-lkg.txt\"}"
check "201" "Created fault-matrix-src seeded from /fault/seed-lkg.txt"
FAULT_SRC_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

api_call POST "/api/sources/$FAULT_SRC_ID/refresh" "$MASTER_KEY"
check "200" "Initial refresh of fault-matrix-src succeeds"
check_jq ".status" "SUCCESS" "Initial fault-matrix-src status is SUCCESS"
check_jq ".exact_domains_count" "1" "Initial fault-matrix-src has 1 LKG domain"

api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"fault-matrix-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$FAULT_GRP_ID\"]}"
check "201" "Created fault-matrix-ep"
FAULT_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

raw_call GET "/feed/v1/$FAULT_TOKEN/onlydomains/list.txt"
check "200" "fault-matrix-ep serves initial LKG feed"
check_file_has_line "fault-lkg-anchor.example.com" "Initial LKG feed contains fault-lkg-anchor.example.com"

# Step through every persistent network cut & truncated payload fault endpoint
for fault_case in \
    "/fault/tcp-cut-content-length|fault-tcp-cut-leak.example.com|fault-tcp-half" \
    "/fault/chunked-cut|fault-chunked-leak.example.com|fault-chunk-half" \
    "/fault/drop-on-connect|fault-drop-leak.example.com|fault-drop-half" \
    "/fault/truncated.gz|fault-trunc-gz-leak|fault-trunc-gz-leak-0.example.com" \
    "/fault/truncated.bz2|fault-trunc-bz2-leak|fault-trunc-bz2-leak-0.example.com" \
    "/fault/truncated.zip|fault-trunc-zip-leak|fault-trunc-zip-leak-0.example.com" \
    "/fault/truncated-array.json|fault-trunc-arr-leak.example.com|fault-half-cut" \
    "/fault/truncated.jsonl|fault-trunc-jsonl-leak.example.com|fault-half-cut" \
    "/fault/truncated-controld.json|fault-trunc-cd-leak.example.com|fault-half-cut" \
    "/fault/truncated.csv|fault-trunc-csv-leak.example.com|fault-half-cut"
do
    IFS='|' read -r fpath leak1 leak2 <<< "$fault_case"
    api_call PUT "/api/sources/$FAULT_SRC_ID" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$fpath\"}"
    check "200" "Switched fault-matrix-src to $fpath"

    api_call POST "/api/sources/$FAULT_SRC_ID/refresh" "$MASTER_KEY"
    check "200" "Refresh against $fpath returns 200 without crash"
    check_jq ".status" "DEGRADED" "Refresh against $fpath records DEGRADED"
    check_jq '(.error_message | type == "string" and length > 0)' "true" "Refresh records the failure for $fpath"

    raw_call GET "/ready"
    check "200" "/ready stays 200 OK after $fpath fault"

    raw_call GET "/feed/v1/$FAULT_TOKEN/onlydomains/list.txt"
    check "200" "Feed export stays 200 OK after $fpath fault"
    check_file_has_line "fault-lkg-anchor.example.com" "LKG fault-lkg-anchor.example.com preserved after $fpath"
    check_file_lacks_substr "$leak1" "No partial domain ($leak1) leaked from $fpath"
    check_file_lacks_substr "$leak2" "No half-cut token ($leak2) leaked from $fpath"
done

api_call POST "/api/exclusions" "$MASTER_KEY" "{\"name\":\"remote-lkg-allowlist\",\"is_global\":true,\"is_active\":false,\"source_url\":\"$MOCK_URL/fault/seed-allowlist.txt\",\"refresh_interval_seconds\":3600}"
check "201" "Created remote allowlist for the Last-Known-Good test"
REMOTE_ALLOW_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
api_call POST "/api/exclusions/$REMOTE_ALLOW_ID/refresh" "$MASTER_KEY"
check "200" "Remote allowlist refresh returns 200"
check_jq ".status" "SUCCESS" "Initial remote allowlist snapshot is stored"
check_jq ".total_domains_count" "1" "Initial remote allowlist has one entry"
api_call PUT "/api/exclusions/$REMOTE_ALLOW_ID" "$MASTER_KEY" '{"is_active":true}'
check "200" "Enabled the remote allowlist after seeding its snapshot"

raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt"
check "200" "Main feed returns 200 after enabling remote allowlist"
check_file_has_line "plain1.example.com" "Main feed still serves plain1.example.com after enabling remote allowlist"
check_file_lacks_line "plain2.example.org" "Enabled remote allowlist suppresses plain2.example.org before fault injection"

for http_fault in \
    "partial-content.txt|upstream returned non-200 status 206" \
    "status-204|upstream returned non-200 status 204" \
    "status-404|upstream returned non-200 status 404" \
    "status-410|upstream returned non-200 status 410" \
    "status-429|upstream returned non-200 status 429" \
    "status-500|upstream returned non-200 status 500" \
    "empty-body.txt|upstream returned 0 valid domains" \
    "empty-feed.txt|upstream returned 0 valid domains" \
    "github-blob-wrapper.txt|HTML/XML"
do
    IFS='|' read -r fault_path diagnostic <<< "$http_fault"
    for resource in "sources/$FAULT_SRC_ID" "exclusions/$REMOTE_ALLOW_ID"; do
        api_call PUT "/api/$resource" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/fault/$fault_path\"}"
        check "200" "Updated $resource to $fault_path"
        api_call POST "/api/$resource/refresh" "$MASTER_KEY"
        check "200" "Refresh of $resource against $fault_path returns 200"
        check_jq ".status" "DEGRADED" "$resource retains its snapshot after $fault_path"
        check_jq ".total_domains_count" "1" "$resource reports its retained snapshot count"
        check_contains "$RESP_BODY" "$diagnostic" "$resource reports $diagnostic"
    done
    raw_call GET "/feed/v1/$FAULT_TOKEN/list.txt"
    check "200" "Fault-matrix feed returns 200 after $fault_path"
    check_file_has_line "fault-lkg-anchor.example.com" "Source Last-Known-Good stays live after $fault_path"
    check_file_lacks_line "partial.example.test" "Partial content stays out of the blocklist"
    raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt"
    check "200" "Main feed returns 200 after $fault_path"
    check_file_has_line "plain1.example.com" "Main feed keeps plain1.example.com live after $fault_path"
    check_file_lacks_line "plain2.example.org" "Allowlist Last-Known-Good stays live after $fault_path"
done

# Transient 1st-attempt mid-body TCP cut (/fault/flaky-once) auto-retries on 2nd attempt and recovers with SUCCESS
curl -s --max-time 5 -o /dev/null -X POST "$MOCK_URL/_control/reset-flaky"
api_call PUT "/api/sources/$FAULT_SRC_ID" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/fault/flaky-once\"}"
check "200" "Switched fault-matrix-src to /fault/flaky-once"

api_call POST "/api/sources/$FAULT_SRC_ID/refresh" "$MASTER_KEY"
check "200" "Refresh against /fault/flaky-once completes with 200"
check_jq ".status" "SUCCESS" "/fault/flaky-once auto-retries mid-body cut and recovers with SUCCESS"
check_jq ".exact_domains_count" "2" "/fault/flaky-once ingests 2 valid domains on retry attempt 2"

RESP_BODY=$(curl -fsS --max-time 5 "$MOCK_URL/_control/hits")
check_jq '.["/fault/flaky-once"]' "2" "Flaky upstream received exactly two attempts"
raw_call GET "/ready"
check "200" "/ready stays healthy after retry recovery"

raw_call GET "/feed/v1/$FAULT_TOKEN/onlydomains/list.txt"
check "200" "Feed export returns 200 after /fault/flaky-once recovery"
check_file_has_line "fault-flaky-recovered.example.com" "Recovered feed contains fault-flaky-recovered.example.com"
check_file_has_line "fault-lkg-anchor.example.com" "Recovered feed contains fault-lkg-anchor.example.com"
check_file_lacks_substr "fault-flaky-attempt1-leak.example.com" "Discarded attempt-1 partial body never leaked into feed"

# ── Stage 3F fetch fidelity, snapshots and validators ──────────────────────

log_section "Stage 3F transport, parser, and snapshot safeguards"

S3F_HEADERS='{"user_agent":"fallback-agent","headers":{"User-Agent":"lower-priority-agent","X-Feed-Token":"synthetic-token"}}'
S3F_REQUEST=$(jq -nc --arg url "$MOCK_URL/stage3f/redirect-start" --arg config "$S3F_HEADERS" \
    '{source_url:$url, parser_config_json:$config, user_agent:"stage-3f"}')
api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "$S3F_REQUEST"
check_jq '.error' 'null' "Only the original redirect origin receives custom headers and one configured User-Agent"
check_jq '.exact_sample[0]' 'stage3f.example.com' "Redirect chain returns to the original origin"

for retry in retry-seconds retry-date; do
    api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/stage3f/$retry\"}"
    check_jq '.error' 'null' "$retry succeeds after a transient status"
    check_jq_ge '.duration_ms' 900 "$retry honors the upstream delay"
    RESP_BODY=$(curl -fsS --max-time 5 "$MOCK_URL/_control/hits")
    check_jq ".[\"/stage3f/$retry\"]" '2' "$retry made exactly two attempts"
done
api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/stage3f/retry-over-budget\"}"
check_contains "$RESP_BODY" "exceeds remaining fetch deadline" "Over-budget Retry-After fails immediately"
RESP_BODY=$(curl -fsS --max-time 5 "$MOCK_URL/_control/hits")
check_jq '."/stage3f/retry-over-budget"' '1' "Over-budget Retry-After sends no retry"

for scenario in 'utf16|wide.example.org|2' 'refang|ioc.example.org|2' 'otx|otx.example.org|1' 'rpz|zone.example.test|4' 'wire-gzip|wire.example.org|1'; do
    IFS='|' read -r route domain count <<< "$scenario"
    api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/stage3f/$route\"}"
    check_jq '.error' 'null' "Stage 3F parses $route"
    check_jq '.total_domains_count' "$count" "Stage 3F $route extracts $count records"
    check_jq "(.exact_sample | index(\"$domain\") != null)" 'true' "Stage 3F $route extracts $domain"
done

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/adblock.txt\"}"
check_jq '(.wildcard_sample | index("abp-wild.example.com") != null)' 'true' 'Adblock accepts $all'
check_jq '[.wildcard_sample[] | select(startswith("abp-scoped") or startswith("abp-domain") or startswith("abp-script"))] | length' '0' "Context-scoped Adblock rules cannot become global blocks"
check_jq_ge '.skip_breakdown.scoped_adblock' 4 "Dry run reports unsupported Adblock syntax"

api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "$(jq -nc '{
  parser_mode: "CONTROLD",
  manual_content: ({rules: [
    {PK:"duplicate.example.test", action:{do:0,status:1}},
    {PK:"DUPLICATE.EXAMPLE.TEST", action:{do:0,status:1}},
    {PK:"ignore.example.test", action:{do:1,status:1}},
    {PK:"192.0.2.10", action:{do:0,status:1}},
    {action:{do:0,status:1}}
  ]} | tojson)
}')"
check "200" "Control D Test URL parser responds successfully"
check_jq '.skipped_lines_count' '3' "Control D rejects exactly three records"
check_jq '[.skip_breakdown.duplicates, .skip_breakdown.inactive_controld, .skip_breakdown.ip_literals, .skip_breakdown.malformed] == [1,1,1,1]' 'true' "Control D reports duplicate, inactive, IP, and malformed counters"

api_call POST "/api/groups" "$MASTER_KEY" '{"name":"stage3f-guard","refresh_interval_secs":600}'
check "201" "Created Stage 3F snapshot guard group"
S3F_GROUP=$(jq -r '.id' <<< "$RESP_BODY")
check_jq '.refresh_interval_seconds' '600' "Group creation accepts the cadence alias"
api_call PUT "/api/groups/$S3F_GROUP" "$MASTER_KEY" '{"refresh_interval_secs":900}'
check "200" "Group update accepts the cadence alias"
check_jq '.refresh_interval_seconds' '900' "Cadence responses keep the canonical field"
api_call POST "/api/groups/$S3F_GROUP/sources" "$MASTER_KEY" "{\"name\":\"stage3f-source\",\"source_url\":\"$MOCK_URL/stage3f/empty\"}"
check "201" "Created Stage 3F remote source"
S3F_SOURCE=$(jq -r '.id' <<< "$RESP_BODY")
api_call POST "/api/sources/$S3F_SOURCE/refresh" "$MASTER_KEY"
check_jq '.status' 'FAILED' "Empty initial fetch fails"
check_contains "$RESP_BODY" '0 valid domains' "Empty initial failure explains the parse outcome"
api_call PUT "/api/sources/$S3F_SOURCE" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/stage3f/large\"}"
check "200" "Pointed Stage 3F remote source at its full feed"
api_call POST "/api/sources/$S3F_SOURCE/refresh" "$MASTER_KEY"
check_jq '.total_domains_count' '120' "Stage 3F seeded 120 last-known-good domains"
api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"stage3f-endpoint\",\"default_format\":\"rpz\",\"include_header_comments\":true,\"group_ids\":[\"$S3F_GROUP\"]}"
check "201" "Created Stage 3F RPZ endpoint"
S3F_TOKEN=$(jq -r '.token_secret' <<< "$RESP_BODY")
raw_call GET "/feed/v1/$S3F_TOKEN/rpz/list.txt"
check "200" "Stage 3F RPZ endpoint is serving"
S3F_ETAG=$(awk 'tolower($1) == "etag:" {gsub(/\r/, "", $2); print $2}' "$RESP_HDR_FILE")
if [[ "$S3F_ETAG" =~ ^\"[a-f0-9]{64}\"$ ]]; then
    record_pass "Stage 3F RPZ endpoint returns a quoted SHA-256 ETag"
else
    record_fail "Stage 3F RPZ endpoint is missing its quoted SHA-256 ETag"
fi

api_call POST "/api/sources/$S3F_SOURCE/refresh" "$MASTER_KEY"
check_jq '.status' 'SUCCESS' "Identical HTTP 200 content is accepted"
api_call POST "/api/groups" "$MASTER_KEY" '{"name":"stage3f-unrelated"}'
check "201" "Created an unrelated group"
S3F_UNRELATED=$(jq -r '.id' <<< "$RESP_BODY")
api_call POST "/api/groups/$S3F_UNRELATED/sources" "$MASTER_KEY" '{"name":"stage3f-unrelated-source","manual_content":"unrelated.example.test"}'
check "201" "Compiled an unrelated source snapshot"
raw_call GET "/feed/v1/$S3F_TOKEN/rpz/list.txt"
check_header_contains "ETag" "$S3F_ETAG" "Identical source content and unrelated recompiles preserve the RPZ ETag"

api_call PUT "/api/sources/$S3F_SOURCE" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL/stage3f/shrunk\"}"
check "200" "Pointed Stage 3F source at a partial feed"
api_call POST "/api/sources/$S3F_SOURCE/refresh" "$MASTER_KEY"
check_jq '.status' 'HELD' "Sudden domain drop holds the last-known-good snapshot"
check_jq '.total_domains_count' '120' "Sudden drop reports the retained domain count"
raw_call GET "/feed/v1/$S3F_TOKEN/rpz/list.txt"
check_header_contains "ETag" "$S3F_ETAG" "Sudden drop preserves the live RPZ ETag"
check_file_has_line "d119.large.example.test CNAME ." "Last-known-good RPZ content stays live"
check_file_lacks_line "one.large.example.test CNAME ." "Partial feed is excluded while held"

# ── 8C. Stage 3E On-The-Fly Streaming Archive HTTP Generator & [FLAG:...] ────

log_section "8C. Stage 3E Real-Time Stream Analyzer & On-The-Fly Streaming Archive Generator"

S3E_DB_PATH="$WORK_DIR/s3e_dns_list.db"
S3E_DAEMON_LOG="$WORK_DIR/s3e_daemon.log"
rm -f "$S3E_DB_PATH"
DATABASE_URL="sqlite://$S3E_DB_PATH?mode=rwc" \
RUST_LOG=info \
SCHEDULER_TICK_SECONDS="86400" \
BIND_HOST="127.0.0.1" \
PORT="$SEC_PORT" \
INITIAL_MASTER_KEY="$MASTER_KEY" \
INITIAL_MASTER_SECRET="$MASTER_SECRET" \
DNS_LIST_ENCRYPTION_KEY="$E2E_ENCRYPTION_KEY" \
TRUSTED_PROXIES="127.0.0.1" \
ALLOW_PRIVATE_FEED_TARGETS="true" \
MAX_DECOMPRESSED_BYTES="2097152" \
FETCH_TIMEOUT_SECONDS="10" \
FEED_RATE_LIMIT_MAX_REQUESTS="1000" \
FEED_RATE_LIMIT_WINDOW_SECONDS="120" \
"$PROJECT_ROOT/target/debug/simply_dns_list" >>"$S3E_DAEMON_LOG" 2>&1 &
SEC_DAEMON_PID=$!
wait_http_200 "simply_dns_list_s3e" "$SEC_BASE_URL/ready" "$SEC_DAEMON_PID" "$S3E_DAEMON_LOG"

curl -s --max-time 5 -o /dev/null -X POST "$MOCK_URL/_control/reset-stream-stats"
S3E_MANIFEST=$(curl -fsS --max-time 5 "$MOCK_URL/_control/stream-manifest")
printf '%s' "$S3E_MANIFEST" > "$WORK_DIR/stream_manifest.json"

S3E_LKG_PATH=$(printf '%s' "$S3E_MANIFEST" | jq -r '.lkg_path')
S3E_LKG_DOM=$(printf '%s' "$S3E_MANIFEST" | jq -r '.lkg_domain')

# 1) Clean on-the-fly streamed archive variants (test-fetch + live group refresh + feed export)
sec_api_call POST "/api/groups" "$MASTER_KEY" '{"name":"s3e-ok-group","refresh_interval_seconds":600}'
check "201" "Created s3e-ok-group on Stage 3E daemon"
S3E_OK_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

S3E_OK_CASES=$(printf '%s' "$S3E_MANIFEST" | jq -r '.ok_archives[] | .kind + "|" + .path + "|" + (.domains | length | tostring) + "|" + (.domains | join(","))')
while IFS='|' read -r ok_kind ok_path ok_count ok_doms_csv; do
    [ -z "$ok_kind" ] && continue
    sec_api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$ok_path\"}"
    check "200" "Stage 3E test-fetch OK $ok_kind ($ok_path) returns 200"
    check_jq ".error" "null" "Stage 3E OK $ok_kind has null error"
    check_jq ".total_domains_count" "$ok_count" "Stage 3E OK $ok_kind extracts $ok_count random domains"

    IFS=',' read -ra ok_dom_arr <<< "$ok_doms_csv"
    for d in "${ok_dom_arr[@]}"; do
        check_jq "((.exact_sample + .wildcard_sample) | index(\"$d\") != null)" "true" "Stage 3E test-fetch $ok_kind extracted $d"
    done

    sec_api_call POST "/api/groups/$S3E_OK_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"s3e-$ok_kind\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$MOCK_URL$ok_path\"}"
    check "201" "Provisioned Stage 3E OK source s3e-$ok_kind"
done <<< "$S3E_OK_CASES"

sec_api_call POST "/api/groups/$S3E_OK_GRP_ID/refresh" "$MASTER_KEY"
check "200" "Refreshed s3e-ok-group across clean streamed archive variants"
check_jq ".status" "SUCCESS" "s3e-ok-group refresh is SUCCESS"

sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"s3e-ok-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$S3E_OK_GRP_ID\"]}"
check "201" "Created s3e-ok-ep"
S3E_OK_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

sec_raw_call GET "/feed/v1/$S3E_OK_TOKEN/onlydomains/list.txt"
check "200" "Exported s3e-ok-ep onlydomains feed returns 200"
while IFS='|' read -r ok_kind ok_path ok_count ok_doms_csv; do
    [ -z "$ok_kind" ] && continue
    IFS=',' read -ra ok_dom_arr <<< "$ok_doms_csv"
    for d in "${ok_dom_arr[@]}"; do
        check_file_has_line "$d" "Exported Stage 3E feed includes $ok_kind random domain $d"
    done
done <<< "$S3E_OK_CASES"

S3E_STATS_OK=$(curl -fsS --max-time 5 "$MOCK_URL/_control/stream-stats")
while IFS='|' read -r ok_kind ok_path ok_count ok_doms_csv; do
    [ -z "$ok_kind" ] && continue
    RESP_BODY="$S3E_STATS_OK"
    check_jq ".[\"$ok_path\"].requests" "2" "Stage 3E OK $ok_kind served 2 complete requests"
    check_jq ".[\"$ok_path\"].aborted_early" "false" "Stage 3E OK $ok_kind read to completion (aborted_early=false)"
    check_jq "(.[\"$ok_path\"].bytes_sent == .[\"$ok_path\"].total_bytes and .[\"$ok_path\"].total_bytes > 0)" "true" "Stage 3E OK $ok_kind transferred all bytes"
done <<< "$S3E_OK_CASES"

# 2) Rejected streamed archives & hostile streams ([FLAG:...], early mid-stream abort, LKG preservation, zero decoy leak)
sec_api_call POST "/api/groups" "$MASTER_KEY" '{"name":"s3e-lkg-group","refresh_interval_seconds":600}'
check "201" "Created s3e-lkg-group"
S3E_LKG_GRP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

sec_api_call POST "/api/groups/$S3E_LKG_GRP_ID/sources" "$MASTER_KEY" "{\"name\":\"s3e-lkg-src\",\"source_kind\":\"REMOTE_URL\",\"source_url\":\"$MOCK_URL$S3E_LKG_PATH\"}"
check "201" "Created s3e-lkg-src at $S3E_LKG_PATH"
S3E_LKG_SRC_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')

sec_api_call POST "/api/groups/$S3E_LKG_GRP_ID/refresh" "$MASTER_KEY"
check "200" "Seeded s3e-lkg-group Last-Known-Good snapshot"
check_jq ".status" "SUCCESS" "Initial s3e-lkg-group status is SUCCESS"

sec_api_call POST "/api/endpoints" "$MASTER_KEY" "{\"name\":\"s3e-lkg-ep\",\"default_format\":\"onlydomains\",\"include_header_comments\":false,\"group_ids\":[\"$S3E_LKG_GRP_ID\"]}"
check "201" "Created s3e-lkg-ep"
S3E_LKG_EP_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
S3E_LKG_TOKEN=$(printf '%s' "$RESP_BODY" | jq -r '.token_secret')

sec_api_call POST "/api/exclusions" "$MASTER_KEY" "{\"name\":\"s3e-lkg-excl\",\"is_global\":false,\"source_url\":\"$MOCK_URL$S3E_LKG_PATH\",\"refresh_interval_seconds\":3600}"
check "201" "Created s3e-lkg-excl"
S3E_EXCL_ID=$(printf '%s' "$RESP_BODY" | jq -r '.id')
sec_api_call POST "/api/exclusions/$S3E_EXCL_ID/refresh" "$MASTER_KEY"
check "200" "Seeded s3e-lkg-excl Last-Known-Good snapshot"
check_jq ".status" "SUCCESS" "Initial s3e-lkg-excl status is SUCCESS"

S3E_BAD_CASES=$(printf '%s' "$S3E_MANIFEST" | jq -r '.bad_archives[] | .kind + "|" + .path + "|" + .flag + "|" + .decoy + "|" + (.expect_early_abort | tostring) + "|" + (.expect_zero_bytes | tostring)')
FIRST_BAD_ELF_PATH=""
while IFS='|' read -r bkind bpath bflag bdecoy bearly bzero; do
    [ -z "$bkind" ] && continue
    [ "$bkind" == "bad_gz_elf" ] && FIRST_BAD_ELF_PATH="$bpath"

    sec_api_call POST "/api/sources/test-fetch" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$bpath\"}"
    check "200" "Stage 3E test-fetch NOT-OK $bkind ($bpath) returns 200"
    check_jq ".total_domains_count" "0" "Stage 3E test-fetch $bkind extracts 0 domains"
    check_contains "$RESP_BODY" "$bflag" "Stage 3E test-fetch $bkind emits $bflag"

    RESP_BODY=$(curl -fsS --max-time 5 "$MOCK_URL/_control/stream-stats")
    check_jq ".[\"$bpath\"].requests" "1" "Stage 3E test-fetch $bkind made 1 upstream request (no wasted retries)"
    if [ "$bearly" == "true" ]; then
        check_jq ".[\"$bpath\"].aborted_early" "true" "Stage 3E test-fetch $bkind aborted HTTP stream early mid-download"
        check_jq "(.[\"$bpath\"].bytes_sent < .[\"$bpath\"].total_bytes)" "true" "Stage 3E test-fetch $bkind closed socket with bytes_sent < total_bytes"
    fi
    if [ "$bzero" == "true" ]; then
        check_jq ".[\"$bpath\"].bytes_sent" "0" "Stage 3E test-fetch $bkind rejected header with bytes_sent == 0"
    fi

    sec_api_call PUT "/api/sources/$S3E_LKG_SRC_ID" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$bpath\"}"
    check "200" "Pointed s3e-lkg-src to NOT-OK $bkind"
    sec_api_call POST "/api/groups/$S3E_LKG_GRP_ID/refresh" "$MASTER_KEY"
    check "200" "Live group refresh against $bkind returns 200"
    check_jq ".status" "DEGRADED" "Live group refresh against $bkind records DEGRADED"
    check_contains "$RESP_BODY" "$bflag" "Live group refresh against $bkind reports $bflag"

    sec_api_call GET "/api/sources/$S3E_LKG_SRC_ID" "$MASTER_KEY"
    check "200" "GET /api/sources/$S3E_LKG_SRC_ID returns 200"
    check_contains "$RESP_BODY" "$bflag" "sources.last_error records $bflag for $bkind"

    RESP_BODY=$(curl -fsS --max-time 5 "$MOCK_URL/_control/stream-stats")
    check_jq ".[\"$bpath\"].requests" "2" "Live refresh $bkind made 1 upstream request (total 2)"
    if [ "$bearly" == "true" ]; then
        check_jq ".[\"$bpath\"].aborted_early" "true" "Live refresh $bkind aborted HTTP stream early mid-download"
    fi
    if [ "$bzero" == "true" ]; then
        check_jq ".[\"$bpath\"].bytes_sent" "0" "Live refresh $bkind rejected header with bytes_sent == 0"
    fi

    sec_api_call GET "/api/endpoints/$S3E_LKG_EP_ID/preview?format=onlydomains" "$MASTER_KEY"
    check "200" "Preview stays 200 OK after hostile $bkind"
    check_contains "$RESP_BODY" "$S3E_LKG_DOM" "Preview preserves LKG $S3E_LKG_DOM after $bkind"
    check_not_contains "$RESP_BODY" "$bdecoy" "Preview leaks 0 decoy domain $bdecoy after $bkind"

    sec_raw_call GET "/feed/v1/$S3E_LKG_TOKEN/onlydomains/list.txt"
    check "200" "Live /feed/v1/* stays 200 OK after $bkind"
    check_file_has_line "$S3E_LKG_DOM" "Live feed preserves LKG $S3E_LKG_DOM after $bkind"
    check_file_lacks_substr "$bdecoy" "Live feed leaks 0 decoy domain $bdecoy after $bkind"
    check_file_lacks_substr "libc.so.6" "Live feed leaks 0 ELF strings after $bkind"
    check_file_lacks_substr "passwd" "Live feed leaks 0 traversal tokens after $bkind"
done <<< "$S3E_BAD_CASES"

# Verify exclusions.last_error and sync_logs.error_message also record exact [FLAG:...] tags
sec_api_call PUT "/api/exclusions/$S3E_EXCL_ID" "$MASTER_KEY" "{\"source_url\":\"$MOCK_URL$FIRST_BAD_ELF_PATH\"}"
check "200" "Pointed s3e-lkg-excl to bad_gz_elf"
sec_api_call POST "/api/exclusions/$S3E_EXCL_ID/refresh" "$MASTER_KEY"
check "200" "Exclusion refresh against bad_gz_elf returns 200"
check_jq ".status" "DEGRADED" "Exclusion refresh against bad_gz_elf records DEGRADED"
check_contains "$RESP_BODY" "[FLAG:UNWANTED_BINARY]" "Exclusion refresh summary carries [FLAG:UNWANTED_BINARY]"

sec_api_call GET "/api/exclusions/$S3E_EXCL_ID" "$MASTER_KEY"
check "200" "GET /api/exclusions/$S3E_EXCL_ID returns 200"
check_contains "$RESP_BODY" "[FLAG:UNWANTED_BINARY]" "exclusions.last_error carries [FLAG:UNWANTED_BINARY]"

sec_api_call GET "/api/sync-logs?status=DEGRADED&limit=50" "$MASTER_KEY"
check "200" "GET /api/sync-logs?status=DEGRADED on Stage 3E daemon returns 200"
check_jq '(length >= 21 and all(.[]; (.error_message // "") | contains("[FLAG:")))' "true" "All Stage 3E degraded sync_logs carry deterministic [FLAG:...] tags"

stop_sec_daemon

# ── 9. Cold-Restart Boot Hydration with Mock Upstream Stopped ────────────────

log_section "9. Cold-Restart Boot Hydration from SQLite source_snapshots"

stop_daemon
stop_mocks

WRONG_KEY_LOG="$WORK_DIR/daemon_wrong_key.log"
printf -v WRONG_KEY '%064d' 0
launch_daemon "$WRONG_KEY" "$WRONG_KEY_LOG"
wrong_ready=false
for _ in $(seq 1 40); do
    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
        break
    fi
    if curl -fsS --max-time 1 "$BASE_URL/ready" >/dev/null 2>&1; then
        wrong_ready=true
        break
    fi
    sleep 0.25
done
if kill -0 "$DAEMON_PID" 2>/dev/null; then
    record_fail "Wrong-key daemon did not exit by itself"
    kill -KILL "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
else
    wait "$DAEMON_PID" 2>/dev/null
    wrong_exit=$?
    if [ "$wrong_exit" -eq 1 ]; then
        record_pass "Wrong-key daemon exited with code 1"
    else
        record_fail "Wrong-key daemon exited with code $wrong_exit (expected 1)"
    fi
fi
DAEMON_PID=""
if [ "$wrong_ready" == false ]; then
    record_pass "Wrong-key daemon never became ready"
else
    record_fail "Wrong-key daemon became ready"
fi
wrong_log_contents="$(cat "$WRONG_KEY_LOG")"
check_contains "$wrong_log_contents" "DNS_LIST_ENCRYPTION_KEY does not match" "Wrong-key restart records the canary failure"
check_not_contains "$wrong_log_contents" "panicked at" "Wrong-key restart exits without a panic"

start_daemon

raw_call GET "/readyz"
check "200" "Restarted daemon /readyz returns 200 with upstream offline"
check_jq ".hydrated" "true" "Restarted daemon hydrated snapshots from SQLite"

raw_call GET "/feed/v1/$MAIN_TOKEN/onlydomains/list.txt"
check "200" "Restarted daemon serves /onlydomains/list.txt from SQLite snapshots"
check_file_has_line "plain1.example.com" "Hydrated feed contains plain1.example.com"
check_file_has_line "zip-threat.example.test" "Hydrated feed contains zip-threat.example.test"
check_file_lacks_substr "global-allow.example.org" "Hydrated feed preserves global exclusion"
check_file_lacks_line "plain2.example.org" "Hydrated feed preserves the remote Last-Known-Good exclusion"
check_file_lacks_substr "localhost" "Hydrated feed preserves poisoned-token filtering"

raw_call GET "/feed/v1/$OLD_MAIN_TOKEN/list.txt"
check "404" "Rotated old token stays 404 after cold restart"

raw_call GET "/feed/v1/$DMZ_TOKEN/list.txt" -H "X-Forwarded-For: 192.0.2.50"
check "403" "Deactivated Daughter feed stays 403 after cold restart"

raw_call GET "/feed/v1/$MAIN_TOKEN/controld/list.json"
check "200" "Restarted daemon serves /controld/list.json from SQLite snapshots"
check_jq ".group.group" "main-exporter" "Hydrated Control D JSON preserves endpoint group"

raw_call GET "/feed/v1/$MAIN_TOKEN/rpz/list.txt"
check "200" "Restarted daemon serves the persisted RPZ policy"
check_file_has_line "rpz1.example.com CNAME ." "Hydrated RPZ retains an exact apex action"
check_file_lacks_line "*.rpz1.example.com CNAME ." "Hydrated RPZ preserves apex-only scope"
check_file_has_line "*.rpz2.example.org CNAME ." "Hydrated RPZ retains a wildcard action"
check_file_lacks_line "rpz2.example.org CNAME ." "Hydrated RPZ preserves wildcard-only scope"

# ── 10. Sync Logs & Audit Logs Verification ──────────────────────────────────

log_section "10. Sync Logs & Audit Logs Verification"

api_call GET "/api/sync-logs?status=DEGRADED" "$MASTER_KEY"
check "200" "GET /api/sync-logs?status=DEGRADED returns 200"
check_jq "(length > 0)" "true" "sync-logs records DEGRADED upstream refresh attempts"
check_jq 'all(.[]; .status == "DEGRADED")' "true" "every sync-log row matches status=DEGRADED filter"

api_call GET "/api/sync-logs?status=NOT_MODIFIED" "$MASTER_KEY"
check "200" "GET /api/sync-logs?status=NOT_MODIFIED returns 200"
check_jq "(length > 0)" "true" "sync-logs records NOT_MODIFIED conditional 304 refresh"
check_jq 'all(.[]; .status == "NOT_MODIFIED")' "true" "every row matches status=NOT_MODIFIED"

api_call GET "/api/audit-logs?action_exact=GROUP_REFRESH&client_ip=127.0.0.1&until=2099-12-31T23:59:59Z" "$MASTER_KEY"
check "200" "GET /api/audit-logs with exact GROUP_REFRESH and client IP returns 200"
check_jq_ge "length" 3 "audit-logs records at least 3 GROUP_REFRESH actions"
check_jq 'all(.[]; .action == "GROUP_REFRESH")' "true" "every audit row matches action_exact=GROUP_REFRESH"

FIRST_AUDIT_TS=$(printf '%s' "$RESP_BODY" | jq -r '.[0].created_at')
api_call GET "/api/audit-logs?action=GROUP_REFRESH&from=$FIRST_AUDIT_TS&until=$FIRST_AUDIT_TS" "$MASTER_KEY"
check "200" "GET /api/audit-logs with exact inclusive from=until timestamp returns 200"
check_jq "(length >= 1)" "true" "inclusive until <= matches exact row timestamp"

# ── Convergence contracts ──────────────────────────────────────────────────

log_section "Convergence: credentials, cache policies and live dashboard"
python3 "$WORK_DIR/mock_server.py" http "$MOCK_PORT" "$MOCK_URL" >"$MOCK_LOG" 2>&1 &
MOCK_PID=$!
wait_http_200 "convergence upstream" "$MOCK_URL/domains.txt" "$MOCK_PID" "$MOCK_LOG"
raw_call GET "/"
check "200" "Dashboard shell is served"
check_header_contains "Content-Security-Policy" "frame-ancestors 'none'" "Dashboard sets a same-origin CSP"
check_header_contains "Referrer-Policy" "no-referrer" "Dashboard disables referrers"
api_call GET "/api/auth/me" "$MASTER_KEY"
check_header_contains "Cache-Control" "no-store" "Signed API responses cannot be cached"
raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt"
check "200" "Feed token remains usable after restarts"
check_header_contains "Cache-Control" "private, no-cache" "Feed permits private revalidation"
CONV_ETAG=$(awk 'tolower($1) == "etag:" { sub(/\r$/, "", $2); print $2; exit }' "$RESP_HDR_FILE")
raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt" -H "If-None-Match: $CONV_ETAG"
check "304" "Feed revalidation returns 304"
check_header_contains "Cache-Control" "private, no-cache" "304 retains the private cache policy"
raw_call GET "/feed/v1/e2e-synthetic-unknown/list.txt"
check "404" "Unknown bearer returns 404"
check_header_contains "Cache-Control" "no-store" "Feed errors cannot be cached"

api_call POST "/api/groups" "$MASTER_KEY" '{"name":"convergence-group"}'
check "201" "Convergence group is created"
CONV_GROUP=$(jq -r '.id' <<< "$RESP_BODY")
CONV_SOURCE_REQUEST=$(jq -nc --arg url "$MOCK_URL/convergence-credential.txt?credential=synthetic-source-url-e2e" \
    '{name:"sealed-e2e",source_url:$url,outbound_headers:{"X-Feed-Key":"synthetic-source-header-e2e"},user_agent:"synthetic-source-agent-e2e"}')
api_call POST "/api/groups/$CONV_GROUP/sources" "$MASTER_KEY" "$CONV_SOURCE_REQUEST"
check "201" "Create a remote source with write-only credentials"
check_jq '.has_source_url and .has_outbound_headers and .has_user_agent' "true" "Source response exposes presence flags"
CONV_SOURCE=$(jq -r '.id' <<< "$RESP_BODY")
api_call PUT "/api/sources/$CONV_SOURCE" "$MASTER_KEY" '{"name":"sealed-e2e-edited"}'
check "200" "Unrelated edits preserve sealed source credentials"
api_call GET "/api/groups/$CONV_GROUP/sources" "$MASTER_KEY"
check_not_contains "$RESP_BODY" "synthetic-source-" "Source list redacts URL, headers and agent"
api_call POST "/api/sources/$CONV_SOURCE/refresh" "$MASTER_KEY"
check_jq '.status' "SUCCESS" "Remote source still refreshes after an unrelated edit"

CONV_LARGE_BODY=$(python3 - <<'PY_LARGE'
import json
print(json.dumps({"name": "large-e2e", "manual_content": "large.example.test\n" + "# padding\n" * 7200}))
PY_LARGE
)
api_call POST "/api/groups/$CONV_GROUP/sources" "$MASTER_KEY" "$CONV_LARGE_BODY"
check "201" "Create an inline source over the MySQL TEXT limit"
CONV_LARGE_ID=$(jq -r '.id' <<< "$RESP_BODY")
CONV_LARGE_UPDATE=$(python3 - <<'PY_LARGE_UPDATE'
import json
print(json.dumps({"manual_content": "large.example.test\nupdated.example.test\n" + "# padding\n" * 7200}))
PY_LARGE_UPDATE
)
api_call PUT "/api/sources/$CONV_LARGE_ID" "$MASTER_KEY" "$CONV_LARGE_UPDATE"
check "200" "Update an inline source over the MySQL TEXT limit"
check_jq '.last_exact_count' "2" "Large inline update refreshes the snapshot"

if python3 - "$DB_PATH" "$CONV_SOURCE" "$MAIN_TOKEN" <<'PY_STORAGE'
import hashlib
import sqlite3
import sys
import uuid
with sqlite3.connect(sys.argv[1]) as db:
    fields = db.execute(
        "SELECT source_url, outbound_headers_sealed, user_agent FROM list_sources WHERE id = ? OR id = ?",
        (sys.argv[2], uuid.UUID(sys.argv[2]).bytes),
    ).fetchone()
    digest = hashlib.sha256(sys.argv[3].encode()).hexdigest()
    row = db.execute("SELECT token_sealed FROM export_endpoints WHERE token_digest = ?", (digest,)).fetchone()
    assert db.execute("SELECT 1 FROM export_endpoints WHERE token_digest = ?", (sys.argv[3],)).fetchone() is None
    assert fields and row and all(value.startswith("v1.xchacha20poly1305.") for value in fields + row)
PY_STORAGE
then
    record_pass "Stored source credentials use envelopes and feed lookup uses a token digest"
else
    record_fail "Stored credential representation"
fi

TRACE_QUERY_MARKER=e2e-synthetic-trace-query
raw_call GET "/feed/v1/$MAIN_TOKEN/list.txt?$TRACE_QUERY_MARKER=1"
check "400" "Unknown query parameter rejects a feed request"
check_not_contains "$(cat "$DAEMON_LOG")" "$TRACE_QUERY_MARKER" "Debug log omits raw query values"
check_not_contains "$(cat "$DAEMON_LOG")" "$MAIN_TOKEN" "Debug log omits feed bearer path segments"
check_not_contains "$(cat "$DAEMON_LOG")" "$MASTER_KEY" "Logs omit operator-supplied Master key"
check_not_contains "$(cat "$DAEMON_LOG")" "$MASTER_SECRET" "Logs omit operator-supplied signing secret"

if python3 - "$PROJECT_ROOT/target/debug/simply_dns_list" "$WORK_DIR" "$E2E_ENCRYPTION_KEY" <<'PY_BOOTSTRAP'
import hashlib
import hmac
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import time
import urllib.request

binary, directory, encryption_key = sys.argv[1:]
work = Path(directory)
with socket.socket() as reservation:
    reservation.bind(("127.0.0.1", 0))
    port = reservation.getsockname()[1]
credentials_file = work / "generated-master.json"
env = {key: value for key, value in os.environ.items() if not key.startswith((
    "INITIAL_MASTER_", "DNS_LIST_ENCRYPTION_KEY", "DNS_LIST_REQUIRE_ENCRYPTION", "ENCRYPTION_KEY",
    "REQUIRE_ENCRYPTION_KEY", "HTTP_MOUNT_PATH"))}
env.update(BIND_HOST="127.0.0.1", PORT=str(port), DATABASE_URL=f"sqlite://{work / 'bootstrap.db'}?mode=rwc",
           MASTER_BOOTSTRAP_FILE=str(credentials_file), SCHEDULER_TICK_SECONDS="86400")
dockerfile = Path("Dockerfile").read_text().replace("\\\n", " ").rsplit("\nFROM ", 1)[-1]
runtime_env = dict(setting.split("=", 1) for line in dockerfile.splitlines()
                   if line.startswith("ENV ") for setting in shlex.split(line[4:]))
env["DNS_LIST_REQUIRE_ENCRYPTION"] = runtime_env["DNS_LIST_REQUIRE_ENCRYPTION"]
missing = subprocess.run([binary], env=env, capture_output=True, timeout=5)
assert missing.returncode != 0 and b"DNS_LIST_REQUIRE_ENCRYPTION requires DNS_LIST_ENCRYPTION_KEY" in missing.stderr
assert not credentials_file.exists()

alias_env = dict(env)
del alias_env["DNS_LIST_REQUIRE_ENCRYPTION"]
alias_env["REQUIRE_ENCRYPTION_KEY"] = "true"
missing_alias = subprocess.run([binary], env=alias_env, capture_output=True, timeout=5)
assert missing_alias.returncode != 0 and b"requires DNS_LIST_ENCRYPTION_KEY" in missing_alias.stderr
assert not credentials_file.exists()

bad_retention = subprocess.run([binary],
                               env=alias_env | {"ENCRYPTION_KEY": encryption_key,
                                                "SYNC_LOG_RETENTION_DAYS": str(2**63-1)},
                               capture_output=True, timeout=5)
assert bad_retention.returncode != 0 and b"SYNC_LOG_RETENTION_DAYS" in bad_retention.stdout
key_file = work / "encryption-key"
key_file.write_text(encryption_key)
key_file.chmod(0o600)
env["DNS_LIST_ENCRYPTION_KEY_FILE"] = str(key_file)
with (work / "bootstrap-test.log").open("w+b") as log:
    process = subprocess.Popen([binary], env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 10
        base = f"http://127.0.0.1:{port}"
        while True:
            assert process.poll() is None and time.monotonic() < deadline
            try:
                with urllib.request.urlopen(base + "/ready", timeout=1) as ready:
                    assert ready.status == 200
                break
            except OSError:
                time.sleep(0.05)
        assert credentials_file.stat().st_mode & 0o777 == 0o600
        credentials = json.loads(credentials_file.read_text())
        timestamp = str(int(time.time()))
        payload = f"GET\n/api/auth/me\n{timestamp}\n".encode()
        signature = hmac.new(credentials["signing_secret"].encode(), payload, hashlib.sha256).hexdigest()
        request = urllib.request.Request(base + "/api/auth/me", headers={
            "X-API-Key": credentials["api_key"], "X-Timestamp": timestamp, "X-Signature-256": "sha256=" + signature})
        with urllib.request.urlopen(request, timeout=2) as response:
            assert json.load(response)["is_master"]
        log.seek(0)
        lines = log.read()
        assert all(value.encode() not in lines for value in credentials.values())
    finally:
        process.terminate()
        process.wait(timeout=5)
PY_BOOTSTRAP
then
    record_pass "Image encryption default, key-file startup, retention validation, and private Master bootstrap"
else
    record_fail "Generated Master and production startup policies"
fi

if INITIAL_MASTER_KEY="$MASTER_KEY" INITIAL_MASTER_SECRET="$MASTER_SECRET" \
    DNS_LIST_ENCRYPTION_KEY="$E2E_ENCRYPTION_KEY" \
    "${DASHBOARD_PYTHON:-python3}" "$SCRIPT_DIR/test_dashboard.py" "$BASE_URL" "$PROJECT_ROOT/target/debug/simply_dns_list" "$WORK_DIR"; then
    record_pass "Dashboard layouts, secret copy, and Test URL diagnostics at both viewports and proxy mounts"
else
    cat "$WORK_DIR/chromium.log" "$WORK_DIR/dashboard-daemon.log" >&2
    record_fail "Live dashboard layouts and proxy mounts"
fi

if SIMPLY_DNS_DATABASE_TEST_URLS="${E2E_DATABASE_TEST_URLS:-}" \
    bash -c 'if [ -z "$SIMPLY_DNS_DATABASE_TEST_URLS" ]; then unset SIMPLY_DNS_DATABASE_TEST_URLS; fi
             exec cargo test --lib portable_migrations_cover_clean_install_upgrade_interruption_and_storage -- --nocapture'; then
    record_pass "Clean, upgraded and interrupted migrations, sole Master, large storage and inclusive bounds"
else
    record_fail "Database migration and storage contracts"
fi

if "$PROJECT_ROOT/scripts/verify_convergence.sh"; then
    record_pass "Convergence contracts cover replay after commit, RBAC equality, bounded admission, retention, release and Forgejo"
else
    record_fail "Convergence contracts"
fi

if PYTHONDONTWRITEBYTECODE=1 SIMPLY_DNS_LIST_BIN="$PROJECT_ROOT/target/debug/simply_dns_list" \
    python3 -B "$PROJECT_ROOT/tests_blackbox/run_blackbox.py"; then
    record_pass "Black-box API and UI suite (REQ-001..REQ-024)"
else
    record_fail "Black-box API and UI suite"
fi

# ── Summary ──────────────────────────────────────────────────────────────────

log_section "E2E Summary"
log "Passed: $PASS_COUNT"
log "Failed: $FAIL_COUNT"

if [ "$FAIL_COUNT" -ne 0 ]; then
    err "$FAIL_COUNT E2E checks failed!"
    exit 1
fi
log "All $PASS_COUNT E2E checks passed cleanly!"
exit 0
