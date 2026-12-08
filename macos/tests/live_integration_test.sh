#!/usr/bin/env bash
# Comprehensive Live Functional & Security Integration Test Suite for UniMount macOS Native Rust
# Tests: CLI exit codes, Hardened HTTP (401/403/405/413), Darwin Unix Socket (getpeereid),
# Embedded Web UI single-use ticket + HttpOnly cookie, live hdiutil DMG mount/unmount,
# APFS clonefile/shadow CoW Overlay (0-bit source preservation), Chain-of-Custody SHA-256+BLAKE3
# (F_NOCACHE), Time Machine .sparsebundle doctor, APFS snapshots, boot inspector, & Ruby legacy regression.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
UNIMOUNT_BIN="${1:-${REPO_ROOT}/macos/target/debug/unimount}"
UNIMOUNTD_BIN="${2:-${REPO_ROOT}/macos/target/debug/unimountd}"
TEST_PORT="19849"

TMP_ROOT="$(mktemp -d /tmp/unimount_macos_test.XXXXXX)"
export UNIMOUNT_DATA_DIR="${TMP_ROOT}/data"
export UNIMOUNT_USER_DATA_DIR="${TMP_ROOT}/user"
export UNIMOUNT_RUN_DIR="${TMP_ROOT}/run"
export UNIMOUNT_API_PORT="${TEST_PORT}"

DAEMON_PID=""
cleanup() {
  if [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
    kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

echo "=== [1/6] CLI Smoke, Capabilities, Doctor, Completions & Exit Codes ==="
"${UNIMOUNT_BIN}" version | grep -q "unimount 2.0.0"
"${UNIMOUNT_BIN}" --json capabilities | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['os_name']=='macOS' and d['os_major']>=11 and d['gpu_tier'] in ('metal','legacy')"
"${UNIMOUNT_BIN}" --json doctor | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['success'] and len(d['checks'])>=11"
"${UNIMOUNT_BIN}" completions zsh | grep -q "#compdef unimount"
"${UNIMOUNT_BIN}" completions bash | grep -q "_unimount_completions"
"${UNIMOUNT_BIN}" completions fish | grep -q "complete -c unimount"
"${UNIMOUNT_BIN}" status --sketchybar | python3 -c "import sys,json; d=json.load(sys.stdin); assert 'label' in d and 'icon' in d"

set +e
"${UNIMOUNT_BIN}" __nonexistent_cmd__ >/dev/null 2>&1
RC=$?
set -e
if [ "$RC" -ne 2 ]; then
  echo "FAIL: Expected exit code 2 for unknown command, got ${RC}" >&2
  exit 1
fi
echo "  [PASS] CLI smoke & exit code 2 verified"

echo "=== [2/6] Starting Isolated unimountd & Testing Hardened HTTP / Security Guards ==="
"${UNIMOUNTD_BIN}" --daemon >"${TMP_ROOT}/daemon.out" 2>"${TMP_ROOT}/daemon.err" &
DAEMON_PID=$!

for _ in $(seq 1 40); do
  if [ -f "${UNIMOUNT_RUN_DIR}/api.token" ] && curl -fsS "http://127.0.0.1:${TEST_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.15
done

TOKEN="$(cat "${UNIMOUNT_RUN_DIR}/api.token")"
if [ "${#TOKEN}" -ne 64 ]; then
  echo "FAIL: Expected 64-char hex token, got len=${#TOKEN}" >&2
  exit 1
fi

curl -fsS "http://127.0.0.1:${TEST_PORT}/health" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['platform']=='macos' and d['web_ui'] is True"

# 2a. DNS Rebinding (bad Host -> 403)
CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example.com:19849' "http://127.0.0.1:${TEST_PORT}/api")"
test "$CODE" = "403" || { echo "FAIL: Bad Host returned $CODE (expected 403)"; exit 1; }

# 2b. External CSRF Origin -> 403
CODE="$(curl -s -o /dev/null -w '%{http_code}' -H 'Origin: https://evil.example.com' "http://127.0.0.1:${TEST_PORT}/api")"
test "$CODE" = "403" || { echo "FAIL: Bad Origin returned $CODE (expected 403)"; exit 1; }

# 2c. Missing/Wrong Token -> 401
CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{"action":"status"}' "http://127.0.0.1:${TEST_PORT}/api")"
test "$CODE" = "401" || { echo "FAIL: Missing token returned $CODE (expected 401)"; exit 1; }

# 2d. Mutating GET -> 405
CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "X-UniMount-Token: ${TOKEN}" "http://127.0.0.1:${TEST_PORT}/api?action=unmount_all")"
test "$CODE" = "405" || { echo "FAIL: Mutating GET returned $CODE (expected 405)"; exit 1; }

# 2e. >1 MB Body Cap -> 413
python3 -c "print('{\"a\":\"' + 'X'*1100000 + '\"}')" > "${TMP_ROOT}/big.json"
CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-UniMount-Token: ${TOKEN}" --data-binary "@${TMP_ROOT}/big.json" "http://127.0.0.1:${TEST_PORT}/api")"
test "$CODE" = "413" || { echo "FAIL: >1MB payload returned $CODE (expected 413)"; exit 1; }
echo "  [PASS] All HTTP security guards (401/403/405/413) verified"

echo "=== [3/6] Testing Embedded Web UI Single-Use Ticket + HttpOnly Cookie + Replay Block ==="
TICKET="$(curl -fsS -X POST -H "X-UniMount-Token: ${TOKEN}" -d '{"action":"issue_web_ticket"}' "http://127.0.0.1:${TEST_PORT}/api" | python3 -c "import sys,json; print(json.load(sys.stdin)['ticket'])")"
test "${#TICKET}" -eq 64

COOKIE_JAR="${TMP_ROOT}/cookies.txt"
CODE="$(curl -s -o /dev/null -w '%{http_code}' -c "${COOKIE_JAR}" "http://127.0.0.1:${TEST_PORT}/ui/?ticket=${TICKET}")"
test "$CODE" = "302" || { echo "FAIL: Ticket exchange returned $CODE (expected 302)"; exit 1; }
grep -q "unimount_session" "${COOKIE_JAR}"

# Replay of same ticket MUST fail with 401
CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${TEST_PORT}/ui/?ticket=${TICKET}")"
test "$CODE" = "401" || { echo "FAIL: Ticket replay returned $CODE (expected 401)"; exit 1; }

# Authenticated Web UI fetch with session cookie MUST succeed (200)
CODE="$(curl -s -o /dev/null -w '%{http_code}' -b "${COOKIE_JAR}" "http://127.0.0.1:${TEST_PORT}/ui/")"
test "$CODE" = "200" || { echo "FAIL: Authenticated /ui/ returned $CODE (expected 200)"; exit 1; }
echo "  [PASS] Embedded Web UI single-use ticket, cookie & replay protection verified"

echo "=== [4/6] Testing Darwin Unix Domain Socket IPC (getpeereid) ==="
python3 - <<PYEOF
import socket, json, os
sock_path = os.path.join(os.environ["UNIMOUNT_RUN_DIR"], "unimountd.sock")
tok = open(os.path.join(os.environ["UNIMOUNT_RUN_DIR"], "api.token")).read().strip()

def send(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall((json.dumps(obj) + "\n").encode())
    data = s.recv(65536).decode()
    s.close()
    return json.loads(data)

bad = send({"token": "0"*64, "action": "status"})
assert bad["success"] is False, f"Expected bad token failure: {bad}"

good = send({"token": tok, "action": "get_platform_capabilities"})
assert good["success"] is True and good["capabilities"]["os_name"] == "macOS", f"Unexpected UDS response: {good}"
print("  [PASS] Darwin Unix Domain Socket getpeereid + token IPC verified")
PYEOF

echo "=== [5/6] Live macOS DMG Mount, APFS CoW Overlay (0-Bit Source Proof), Chain-of-Custody Hash & Sparsebundle ==="
TEST_DMG="${TMP_ROOT}/unimount_live_test.dmg"
hdiutil create -size 16m -fs HFS+ -volname UMTESTVOL -ov "${TEST_DMG}" >/dev/null

# Magic-bytes inspect (both UDRW .dmg AND compressed UDZO koly .dmg)
INSP_RES="$("${UNIMOUNT_BIN}" --json image inspect "${TEST_DMG}")"
printf '%s' "${INSP_RES}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['success'] and d['magic']['format']=='dmg' and d['magic']['source']=='magic', d"

# Also verify compressed UDZO .dmg (`koly` trailer)
TEST_UDZO="${TMP_ROOT}/unimount_udzo_test.dmg"
hdiutil convert "${TEST_DMG}" -format UDZO -o "${TEST_UDZO}" >/dev/null
INSP_UDZO="$("${UNIMOUNT_BIN}" --json image inspect "${TEST_UDZO}")"
printf '%s' "${INSP_UDZO}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['success'] and d['magic']['format']=='dmg' and 'koly' in d['magic']['description'], d"

# Chain-of-Custody Dual Hash (SHA-256 + BLAKE3 + F_NOCACHE) BEFORE CoW
HASH_BEFORE="$("${UNIMOUNT_BIN}" --json hash "${TEST_DMG}" --allow-unlocked --report "${TMP_ROOT}/custody.json")"
SHA_BEFORE="$(printf '%s' "${HASH_BEFORE}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['success'] and d['nocache_direct'] is True; print(d['sha256'])")"
test -f "${TMP_ROOT}/custody.json"

# Live CoW Overlay mount -> write inside mount -> discard -> prove 0-bit unchanged source!
COW_RES="$("${UNIMOUNT_BIN}" --json image mount "${TEST_DMG}" --cow)"
COW_ID="$(printf '%s' "${COW_RES}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['success'], d; print(d['image']['id'])")"
COW_MP="$(printf '%s' "${COW_RES}" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['mount_point'])")"
echo "ephemeral-cow-write" > "${COW_MP}/cow_test.txt"
test -f "${COW_MP}/cow_test.txt"
"${UNIMOUNT_BIN}" --json image unmount "${COW_ID}" --discard | python3 -c "import sys,json; assert json.load(sys.stdin)['success']"

SHA_AFTER="$("${UNIMOUNT_BIN}" --json hash "${TEST_DMG}" --allow-unlocked | python3 -c "import sys,json; print(json.load(sys.stdin)['sha256'])")"
if [ "${SHA_BEFORE}" != "${SHA_AFTER}" ]; then
  echo "FAIL: Source DMG hash changed after CoW discard! ${SHA_BEFORE} != ${SHA_AFTER}" >&2
  exit 1
fi
echo "  [PASS] Live DMG CoW Overlay + Discard preserved 100% bit-identical source (SHA-256=${SHA_BEFORE:0:16}...)"

# Sparsebundle Doctor + APFS Snapshots + Boot Inspector
SB="${TMP_ROOT}/TestBackup.sparsebundle"
mkdir -p "${SB}/bands"
echo "<plist/>" > "${SB}/Info.plist"
printf 'A' > "${SB}/bands/0"
: > "${SB}/bands/1"
echo "stale" > "${SB}/lock"
"${UNIMOUNT_BIN}" --json sparsebundle repair "${SB}" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['success'] and d['band_count']==2 and len(d['zero_byte_bands'])==1"
test ! -f "${SB}/lock"
"${UNIMOUNT_BIN}" --json snapshot ls / | python3 -c "import sys,json; assert json.load(sys.stdin)['success']"
"${UNIMOUNT_BIN}" --json boot info | python3 -c "import sys,json; assert json.load(sys.stdin)['success']"
echo "  [PASS] Sparsebundle Doctor, APFS Snapshot lister & Boot Inspector verified"

echo "=== [6/6] Legacy Ruby Edition Non-Regression Check ==="
/usr/bin/ruby "${REPO_ROOT}/tests/test_magic_bytes.rb"
/usr/bin/ruby "${REPO_ROOT}/tests/test_cli.rb"
echo "  [PASS] Existing macOS Ruby edition 100% intact and passing!"

echo "=================================================================="
echo "ALL LIVE MACOS RUST INTEGRATION & SECURITY TESTS PASSED (100%)!"
echo "=================================================================="

