#!/usr/bin/env bash
# THE DECISION TEST: tailnet-only vs LAN-included.
#
# Emil's call is tailnet-only, reasoning "workable when I am not at home". That is
# right, but it has a consequence that must be MEASURED, not assumed: the source
# address of a request depends on which INTERFACE the client uses to reach us, not
# on where the client physically lives. So a rack sitting on both LAN and tailnet
# can present as 192.168.1.48 (LAN) or 100.80.52.101 (tailnet) depending only on
# which of the Mac's addresses it dials.
#
# This runs the SAME test server with a TAILNET-ONLY allowlist and drives the same
# client over two different paths, so the two arms differ in exactly one variable.

set -u
PORT=8714
MAC_LAN=192.168.1.79
MAC_TS=100.105.63.58
VENV=/Users/emil/.hermes/fleet/venvs/mesh-registry/bin/python
REPO=/Users/emil/CascadeProjects/mesh-peer-registry
PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  PASS  %s\n' "$*"; }
bad(){ FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$*"; }

lsof -nP -iTCP:$PORT -sTCP:LISTEN >/dev/null 2>&1 && { echo "port $PORT busy"; exit 2; }
cd "$REPO" || exit 2
export MESH_REGISTRY_ALLOW_INSECURE=1
export MESH_REGISTRY_ALLOW_CIDRS="100.64.0.0/10"   # TAILNET ONLY. LAN deliberately excluded.
"$VENV" -c "from mesh_peer_registry.cli import main; main()" --host 0.0.0.0 --port $PORT \
        --store /tmp/tailnet-pair.sqlite >/tmp/tailnet-pair.log 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null; wait $SRV 2>/dev/null' EXIT
for _ in $(seq 1 40); do curl -s -m1 -o /dev/null "http://127.0.0.1:$PORT/health" && break; sleep 0.25; done

rack(){ timeout 15 ssh -o ConnectTimeout=6 -o BatchMode=yes rack \
        "curl.exe -s -o NUL -w \"%{http_code}\" -m 8 $1" 2>/dev/null | tr -d '\r\n ' ; }

echo "== T1 — local wife, loopback: must still work (13 profiles use 127.0.0.1) =="
c=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "http://127.0.0.1:$PORT/health")
[ "$c" = "200" ] && ok "127.0.0.1 -> $c" || bad "127.0.0.1 -> $c (expected 200)"

echo "== T2 — rack over TAILNET ($MAC_TS): must PASS (this is the whole point) =="
c=$(rack "http://$MAC_TS:$PORT/health")
[ "$c" = "200" ] && ok "rack via tailnet -> $c" \
                 || bad "rack via tailnet -> $c (expected 200) — TAILNET-ONLY IS A NON-STARTER"

echo "== T3 — same rack over LAN ($MAC_LAN): must now be REFUSED =="
c=$(rack "http://$MAC_LAN:$PORT/health")
[ "$c" = "403" ] && ok "rack via LAN -> $c (LAN correctly excluded)" \
                 || bad "rack via LAN -> $c (expected 403) — tailnet is not actually exclusive"

echo "== T4 — what source did the tailnet path actually present? =="
grep -c "refused request" /tmp/tailnet-pair.log 2>/dev/null | sed 's/^/  refusals logged: /'
tail -3 /tmp/tailnet-pair.log | sed 's/^/  /'

printf '\n================ RESULT: %d passed, %d failed ================\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
