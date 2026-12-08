#!/usr/bin/env bash
# Controlled pair for the mesh-peer-registry allowlist, with a GENUINE foreign source.
#
# THE PROBLEM THIS SOLVES
# The fail-open mutant on `_peer_allowed` survived every unit test I could write,
# because no test on this host could originate a request from an address outside the
# allowlist. aiohttp's test client cannot forge `request.remote`; loopback is always
# allowed. So the refusal arm was structurally unexercised — the guard's most
# important branch had never once been observed doing its job.
#
# THE TOPOLOGY THAT FIXES IT (measured, not assumed)
#   Mac:   en1 192.168.1.79  (the subnet we ALLOW)
#          en0 192.168.0.2   (a DIFFERENT subnet we REFUSE)
#   rack:  192.168.1.48  LAN      -> reaches the Mac via en1, source 192.168.1.48
#          192.168.0.105 other    -> reaches the Mac via en0, source 192.168.0.105
#          100.80.52.101 tailnet
#
# So one client, one moment, one test server, two source addresses that differ in
# exactly ONE variable. The allow arm and the refuse arm are the same request from
# the same host over different interfaces. That is a real controlled pair, not a
# hopeful curl.
#
# Every arm asserts its OWN expectation. A single-arm green proves nothing.

set -u
PORT=8712
MAC_LAN=192.168.1.79
MAC_OTH=192.168.0.2
VENV=/Users/emil/.hermes/fleet/venvs/mesh-registry/bin/python
REPO=/Users/emil/CascadeProjects/mesh-peer-registry
PASS=0; FAIL=0

say() { printf '\n== %s ==\n' "$*"; }
ok()  { PASS=$((PASS+1)); printf '  PASS  %s\n' "$*"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$*"; }

# --- start the test instance (NEVER the live one on 8646) ---------------------
lsof -nP -iTCP:$PORT -sTCP:LISTEN >/dev/null 2>&1 && { echo "port $PORT busy, abort"; exit 2; }
cd "$REPO" || exit 2
export MESH_REGISTRY_ALLOW_INSECURE=1
export MESH_REGISTRY_ALLOW_CIDRS="192.168.1.0/24"     # allow LAN, NOT 192.168.0.0/24
"$VENV" -c "from mesh_peer_registry.cli import main; main()" --host 0.0.0.0 --port $PORT \
        --store /tmp/allowlist-pair.sqlite >/tmp/allowlist-pair.log 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null; wait $SRV 2>/dev/null' EXIT

for i in $(seq 1 40); do
  curl -s -m 1 -o /dev/null "http://127.0.0.1:$PORT/health" && break
  sleep 0.25
done

code() { curl -s -o /dev/null -w '%{http_code}' -m 6 "$1" 2>/dev/null || echo "000"; }
rack() { timeout 15 ssh -o ConnectTimeout=6 -o BatchMode=yes rack \
         "curl.exe -s -o NUL -w \"%{http_code}\" -m 6 $1" 2>/dev/null | tr -d '\r\n ' ; }

say "ARM 1 — loopback, same host, always allowed (the family's local path)"
c=$(code "http://127.0.0.1:$PORT/health")
[ "$c" = "200" ] && ok "127.0.0.1 -> $c (expected 200)" || bad "127.0.0.1 -> $c (expected 200)"

say "ARM 2 — rack from 192.168.1.48 via en1, INSIDE the allowlist (must pass)"
c=$(rack "http://$MAC_LAN:$PORT/health")
[ "$c" = "200" ] && ok "rack@192.168.1.48 -> $c (expected 200)" \
                 || bad "rack@192.168.1.48 -> $c (expected 200) — the legitimate LAN sister is broken"

say "ARM 3 — rack from 192.168.0.105 via en0, OUTSIDE the allowlist (must REFUSE)"
c=$(rack "http://$MAC_OTH:$PORT/health")
[ "$c" = "403" ] && ok "rack@192.168.0.105 -> $c (expected 403)" \
                 || bad "rack@192.168.0.105 -> $c (expected 403) — REFUSAL ARM NOT ENFORCED"

say "ARM 4 — the same foreign source must not register either (not just /health)"
c=$(timeout 15 ssh -o ConnectTimeout=6 -o BatchMode=yes rack \
     "curl.exe -s -o NUL -w \"%{http_code}\" -m 6 -X POST -H \"Content-Type: application/json\" -d \"{}\" http://$MAC_OTH:$PORT/register" 2>/dev/null | tr -d '\r\n ')
[ "$c" = "403" ] && ok "POST /register from 192.168.0.105 -> $c (expected 403)" \
                 || bad "POST /register from 192.168.0.105 -> $c (expected 403)"

say "ARM 5 — reason code must name the boundary, not a generic error"
body=$(timeout 15 ssh -o ConnectTimeout=6 -o BatchMode=yes rack \
       "curl.exe -s -m 6 http://$MAC_OTH:$PORT/health" 2>/dev/null | tr -d '\r')
case "$body" in
  *"source address not allowed"*) ok "refusal body says: source address not allowed" ;;
  *) bad "refusal body unexpected: $body" ;;
esac

printf '\n================ RESULT: %d passed, %d failed ================\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
