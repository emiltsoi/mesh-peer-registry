#!/usr/bin/env bash
# Proxy arms: does X-Forwarded-For decide the allowlist verdict, and only when it should?
#
# Devin's CRITICAL: under MESH_REGISTRY_BEHIND_PROXY a same-host proxy presents every
# caller as 127.0.0.1. If the allowlist judged request.remote alone, the boundary would
# look present and admit the internet. These arms prove the header IS honoured behind a
# proxy and IS NOT trusted without one.
set -u
PORT=8713
VENV=/Users/emil/.hermes/fleet/venvs/mesh-registry/bin/python
REPO=/Users/emil/CascadeProjects/mesh-peer-registry
PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  PASS  %s\n' "$*"; }
bad(){ FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$*"; }

run_arm() { # name, behind_proxy(1/0), xff, expected
  local name="$1" bp="$2" xff="$3" want="$4" store="/tmp/proxy-arm-$RANDOM.sqlite"
  cd "$REPO" || exit 2
  MESH_REGISTRY_ALLOW_INSECURE=1 MESH_REGISTRY_ALLOW_CIDRS="192.168.1.0/24" \
  MESH_REGISTRY_BEHIND_PROXY="$bp" \
    "$VENV" -c "from mesh_peer_registry.cli import main; main()" \
      --host 127.0.0.1 --port $PORT --store "$store" >/tmp/proxy-arm.log 2>&1 &
  local srv=$!
  for _ in $(seq 1 40); do curl -s -m1 -o /dev/null "http://127.0.0.1:$PORT/health" && break; sleep 0.25; done
  local code
  if [ -n "$xff" ]; then
    code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "X-Forwarded-For: $xff" "http://127.0.0.1:$PORT/health")
  else
    code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "http://127.0.0.1:$PORT/health")
  fi
  kill $srv 2>/dev/null; wait $srv 2>/dev/null
  [ "$code" = "$want" ] && ok "$name -> $code (expected $want)" || bad "$name -> $code (expected $want)"
}

echo "== ARM P1 — behind proxy, XFF names a STRANGER: must be refused =="
run_arm "behind_proxy=1 XFF=8.8.8.8" 1 "8.8.8.8" 403

echo "== ARM P2 — behind proxy, XFF names an ALLOWED peer: must pass =="
run_arm "behind_proxy=1 XFF=192.168.1.48" 1 "192.168.1.48" 200

echo "== ARM P3 — NOT behind proxy, attacker sets XFF: header must be IGNORED =="
# Direct caller is loopback (always allowed), so 200 is correct here; the proof is that
# the spoofed stranger in the header did not *change* anything. Arm P4 is the real tell.
run_arm "behind_proxy=0 XFF=8.8.8.8" 0 "8.8.8.8" 200

echo "== ARM P4 — control: no XFF at all, loopback =="
run_arm "behind_proxy=0 no-XFF" 0 "" 200

printf '\n================ RESULT: %d passed, %d failed ================\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
