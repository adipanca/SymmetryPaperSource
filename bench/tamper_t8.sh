#!/usr/bin/env bash
#
# tamper_t8.sh — T8 (key substitution) over RADIUS. A rogue responder holds
# the leaked current one-time sk_B of the UE "edhoc-ue" (and the public pk_A,
# VK_I, ID_CRED_I) but not the DN-AAA's ML-DSA key; it signs sigma_R with a
# fresh ML-DSA-44 key of its own: (a) under the DN-AAA's ID_CRED_R, (b) under
# another ID_CRED_R. It runs as a second radiusd on ROGUE_PORT from a copy of
# the configuration; the honest DN-AAA is not touched. The UE (a copy of its
# record, so the honest pair stays in step) must refuse message_2: EAP-Failure
# at the UE, no MSK.
#
# OLD_BENCH=<e2e_radius_bench built from a commit before the VK pin> runs the
# same attack against that UE (expected: ACCEPTED, the bug the pin fixes).
#
#   bench/tamper_t8.sh [iterations] [out file]      (default 20, results/t8-radius.txt)
set -euo pipefail
source "$(dirname "$0")/env.sh"
N="${1:-20}"
OUT="${2:-$RESULTS/t8-radius.txt}"
ROGUE_PORT="${ROGUE_PORT:-21912}"
T="$(mktemp -d)"
ROGUE_PID=
cleanup() { [[ -n $ROGUE_PID ]] && kill "$ROGUE_PID" 2>/dev/null || true; rm -rf "$T"; }
trap cleanup EXIT
make -s -C "$HERE" t8_rogue e2e_radius_bench >/dev/null

# the configuration of the rogue: same modules, own port, own key records
cp -a "$RADDB" "$T/raddb"
for f in "$T"/raddb/sites-enabled/* "$T"/raddb/sites-available/*; do
  [[ -f $f ]] || continue
  sed -i -E "s/^([[:space:]]*port[[:space:]]*=[[:space:]]*)(1812|21812)\b/\1$ROGUE_PORT/; \
             s/^([[:space:]]*port[[:space:]]*=[[:space:]]*)(1813|21813)\b/\1$((ROGUE_PORT + 1))/; \
             s/^([[:space:]]*port[[:space:]]*=[[:space:]]*)(18120|28120)\b/\1$((ROGUE_PORT + 2))/" "$f"
done
sed -i -E "s|^([[:space:]]*db[[:space:]]*=[[:space:]]*).*edhoc_db.*|\1$T/rogue_db|" "$T/raddb/mods-available/eap"
sed -i -E "s|^([[:space:]]*pidfile[[:space:]]*=).*|\1 $T/radiusd.pid|" "$T/raddb/radiusd.conf"

start_rogue() {
  [[ -n $ROGUE_PID ]] && { kill "$ROGUE_PID" 2>/dev/null || true; wait "$ROGUE_PID" 2>/dev/null || true; }
  "$RADIUSD" -f -l "$T/rogue.log" -d "$T/raddb" &
  ROGUE_PID=$!
  for _ in $(seq 50); do grep -q "Ready to process" "$T/rogue.log" 2>/dev/null && return 0; sleep 0.1; done
  echo "rogue radiusd did not start, see $T/rogue.log" >&2; cat "$T/rogue.log" >&2; exit 1
}

run_ue() {   # <bench> <label>
  rm -rf "$T/ue" && cp -a "$CREDDIR/ue/edhoc-ue" "$T/ue"
  as_user "$1" --method 4 --ue-dir "$T/ue" --iters "$N" --port "$ROGUE_PORT" > "$T/ue.out" 2> "$T/ue.err" || true
  local pass fail reason
  pass=$(grep -c ': PASS ' "$T/ue.out" || true)
  fail=$(grep -c ': FAIL ' "$T/ue.out" || true)
  reason=$(grep -o 'message_2 refused: .*' "$T/ue.err" | sort | uniq -c | sed 's/^ *//' | paste -sd';' || true)
  printf '%-58s %2d/%d ACCEPTED, %2d refused  %s\n' "$2" "$pass" "$N" "$fail" "${reason:-}" | tee -a "$OUT"
}

mkdir -p "$(dirname "$OUT")"
: > "$OUT"
echo "T8 over RADIUS, $(date -u +%FT%TZ), $N handshakes per case, rogue radiusd on UDP $ROGUE_PORT" | tee -a "$OUT"
for c in same other; do
  rm -rf "$T/rogue_db" && mkdir -p "$T/rogue_db"
  "$HERE/t8_rogue" "$CREDDIR/edhoc_db/edhoc-ue" "$T/rogue_db/edhoc-ue" $([[ $c == other ]] && echo other) >/dev/null
  start_rogue
  label="($([[ $c == same ]] && echo a || echo b)) leaked sk_B + rogue ML-DSA, $([[ $c == same ]] && echo "DN-AAA's" || echo other) ID_CRED_R:"
  run_ue "$HERE/e2e_radius_bench" "$label"
  if [[ -n ${OLD_BENCH:-} && $c == same ]]; then
    run_ue "$OLD_BENCH" "    same attack, UE before the VK pin ($(basename "$(dirname "$(dirname "$OLD_BENCH")")")):"
  fi
done
