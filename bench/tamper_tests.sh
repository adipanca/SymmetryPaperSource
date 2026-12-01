#!/usr/bin/env bash
#
# tamper_tests.sh — message_1 tamper tests T1-T7 against the live radiusd,
# 20 times each; the harness (e2e_radius_tamper) changes message_1:
#   T1 KeyID_B header, 1 bit       T2 KeyID_B header of another UE
#   T3 ct_B, 1 bit                 T4 AEAD ciphertext, 1 bit
#   T5 old message_1 replayed      T6 current message_1 in a second session
#   T7 KeyID_B inside PT1 != header (must be refused)
#
#   bench/tamper_tests.sh [iters=20] [suffix=v5pg]
#   then bench/tamper_analyze.py [suffix]
#
# The records are provisioned anew first. UE results:
# results/tamper-<suffix>-raw/ue.csv; per test the [E4T] aaa_msg1 lines of
# the DN-AAA: v5-T<n>.e4t.
set -uo pipefail
. "$(dirname "$0")/env.sh"
N="${1:-20}"; SFX="${2:-v5pg}"; v=v5
OUT="$RESULTS/tamper-$SFX-raw"
UE=$CREDDIR/ue
require_admin
rm -rf "$OUT"; mkdir -p "$OUT"
export E4_TIMING=1
export E4_TIMING_FILE="$OUT/current.e4t"
: > "$E4_TIMING_FILE"; chmod 0666 "$E4_TIMING_FILE"
chown -R "$OWNER" "$OUT"

"$HERE/setup_dn_aaa.sh" ue2 | tail -1
sleep 2
for t in 1 2 3 4 5 6 7; do
  as_user "$HERE/e2e_radius_tamper" --method 4 --ue-dir "$UE/edhoc-ue" \
    --other-ue-dir "$UE/ue2" --rto-ms 40 --max-retx 6 --tamper "$t" --iters "$N" \
    --csv "$OUT/ue.csv" --label "$v"
  sleep 0.5
  mv "$E4_TIMING_FILE" "$OUT/$v-T$t.e4t"
  : > "$E4_TIMING_FILE"; chmod 0666 "$E4_TIMING_FILE"
  echo "T$t: $(grep -c aaa_msg1 "$OUT/$v-T$t.e4t") aaa_msg1 lines"
done
rm -f "$E4_TIMING_FILE"
"$HERE/setup_dn_aaa.sh" | tail -1
chown -R "$OWNER" "$OUT"
