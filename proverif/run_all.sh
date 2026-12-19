#!/usr/bin/env bash
# Run every ProVerif model of this directory, one ProVerif process per query,
# and write a summary table per model to results/SUMMARY.txt (or $SUMMARY).
#
#   ./run_all.sh                 (ProVerif 2.05 on PATH)
#   JOBS=3 TMO=3600 MEM=10G ./run_all.sh
#
# Every process runs with a memory limit of $MEM (systemd-run --user --scope,
# MemoryMax, no swap; without a user systemd: ulimit -v) and a timeout of
# $TMO seconds. A watchdog stops the oldest ProVerif when MemAvailable falls
# below MIN_AVAIL_KB. A query stopped by a limit is reported as
# "NOT CONCLUDED", never as false.
# Compare a new run with the published one: ./compare_summary.sh results/SUMMARY.txt <new>
set -u
cd "$(dirname "$0")"
JOBS="${JOBS:-3}"; TMO="${TMO:-3600}"; MEM="${MEM:-10G}"; MIN_AVAIL_KB="${MIN_AVAIL_KB:-3000000}"
SUMMARY="${SUMMARY:-results/SUMMARY.txt}"
W="${WORK:-results/runs}"; rm -rf "$W"; mkdir -p "$W" "$(dirname "$SUMMARY")"

python3 gen_m4v5.py > /dev/null     # regenerate the proposal's models

if systemd-run --user --scope -q -p MemoryMax=1M true 2>/dev/null; then LIMIT=systemd; else LIMIT=ulimit; fi
run_one() {
  local pv=$1 out=${1%.pv}.out
  if [ "$LIMIT" = systemd ]; then
    /usr/bin/time -f "%e %M" -o "${out}.time" systemd-run --user --scope -q -p MemoryMax="$MEM" -p MemorySwapMax=0 \
      timeout "$TMO" nice -n 5 proverif "$pv" > "$out" 2>&1
  else
    local kb; kb=$(numfmt --from=iec "$MEM"); kb=$((kb / 1024))
    /usr/bin/time -f "%e %M" -o "${out}.time" bash -c "ulimit -v $kb; exec timeout $TMO nice -n 5 proverif '$pv'" > "$out" 2>&1
  fi
  echo $? > "${out}.rc"
}
export -f run_one; export TMO MEM LIMIT

( while sleep 5; do
    a=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
    if [ "$a" -lt "$MIN_AVAIL_KB" ]; then
      echo "$(date +%T) MemAvailable ${a} kB: stopping the oldest proverif" >> "$W/watchdog.log"
      pkill -KILL -o -x proverif
    fi
  done ) & WD=$!
trap 'kill $WD 2>/dev/null' EXIT

MODELS=()
for k in classical quantum kci pcs fs_noerase recovery nextkey noid_classical t7_classical \
         expose_skA expose_skB nosig_skA nosig_skB keysub keysub_nopin pcs_transition pcs_transition_sigleak; do
  MODELS+=("edhoc_m4v5_$k.pv")
done
for m in 0 1 2 3; do for k in classical quantum kci; do MODELS+=("edhoc_m${m}_$k.pv"); done; done
for t in classic hybrid; do for k in classical quantum kci; do MODELS+=("eaptls_${t}_$k.pv"); done; done

# keep_query FILE K: FILE with every query statement removed except the
# K-th; a statement runs from "query" to the line that ends in "."
keep_query() {
  awk -v k="$2" '
    /^query/ { n++; inq = 1 }
    { if (!inq || n == k) print }
    inq && /\.[ \t]*(\(\*.*\*\))?[ \t]*$/ { inq = 0 }
  ' "$1"
}
for f in "${MODELS[@]}"; do
  n=$(grep -c '^query' "$f")
  for i in $(seq 1 "$n"); do keep_query "$f" "$i" > "$W/${f%.pv}_q${i}.pv"; done
done
ls "$W"/*_q*.pv | xargs -P "$JOBS" -I{} bash -c 'run_one {}'

{
  proverif -help 2>&1 | head -1
  echo "One ProVerif process per query, memory limit $MEM, timeout ${TMO}s"
  for f in "${MODELS[@]}"; do
    b=${f%.pv}
    echo "=================================================================="
    echo "$f"
    printf "  %-6s %7s %8s  %s\n" query time peakmem result
    n=$(ls "$W/${b}"_q*.pv | wc -l)
    for i in $(seq 1 "$n"); do
      o="$W/${b}_q${i}.out"; read -r t m < <(tail -1 "$o.time" 2>/dev/null) || { t=?; m=0; }
      rc=$(cat "$o.rc" 2>/dev/null || echo ?)
      r=$(sed -n '/Verification summary/,/^-\{20,\}/p' "$o" | grep -E "^Query" | sed 's/^Query //')
      [ -z "$r" ] && r="NOT CONCLUDED (exit $rc$(grep -m1 -ioE 'out of memory|allocation failure|Fatal error[^.]*|^Error.*' "$o" | sed 's/^/, /'))"
      printf "  q%-5s %6ss %6dMB  %s\n" "$i" "$t" $((m / 1024)) "$r"
    done
  done
  echo DONE
} | tee "$SUMMARY"
