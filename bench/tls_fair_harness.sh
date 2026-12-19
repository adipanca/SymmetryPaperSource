#!/usr/bin/env bash
#
# tls_fair_harness.sh — the proposal against EAP-TLS Hybrid PQC and EAP-TLS
# Classic, each with the CA certificate in the chain (OpenSSL's automatic
# chain building, the default) and leaf only (FreeRADIUS tls-config
# "auto_chain = no", bench client --leaf-only; the CA is pre-installed at
# both ends). ROUNDS x (10 warm-up + N measured) per variant, alternating,
# radiusd restarted per block; one CSV per variant, then tls_fair_analyze.py.
#
#   sudo bench/tls_fair_harness.sh [outdir]    (default results/tls-fair; ROUNDS=4 N=50)
set -uo pipefail
. "$(dirname "$0")/env.sh"
O="${1:-$RESULTS/tls-fair}"
ROUNDS="${ROUNDS:-4}"; N="${N:-50}"
EAP_CONF=$RADDB/mods-available/eap
UE=$CREDDIR/ue/edhoc-ue
PQ="$PQC_TLS"
require_admin
mkdir -p "$O"; rm -f "$O"/*.csv

# auto_chain = yes|no in every tls-config block (inserted after ca_file)
set_chain() {
  python3 - "$EAP_CONF" "$1" <<'PY'
import re, sys
p, v = sys.argv[1], sys.argv[2]
c = open(p).read()
c = re.sub(r"^\s*auto_chain = (yes|no)\s*#\s*tls-fair\n", "", c, flags=re.M)
c = re.sub(r"^(\s*)(ca_file = .*)$", lambda m: f"{m.group(1)}{m.group(2)}\n{m.group(1)}auto_chain = {v}  # tls-fair",
           c, flags=re.M)
open(p, "w").write(c)
PY
}
hyb() { as_user env OPENSSL_CONF="$ROOT/bench/tls/openssl-hybrid.cnf" OPENSSL_MODULES="$PQ/oqs-provider-install/lib" \
          LD_LIBRARY_PATH="$PQ/openssl32-install/lib64:$PQ/liboqs-install/lib" \
          "$HERE/eap_tls_hybrid_bench" --method 6 --rto-ms 40 --max-retx 6 \
          --ca-file "$HERE/tls/certs-pqc/ca.pem" --client-cert "$HERE/tls/certs-pqc/client.pem" "$@"; }
cla() { as_user "$HERE/eap_tls_bench" --method 5 --rto-ms 40 --max-retx 6 \
          --ca-file "$HERE/tls/certs-classic/ca.pem" --client-cert "$HERE/tls/certs-classic/client.pem" "$@"; }
edh() { as_user "$HERE/e2e_radius_bench" --method 4 --rto-ms 40 --max-retx 6 --ue-dir "$UE" --next-keygen pregen "$@"; }

uname -r
for r in $(seq "$ROUNDS"); do
  for v in proposal hybrid-auto hybrid-leaf classic-auto classic-leaf; do
    echo "== $(date +%T) round $r $v (load $(cut -d' ' -f1-3 /proc/loadavg))"
    case $v in *-leaf) set_chain no; lo=--leaf-only ;; *) set_chain yes; lo= ;; esac
    case $v in
      proposal) "$HERE/switch_tls_config.sh" classic >/dev/null; sleep 2
                edh --iters 10 --loss 0 >/dev/null; edh --iters "$N" --loss 0 --csv "$O/$v.csv" --label run$r | tail -1 ;;
      hybrid-*) "$HERE/switch_tls_config.sh" hybrid >/dev/null; sleep 2
                hyb --iters 10 --loss 0 $lo >/dev/null; hyb --iters "$N" --loss 0 $lo --csv "$O/$v.csv" --label run$r | tail -1 ;;
      classic-*) "$HERE/switch_tls_config.sh" classic >/dev/null; sleep 2
                cla --iters 10 --loss 0 $lo >/dev/null; cla --iters "$N" --loss 0 $lo --csv "$O/$v.csv" --label run$r | tail -1 ;;
    esac
  done
done
set_chain yes
"$HERE/switch_tls_config.sh" classic >/dev/null
chown -R "$OWNER" "$O"
python3 "$HERE/tls_fair_analyze.py" "$O"
