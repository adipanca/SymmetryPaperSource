#!/usr/bin/env bash
#
# switch_tls_config.sh — point the FreeRADIUS EAP-TLS method block ("tls {}")
# at the classical tls-config (EAP-TLS Classic, Ed25519 certificates) or the
# hybrid one (EAP-TLS Hybrid PQC: ML-DSA-44 certificates, X25519MLKEM768),
# then (re)start radiusd. Also used to restart radiusd for EAP-EDHOC.
#
#   bench/switch_tls_config.sh classic | hybrid | stop | status
#
# One "tls {}" instance holds one certificate set, and the hybrid group is
# chosen process-wide through OPENSSL_CONF / OPENSSL_MODULES, so the two
# EAP-TLS baselines are measured one after the other, each against its own
# radiusd process.
#
# radiusd runs in quiet foreground mode (-f, not -X), in the background,
# logging to $RADIUS_RUN_LOG; the script waits until UDP 1812 listens. -X
# prints every attribute of every request: under thousands of handshakes it
# made radiusd fall behind and produced ~2 s retransmission outliers. -f runs
# the same request path without that logging.
#
# The hybrid mode loads OpenSSL 3.2 (LD_LIBRARY_PATH), liboqs and
# oqs-provider from $PQC_TLS (bench/tls/build_pqc_tls.sh): oqs-provider
# supports ML-DSA-44 as a TLS 1.3 signature algorithm only from OpenSSL 3.2.
set -uo pipefail
. "$(dirname "$0")/env.sh"
EAP_CONF=$RADDB/mods-available/eap
RADIUS_RUN_LOG="${RADIUS_RUN_LOG:-/tmp/radiusd}"

mode="${1:-status}"

stop_radiusd() {
    if pgrep -x radiusd >/dev/null 2>&1; then
        pkill -x radiusd 2>/dev/null
        for i in $(seq 1 20); do
            pgrep -x radiusd >/dev/null 2>&1 || break
            sleep 0.3
        done
    fi
}

wait_listening() {
    for i in $(seq 1 30); do
        if ss -uln 2>/dev/null | grep -q ':1812 '; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

case "$mode" in
  classic)
    require_admin
    sed -i 's/^\(\s*tls = \)tls-hybrid-pqc/\1tls-common/' "$EAP_CONF"
    stop_radiusd
    ( unset OPENSSL_CONF OPENSSL_MODULES
      "$RADIUSD" -f > "$RADIUS_RUN_LOG-classic.log" 2>&1 & )
    if wait_listening; then
        echo "[switch_tls_config] radiusd (classic, tls-common) listening on :1812"
    else
        echo "[switch_tls_config] ERROR: radiusd did not start; see $RADIUS_RUN_LOG-classic.log" >&2
        exit 1
    fi
    ;;
  hybrid)
    require_admin
    sed -i 's/^\(\s*tls = \)tls-common/\1tls-hybrid-pqc/' "$EAP_CONF"
    stop_radiusd
    ( export OPENSSL_CONF="$ROOT/bench/tls/openssl-hybrid.cnf"
      export OPENSSL_MODULES="$PQC_TLS/oqs-provider-install/lib"
      export LD_LIBRARY_PATH="$PQC_TLS/openssl32-install/lib64:$PQC_TLS/liboqs-install/lib:${LD_LIBRARY_PATH:-}"
      "$RADIUSD" -f > "$RADIUS_RUN_LOG-hybrid.log" 2>&1 & )
    if wait_listening; then
        echo "[switch_tls_config] radiusd (hybrid, tls-hybrid-pqc) listening on :1812"
    else
        echo "[switch_tls_config] ERROR: radiusd did not start; see $RADIUS_RUN_LOG-hybrid.log" >&2
        exit 1
    fi
    ;;
  stop)
    stop_radiusd
    echo "[switch_tls_config] radiusd stopped"
    ;;
  status)
    grep -n "tls = tls-" "$EAP_CONF" | head -1
    if pgrep -x radiusd >/dev/null 2>&1; then
        echo "radiusd: running (pid $(pgrep -x radiusd | tr '\n' ' '))"
    else
        echo "radiusd: not running"
    fi
    ;;
  *)
    echo "usage: $0 classic|hybrid|stop|status" >&2
    exit 2
    ;;
esac
