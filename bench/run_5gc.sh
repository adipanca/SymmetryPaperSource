#!/usr/bin/env bash
#
# run_5gc.sh — start the Open5GS 5G core NFs of the testbed (patched build,
# open5gs/apply.sh) with the UPF EAP relay, logging to $LIVE_LOGDIR. Used by
# fullstack_bench.sh; the UPF needs root (ogstun).
#
#   O5GS=open5gs/open5gs bench/run_5gc.sh
set -uo pipefail
. "$(dirname "$0")/env.sh"
O5GS="${O5GS:-$ROOT/open5gs/open5gs}"
BIN="${O5GS_BIN:-$O5GS/build}"
CFG="${O5GS_CFG:-$O5GS/install/etc/open5gs}"
LOGDIR="${LIVE_LOGDIR:-$RESULTS/logs-5gc-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$LOGDIR"

# UPF relay: SMF -> UPF relay (UDP 3870) -> DN-AAA (RADIUS, UDP 1812)
export OPEN5GS_EAP_RELAY_ADDR=127.0.0.1
export OPEN5GS_EAP_RELAY_PORT=3870
export OPEN5GS_RADIUS_SERVER=127.0.0.1
export OPEN5GS_RADIUS_PORT=1812
export OPEN5GS_RADIUS_SECRET="${OPEN5GS_RADIUS_SECRET:-testing123}"   # FreeRADIUS example secret

start_nf() {
  local name="$1" path="$2" cfg="$3"
  nohup "$path" -c "$cfg" > "$LOGDIR/$name.log" 2>&1 &
  echo "  started $name (pid $!)"
}

echo "[5gc] launching NFs -> $LOGDIR"
start_nf nrfd  "$BIN/src/nrf/open5gs-nrfd"   "$CFG/nrf.yaml"
sleep 1
start_nf scpd  "$BIN/src/scp/open5gs-scpd"   "$CFG/scp.yaml"
sleep 1
start_nf udrd  "$BIN/src/udr/open5gs-udrd"   "$CFG/udr.yaml"
start_nf udmd  "$BIN/src/udm/open5gs-udmd"   "$CFG/udm.yaml"
start_nf ausfd "$BIN/src/ausf/open5gs-ausfd" "$CFG/ausf.yaml"
start_nf nssfd "$BIN/src/nssf/open5gs-nssfd" "$CFG/nssf.yaml"
start_nf bsfd  "$BIN/src/bsf/open5gs-bsfd"   "$CFG/bsf.yaml"
start_nf pcfd  "$BIN/src/pcf/open5gs-pcfd"   "$CFG/pcf.yaml"
sleep 1
start_nf upfd  "$BIN/src/upf/open5gs-upfd"   "$CFG/upf.yaml"
start_nf smfd  "$BIN/src/smf/open5gs-smfd"   "$CFG/smf.yaml"
sleep 1
start_nf amfd  "$BIN/src/amf/open5gs-amfd"   "$CFG/amf.yaml"
sleep 2
echo "[5gc] NFs up. LOGDIR=$LOGDIR"
