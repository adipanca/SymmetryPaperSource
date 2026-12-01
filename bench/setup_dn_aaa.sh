#!/usr/bin/env bash
#
# setup_dn_aaa.sh — provision fresh EAP-EDHOC key records and restart radiusd,
# so that every benchmark series starts from a clean, non-rotated state:
#
#   bench/setup_dn_aaa.sh [extra-record-id ...]
#
#   1. installs rlm_eap_edhoc.so from the FreeRADIUS build tree
#      (freeradius/freeradius-server) into $PREFIX/lib
#   2. provisions $CREDDIR/edhoc_db/<record_id>/ (DN-AAA side, indexed in
#      memory by radiusd at start) and $CREDDIR/ue/<record_id>/ (UE side,
#      owned by the invoking user so the harness can store rotated keys);
#      methods 0-3 credentials ($CREDDIR/*03.*) are created once
#   3. restarts radiusd with the classical TLS configuration
#
# Record "edhoc-ue" is always provisioned (e2e_radius_bench). Add e.g. "ue1"
# for the 5G stack and point EDHOC_UE_REC at $CREDDIR/ue/ue1/ue.rec.
#
# The DN-AAA finds <db>/<record_id>/rec.bin by KeyID_B = SHA-256(pk_B) of
# message_1 (in-memory index); the outer EAP identity is the anonymous NAI
# @edhoc.internet. Key records are two-slot files (rec.bin on the DN-AAA,
# ue.rec with CUR/NEXT on the UE).
set -euo pipefail
. "$(dirname "$0")/env.sh"
require_admin

FR_BUILD="${FR_BUILD:-$ROOT/freeradius/freeradius-server/build}"
echo "== install rlm_eap_edhoc.so"
install -m 0755 "$FR_BUILD/lib/local/.libs/rlm_eap_edhoc.so" "$PREFIX/lib/rlm_eap_edhoc.so"

echo "== provision per-UE records in $CREDDIR"
mkdir -p "$CREDDIR"
rm -rf "$CREDDIR/edhoc_db" "$CREDDIR/ue"
"$ROOT/edhoc/edhoc4_keygen" "$CREDDIR" edhoc-ue "$@"
[[ -f $CREDDIR/server03.creds ]] || "$ROOT/edhoc/edhoc03_keygen" "$CREDDIR"
chmod 0700 "$CREDDIR/edhoc_db"
chmod 0755 "$CREDDIR/ue"
chown -R "$OWNER" "$CREDDIR/ue"
chmod 0644 "$CREDDIR/server.pub" "$CREDDIR/ue.pub" "$CREDDIR/ue.vk" "$CREDDIR"/*03.pub
chmod 0600 "$CREDDIR/server.creds" "$CREDDIR/ue.creds" "$CREDDIR/ue.rec" "$CREDDIR/server03.creds"
chmod 0644 "$CREDDIR/ue03.creds"   # read by the harness (test credentials)

echo "== restart radiusd (classical TLS configuration, quiet -f)"
"$HERE/switch_tls_config.sh" classic
