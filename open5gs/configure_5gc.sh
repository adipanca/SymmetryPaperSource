#!/usr/bin/env bash
#
# configure_5gc.sh — testbed configuration on top of the default Open5GS
# configuration (PLMN 999/70, TAC 1, DNN internet, all NFs on 127.0.0.x):
#   - smf.yaml: EAP secondary authentication for DNN "internet"; the EAP
#     messages go to the DN-AAA through the UPF relay. OPEN5GS_SEC_AUTH=0
#     in the SMF environment turns it off (baseline B of fullstack_bench.sh).
#   - subscriber imsi-999700000000001 with the UERANSIM example key and OP
#     (needs MongoDB and open5gs-dbctl; skipped if mongosh is missing)
# Idempotent.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CFG="${O5GS_CFG:-$HERE/open5gs/install/etc/open5gs}"
python3 - "$CFG/smf.yaml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
if "secondary_auth:" in s:
    print("smf.yaml: already configured"); sys.exit(0)
anchor = "  session:\n"
assert s.count(anchor) == 1, "unexpected smf.yaml layout"
block = ("  # EAP secondary authentication by the DN-AAA during PDU session\n"
         "  # establishment (TS 23.502 Figure 4.3.2.2.1-1, item 6) for these DNNs;\n"
         "  # the EAP messages go to FreeRADIUS through the UPF relay.\n"
         "  # OPEN5GS_SEC_AUTH=0 turns it off (baseline).\n"
         "  secondary_auth:\n"
         "    - dnn: internet\n"
         "      method: edhoc\n")
open(p, "w").write(s.replace(anchor, block + anchor))
print("smf.yaml: secondary_auth added")
PY
if command -v mongosh >/dev/null; then
  "$HERE/open5gs/misc/db/open5gs-dbctl" add imsi-999700000000001 \
    465B5CE8B199B49FAA5F0A2EE238A6BC E8ED289DEBA952E4283B54E88E6183CA || true
else
  echo "mongosh not found: add the subscriber later with open5gs/open5gs/misc/db/open5gs-dbctl"
fi
