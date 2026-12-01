#!/usr/bin/env bash
#
# apply.sh — fetch Open5GS at commit 70310979c (v2.7.2-173-g70310979c, the
# base of the testbed) and apply the secondary-authentication patch
# (SMF EAP authenticator + RADIUS client towards the UPF relay, UPF EAP
# relay to the DN-AAA, AMF delivery of the N1-only PDU Session
# Authentication Command/Result). Result: open5gs/open5gs/.
#
#   open5gs/apply.sh             (then open5gs/build.sh)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE=70310979c
PATCH="$HERE/open5gs-$BASE-secondary-auth.patch"
DST="$HERE/open5gs"
[[ -d $DST ]] || git clone https://github.com/open5gs/open5gs.git "$DST"
cd "$DST"
if git diff --quiet; then      # pristine tree: check out the base, apply
  git checkout -q "$BASE"
  git apply "$PATCH"
else
  git apply --reverse --check "$PATCH"   # already applied
fi
echo "Open5GS $(git describe --tags "$BASE") + secondary authentication ready in $DST"
