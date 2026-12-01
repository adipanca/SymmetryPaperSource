#!/usr/bin/env bash
#
# apply.sh — fetch UERANSIM v3.2.7 and apply the EAP-EDHOC patch (UE side of
# the secondary authentication: EAP-EDHOC peer in the 5GSM layer, UE key
# record CUR/NEXT, next-key pool; [E4T] timing lines in UE and gNB; SCTP
# no-delay). Result: ueransim/UERANSIM/.
#
#   ueransim/apply.sh            (then: make -C edhoc; ueransim/build.sh)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TAG=v3.2.7
PATCH="$HERE/ueransim-$TAG-eap-edhoc.patch"
DST="$HERE/UERANSIM"
[[ -d $DST ]] || git clone --branch "$TAG" --depth 1 https://github.com/aligungr/UERANSIM.git "$DST"
cd "$DST"
if git apply --check "$PATCH" 2>/dev/null; then
  git apply "$PATCH"
else
  git apply --reverse --check "$PATCH"   # already applied
fi
echo "UERANSIM $TAG + EAP-EDHOC ready in $DST"
