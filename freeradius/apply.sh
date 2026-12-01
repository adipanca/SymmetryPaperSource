#!/usr/bin/env bash
#
# apply.sh — fetch FreeRADIUS release_3_2_6, apply the EAP-EDHOC patch and
# add the rlm_eap_edhoc module. Result: freeradius/freeradius-server/.
#
#   freeradius/apply.sh            (then freeradius/build.sh)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TAG=release_3_2_6
DST="$HERE/freeradius-server"
if [[ ! -d $DST ]]; then
  git clone --branch "$TAG" --depth 1 https://github.com/FreeRADIUS/freeradius-server.git "$DST"
fi
cd "$DST"
if git apply --check "$HERE/freeradius-$TAG-eap-edhoc.patch" 2>/dev/null; then
  git apply "$HERE/freeradius-$TAG-eap-edhoc.patch"
else
  git apply --reverse --check "$HERE/freeradius-$TAG-eap-edhoc.patch"   # already applied
fi
mkdir -p src/modules/rlm_eap/types/rlm_eap_edhoc
cp "$HERE"/rlm_eap_edhoc/{all.mk,rlm_eap_edhoc.c,rlm_eap_edhoc.h} src/modules/rlm_eap/types/rlm_eap_edhoc/
echo "FreeRADIUS $TAG + EAP-EDHOC ready in $DST"
