#!/usr/bin/env bash
#
# build.sh — configure, build and install the patched FreeRADIUS.
# Build the EAP-EDHOC core first: make -C edhoc
#
#   PREFIX=/usr/local freeradius/build.sh      (default; needs sudo for install)
#   PREFIX=$HOME/fr   freeradius/build.sh      (user-owned prefix, no sudo)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
[[ -f $HERE/../edhoc/libedhoc4.a ]] || { echo "build the core first: make -C edhoc" >&2; exit 1; }
cd "$HERE/freeradius-server"
./configure --prefix="$PREFIX" --with-shared-libs --without-rlm_sql --without-rlm_python3 \
  --without-rlm_python --without-rlm_perl --disable-developer > configure.log
make -j"$(nproc)"
if [[ -w $PREFIX ]] || [[ ! -e $PREFIX && -w $(dirname "$PREFIX") ]]; then make install; else sudo make install; fi
echo "FreeRADIUS installed in $PREFIX"
