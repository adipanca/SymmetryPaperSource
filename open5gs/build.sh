#!/usr/bin/env bash
#
# build.sh — build the patched Open5GS and install it (with its default
# configuration files) into open5gs/open5gs/install, then apply the testbed
# configuration (configure_5gc.sh).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/open5gs"
meson setup build --prefix="$PWD/install"
ninja -C build
ninja -C build install
"$HERE/configure_5gc.sh"
