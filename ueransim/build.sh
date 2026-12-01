#!/usr/bin/env bash
#
# build.sh — build nr-gnb, nr-ue and nr-cli of the patched UERANSIM against
# the EAP-EDHOC core (make -C edhoc first). Binaries: ueransim/UERANSIM/build/.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
[[ -f $HERE/../edhoc/libedhoc4.a ]] || { echo "build the core first: make -C edhoc" >&2; exit 1; }
cd "$HERE/UERANSIM"
cmake -S . -B cmake-build -DCMAKE_BUILD_TYPE=Release -DEDHOC_DIR="$HERE/../edhoc"
cmake --build cmake-build -j"$(nproc)" --target nr-gnb nr-ue nr-cli
mkdir -p build
cp cmake-build/nr-gnb cmake-build/nr-ue cmake-build/nr-cli build/
echo "UERANSIM binaries in $HERE/UERANSIM/build"
