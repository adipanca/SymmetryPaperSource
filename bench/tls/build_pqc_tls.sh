#!/usr/bin/env bash
#
# build_pqc_tls.sh — the TLS toolchain of the EAP-TLS Hybrid PQC baseline,
# built into $PQC_TLS (default third_party/pqc-tls, not in git):
#   OpenSSL 3.2.6   oqs-provider needs >= 3.2 for ML-DSA-44 as a TLS 1.3
#                   signature algorithm; radiusd and the harness load it
#                   through LD_LIBRARY_PATH (the system OpenSSL stays)
#   liboqs          commit 14b9e6ad95697fd846bc014382b0bd853672b409
#   oqs-provider    commit 7e70df2dbe46fd98c5e22aec5ebb74cff4b2e9cf
# These are the versions used for the paper's measurements.
#
#   bench/tls/build_pqc_tls.sh
set -euo pipefail
. "$(dirname "$0")/../env.sh"
mkdir -p "$PQC_TLS"; cd "$PQC_TLS"
J="$(nproc)"

if [[ ! -x openssl32-install/bin/openssl ]]; then
  [[ -d openssl32 ]] || git clone --branch openssl-3.2.6 --depth 1 https://github.com/openssl/openssl.git openssl32
  (cd openssl32 && ./Configure --prefix="$PQC_TLS/openssl32-install" --openssldir="$PQC_TLS/openssl32-install/ssl" shared \
     && make -j"$J" && make install_sw install_ssldirs)
fi
if [[ ! -d liboqs-install ]]; then
  [[ -d liboqs ]] || { git clone https://github.com/open-quantum-safe/liboqs.git liboqs; git -C liboqs checkout 14b9e6ad95697fd846bc014382b0bd853672b409; }
  cmake -S liboqs -B liboqs/build -DCMAKE_INSTALL_PREFIX="$PQC_TLS/liboqs-install" -DBUILD_SHARED_LIBS=ON \
    -DOPENSSL_ROOT_DIR="$PQC_TLS/openssl32-install" -DCMAKE_BUILD_TYPE=Release
  cmake --build liboqs/build -j"$J" && cmake --install liboqs/build
fi
if [[ ! -f oqs-provider-install/lib/oqsprovider.so ]]; then
  [[ -d oqs-provider ]] || { git clone https://github.com/open-quantum-safe/oqs-provider.git oqs-provider; git -C oqs-provider checkout 7e70df2dbe46fd98c5e22aec5ebb74cff4b2e9cf; }
  cmake -S oqs-provider -B oqs-provider/build -DOPENSSL_ROOT_DIR="$PQC_TLS/openssl32-install" \
    -Dliboqs_DIR="$PQC_TLS/liboqs-install/lib/cmake/liboqs" -DCMAKE_BUILD_TYPE=Release
  cmake --build oqs-provider/build -j"$J"
  mkdir -p oqs-provider-install/lib && cp oqs-provider/build/lib/oqsprovider.so oqs-provider-install/lib/
fi
echo "PQC TLS toolchain ready in $PQC_TLS"
