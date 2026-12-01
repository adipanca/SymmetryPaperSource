#!/usr/bin/env bash
#
# make_certs.sh — test certificates of the two EAP-TLS baselines (mutual
# authentication; a CA, a server and a client certificate each):
#   certs-classic/  Ed25519            (system OpenSSL)
#   certs-pqc/      ML-DSA-44          (OpenSSL 3.2 + oqs-provider, $PQC_TLS)
# server.pem / client.pem hold certificate and unencrypted key (test only).
#
#   bench/tls/make_certs.sh
set -euo pipefail
. "$(dirname "$0")/../env.sh"
T="$HERE/tls"
SUBJ="/C=FR/ST=Radius/L=Somewhere/O=Example Inc."

OSSL=(openssl); PROV=()
mkset() {   # $1 = dir, $2 = algorithm, $3 = label; OSSL = command, PROV = provider options
  local d="$T/$1" alg="$2" label="$3"
  mkdir -p "$d"; cd "$d"
  printf 'basicConstraints = CA:FALSE\nkeyUsage = digitalSignature\nsubjectAltName = DNS:radius.example.com\n' > v3_server.ext
  printf 'basicConstraints = CA:FALSE\nkeyUsage = digitalSignature\n' > v3_client.ext
  "${OSSL[@]}" req "${PROV[@]}" -x509 -new -newkey "$alg" -nodes -keyout ca.key -out ca.pem -days 3650 \
    -subj "$SUBJ/CN=Example $label Certificate Authority"
  for role in server client; do
    "${OSSL[@]}" req "${PROV[@]}" -new -newkey "$alg" -nodes -keyout $role.key -out $role.csr \
      -subj "$SUBJ/CN=Example $label ${role^} Certificate"
    "${OSSL[@]}" x509 "${PROV[@]}" -req -in $role.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
      -out $role.crt -days 3650 -extfile v3_$role.ext
    cat $role.crt $role.key > $role.pem
  done
  chmod 0644 *.pem
}

mkset certs-classic ed25519 "Classic"
O32="$PQC_TLS/openssl32-install"
if [[ -x $O32/bin/openssl ]]; then
  OSSL=(env LD_LIBRARY_PATH="$O32/lib64:$PQC_TLS/liboqs-install/lib"
        OPENSSL_MODULES="$PQC_TLS/oqs-provider-install/lib" "$O32/bin/openssl")
  PROV=(-provider default -provider oqsprovider)
  mkset certs-pqc mldsa44 "PQC Hybrid"
else
  echo "certs-pqc skipped: build the PQC TLS toolchain first (bench/tls/build_pqc_tls.sh)" >&2
fi
echo "certificates in $T/certs-classic and $T/certs-pqc"
