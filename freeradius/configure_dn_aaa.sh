#!/usr/bin/env bash
#
# configure_dn_aaa.sh — turn a freshly installed FreeRADIUS configuration
# into the DN-AAA of the testbed:
#   - mods-available/eap: default_eap_type = edhoc and the edhoc { } block
#     (key records in $CREDDIR, next-key pool, anonymous realm)
#   - EAP-TLS baselines: tls-common uses the Ed25519 certificates of
#     bench/tls/certs-classic, a second tls-config "tls-hybrid-pqc" uses the
#     ML-DSA-44 certificates of bench/tls/certs-pqc (bench/tls/make_certs.sh)
#   - RADIUS clients: the default "localhost" client (127.0.0.1, secret
#     testing123) of clients.conf serves the UPF relay and the harnesses
# Idempotent. The RADIUS secret is the FreeRADIUS example secret: change it
# outside a closed testbed.
#
#   PREFIX=/usr/local freeradius/configure_dn_aaa.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PREFIX="${PREFIX:-/usr/local}"
RADDB="${RADDB:-$PREFIX/etc/raddb}"
CREDDIR="${CREDDIR:-$PREFIX/etc/edhoc}"
CERTS="${CERTS:-$ROOT/bench/tls}"
python3 - "$RADDB/mods-available/eap" "$CREDDIR" "$CERTS" <<'PY'
import re, sys
path, cred, certs = sys.argv[1:4]
s = open(path).read()
if "edhoc {" not in s:
    s = s.replace("\tdefault_eap_type = md5", "\tdefault_eap_type = edhoc", 1)
    block = f"""
	#  EAP-EDHOC (type 56): the proposed hybrid PQC protocol (method 4) and
	#  EDHOC methods 0-3. Key records: {cred} (bench/setup_dn_aaa.sh).
	edhoc {{
		xwing_next_keygen = "pregen"
		xwing_pool_size = 64
		db = {cred}/edhoc_db
		anon_realm = "edhoc.internet"
		creds03 = {cred}/server03.creds
		peer_pub03 = {cred}/ue03.pub
	}}

	#  EAP-TLS Hybrid PQC baseline: ML-DSA-44 certificates, hybrid group
	#  X25519MLKEM768 (radiusd started by bench/switch_tls_config.sh hybrid)
	tls-config tls-hybrid-pqc {{
		private_key_file = {certs}/certs-pqc/server.pem
		certificate_file = {certs}/certs-pqc/server.pem
		ca_file = {certs}/certs-pqc/ca.pem
		#  OpenSSL's security level checks do not know ML-DSA: level 0
		cipher_list = "DEFAULT:@SECLEVEL=0"
		cipher_server_preference = no
		#  FreeRADIUS otherwise sets prime256v1 and resets the hybrid group
		ecdh_curve = "X25519MLKEM768:x25519"
		#  ML-DSA certificates and the hybrid group exist only in TLS 1.3
		tls_min_version = "1.3"
		tls_max_version = "1.3"
	}}
"""
    i = s.index("\ttls-config tls-common {")
    s = s[:i] + block.lstrip("\n") + "\n" + s[i:]
    # EAP-TLS Classic: Ed25519 certificates, TLS 1.3
    t = s.index("\ttls-config tls-common {")
    e = s.index("\n\t}\n", t)
    blk = s[t:e]
    blk = re.sub(r"\n\t\tprivate_key_file = .*", f"\n\t\tprivate_key_file = {certs}/certs-classic/server.pem", blk, count=1)
    blk = re.sub(r"\n\t\tcertificate_file = .*", f"\n\t\tcertificate_file = {certs}/certs-classic/server.pem", blk, count=1)
    blk = re.sub(r"\n\t\tca_file = .*", f"\n\t\tca_file = {certs}/certs-classic/ca.pem", blk, count=1)
    blk = re.sub(r"\n\t\t#?\s*tls_max_version = .*", "\n\t\ttls_max_version = \"1.3\"", blk, count=1)
    blk = re.sub(r"\n\t\t#?\s*ecdh_curve = .*", "\n\t\tecdh_curve = \"x25519\"", blk, count=1)
    s = s[:t] + blk + s[e:]
    open(path, "w").write(s)
    print("eap: edhoc and tls-hybrid-pqc added")
else:
    print("eap: already configured")
PY
# The UPF relay and the harnesses run on the loopback: the default client
# "localhost" of clients.conf (secret testing123) covers them.
echo "DN-AAA configuration done in $RADDB"
