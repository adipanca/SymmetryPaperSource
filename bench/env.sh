# env.sh — shared settings of the bench scripts (sourced, not run).
# Every value can be overridden from the environment, for example
#   PREFIX=$HOME/fr bench/setup_dn_aaa.sh
# for a FreeRADIUS installed into a user-owned prefix (see README.md).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"     # bench/
ROOT="$(cd "$HERE/.." && pwd)"                            # repository root
PREFIX="${PREFIX:-/usr/local}"                            # FreeRADIUS install prefix
RADDB="${RADDB:-$PREFIX/etc/raddb}"
RADIUSD="${RADIUSD:-$PREFIX/sbin/radiusd}"
RADIUS_LOG="${RADIUS_LOG:-$PREFIX/var/log/radius/radius.log}"
CREDDIR="${CREDDIR:-$PREFIX/etc/edhoc}"                   # EAP-EDHOC key records
RESULTS="${RESULTS:-$ROOT/results}"                       # CSV output
# OpenSSL 3.2 + liboqs + oqs-provider for EAP-TLS Hybrid PQC (bench/tls/build_pqc_tls.sh)
PQC_TLS="${PQC_TLS:-$ROOT/third_party/pqc-tls}"
OWNER="${SUDO_USER:-$(id -un)}"                           # user that runs the harnesses

# run a harness as the invoking user, also when the script runs under sudo
as_user() { if [[ $EUID -eq 0 && $OWNER != root ]]; then sudo -u "$OWNER" "$@"; else "$@"; fi; }
# the script changes the FreeRADIUS configuration and restarts radiusd
require_admin() {
  [[ -w $RADDB ]] || { echo "needs write access to $RADDB (sudo, or a user-owned PREFIX)" >&2; exit 1; }
}
