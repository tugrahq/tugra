#!/usr/bin/env bash
# Runs the OpenID Foundation conformance plans Config OP and Basic OP against a
# Tugra built from this checkout, all in local containers. Nothing is sent to the
# hosted certification service, and every secret is made for this run.
#
# Needs Docker with compose, openssl and python3. Arguments are names of tests,
# to run only those. KEEP=1 leaves the containers up, with the suite at
# https://127.0.0.1:${SUITE_PORT:-18443}.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
CERT_DIR=$(mktemp -d)
export CERT_DIR
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
CLIENT_ONE_SECRET=$(openssl rand -hex 32)
CLIENT_TWO_SECRET=$(openssl rand -hex 32)
CLIENT_POST_SECRET=$(openssl rand -hex 32)
SETUP_SECRET=$(openssl rand -hex 32)
LOGOUT_ONE_SECRET=$(openssl rand -hex 32)
LOGOUT_TWO_SECRET=$(openssl rand -hex 32)
BACKCHANNEL_ONE_SECRET=$(openssl rand -hex 32)
BACKCHANNEL_TWO_SECRET=$(openssl rand -hex 32)
export TUGRA_ENCRYPTION_KEY CLIENT_ONE_SECRET CLIENT_TWO_SECRET CLIENT_POST_SECRET SETUP_SECRET
export LOGOUT_ONE_SECRET LOGOUT_TWO_SECRET BACKCHANNEL_ONE_SECRET BACKCHANNEL_TWO_SECRET

compose() { docker compose -f "$here/compose.yaml" "$@"; }

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    compose logs --tail 40 tugra || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$CERT_DIR"
  fi
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=tugra.test -addext subjectAltName=DNS:tugra.test,DNS:localhost.emobix.co.uk,IP:127.0.0.1 \
  -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt" 2>/dev/null
chmod 755 "$CERT_DIR"
chmod 644 "$CERT_DIR"/tls.*

compose up -d --build --quiet-pull
LOG_DIR=${LOG_DIR:-$PWD/conformance-logs} python3 "$here/run.py" "$@"
