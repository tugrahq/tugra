#!/usr/bin/env bash
# Checks docs/guides/docker-compose.md: starts examples/compose with an image,
# behind Caddy with its own local certificate for "localhost", signs the first
# administrator in, and checks what the proxy must not publish. Every secret is
# made for this run. Needs Docker with compose (2.24 or newer), curl, jq,
# openssl. It publishes the proxy on a free loopback port only, so a program
# on 80 or 443 (a runner service, another proxy) cannot break it.
#
#   TUGRA_IMAGE=tugra:ci scripts/compose/test.sh   # the image of this checkout
#   scripts/compose/test.sh                        # the released image of the file
# TUGRA_COMPOSE_DIR=<dir> uses the example in that directory instead of
# examples/compose (scripts/release-verify/compose.sh uses the one of a release).
# KEEP=1 leaves the containers up. HTTPS_PORT=8443 publishes the proxy on that
# loopback port instead of one that Docker picks (the public URL stays the same).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
export TUGRA_DOMAIN=localhost
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
PROVISIONER_SECRET=$(openssl rand -hex 32)
TUGRA_ADMIN_EMAIL=admin@example.com
TUGRA_ADMIN_PASSWORD=$(openssl rand -hex 16)
export TUGRA_ENCRYPTION_KEY POSTGRES_PASSWORD PROVISIONER_SECRET TUGRA_ADMIN_EMAIL TUGRA_ADMIN_PASSWORD

# A project of its own, so the run does not touch containers of the guide.
files=(-f "${TUGRA_COMPOSE_DIR:-$root/examples/compose}/compose.yaml")
override=$(mktemp)
# Only HTTPS, on a loopback port: the one of HTTPS_PORT, else a free one that
# Docker picks when the container starts. Never 80, 443 or UDP 443, which the
# host may use already.
printf 'services:\n  caddy:\n    ports: !override ["127.0.0.1:%s:443"]\n' "${HTTPS_PORT:-}" >"$override"
files+=(-f "$override")
compose() { docker compose -p tugra-compose-check "${files[@]}" "$@"; }
curl() { command curl --connect-to "localhost:443:127.0.0.1:${HTTPS_PORT}" "$@"; }

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    compose ps || true
    compose logs --tail 40 || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -f "$override"
  exit $status
}
trap cleanup EXIT

compose config --quiet
# A run that was killed may have left its project behind: start clean.
compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d --quiet-pull
if [[ -z "${HTTPS_PORT:-}" ]]; then
  HTTPS_PORT=$(compose port caddy 443 | sed 's/.*://')
fi
[[ "$HTTPS_PORT" =~ ^[0-9]+$ ]] || { echo "no published port for the proxy" >&2; exit 1; }
base=https://localhost
# -k: the certificate is made by the local authority of Caddy.
for _ in $(seq 60); do
  curl -ksf "$base/system/.well-known/openid-configuration" >/dev/null 2>&1 && break
  sleep 2
done
curl -ksf "$base/system/.well-known/openid-configuration" | jq -e '.issuer == "https://localhost/system"' >/dev/null \
  || { echo "the issuer is not the public URL" >&2; exit 1; }

# The proxy does not publish these; Tugra answers them to the proxy.
for path in /metrics /healthz /readyz; do
  code=$(curl -ks -o /dev/null -w '%{http_code}' "$base$path")
  [[ "$code" == 404 ]] || { echo "$path through the proxy: $code, want 404" >&2; exit 1; }
done
compose exec -T caddy wget -q -O /dev/null http://tugra:8080/readyz

# Only the proxy publishes ports.
published=$(compose ps --format json | jq -rs '[.[] | select((.Publishers // []) | any(.PublishedPort > 0)) | .Service] | sort | join(",")')
[[ "$published" == caddy ]] || { echo "services that publish a port: $published, want caddy only" >&2; exit 1; }

# The first administrator signs in with the client of the system realm.
token=$(curl -ksf -u "provisioner:$PROVISIONER_SECRET" -H 'Content-Type: application/json' \
  -d "{\"login\":\"$TUGRA_ADMIN_EMAIL\",\"password\":\"$TUGRA_ADMIN_PASSWORD\",\"ip\":\"127.0.0.1\"}" \
  "$base/system/sign-in")
[[ "$(jq -r .status <<<"$token")" == authenticated ]] || { echo "sign-in failed" >&2; exit 1; }
jq -e '.access_token | length > 0' <<<"$token" >/dev/null

# The client provisioner reaches the management API through the proxy.
mgmt=$(curl -ksf -u "provisioner:$PROVISIONER_SECRET" -d grant_type=client_credentials -d audience=tugra \
  "$base/system/oauth/token" | jq -r .access_token)
curl -ksf -H "Authorization: Bearer $mgmt" "$base/api/v1/tenants" >/dev/null

# Restart: data and the administrator survive, migrations run again without harm.
compose restart tugra
for _ in $(seq 30); do curl -ksf "$base/system/.well-known/openid-configuration" >/dev/null 2>&1 && break; sleep 2; done
curl -ksf -u "provisioner:$PROVISIONER_SECRET" -H 'Content-Type: application/json' \
  -d "{\"login\":\"$TUGRA_ADMIN_EMAIL\",\"password\":\"$TUGRA_ADMIN_PASSWORD\",\"ip\":\"127.0.0.1\"}" \
  "$base/system/sign-in" | jq -e '.status == "authenticated"' >/dev/null
echo "compose example passed"
