#!/usr/bin/env bash
# Starts the previous release on an empty database, creates data through the
# management API, stops it, and starts the code of the working tree on the same
# database. Then it checks that the data and the tokens of the previous release
# still work.
#
# Usage: scripts/upgrade-test.sh
#
# Needs: go, git, curl, jq, openssl and an EMPTY PostgreSQL database in
# TUGRA_UPGRADE_DATABASE_URL, for example
#   postgres://postgres@localhost:5432/upgrade?sslmode=disable
#
# The previous release is the newest tag v* before HEAD. Set TUGRA_PREVIOUS_REF
# to use another tag or commit. Without one, there is nothing to upgrade from
# and the script succeeds.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

previous="${TUGRA_PREVIOUS_REF:-$(git describe --tags --abbrev=0 --match 'v*' 'HEAD^' 2>/dev/null || true)}"
if [[ -z "$previous" ]]; then
  echo "No previous release, nothing to upgrade from."
  exit 0
fi
: "${TUGRA_UPGRADE_DATABASE_URL:?set TUGRA_UPGRADE_DATABASE_URL to an empty database}"

port="${TUGRA_UPGRADE_PORT:-18080}"
base="http://127.0.0.1:$port"
work="$(mktemp -d)"
pid=""

stop() {
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid"
    wait "$pid" 2>/dev/null || true
  fi
  pid=""
}
cleanup() {
  stop
  git worktree remove --force "$work/previous" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "FAIL: line $LINENO" >&2; tail -n 20 "$work"/*.log >&2 || true' ERR

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== Building the previous release ($previous) and the current code"
git worktree add --detach -q "$work/previous" "$previous"
(cd "$work/previous" && go build -o "$work/tugra-previous" ./cmd/tugra)
go build -o "$work/tugra-current" ./cmd/tugra

export TUGRA_DATABASE_URL="$TUGRA_UPGRADE_DATABASE_URL"
export TUGRA_PUBLIC_URL="$base"
export TUGRA_LISTEN_ADDR="127.0.0.1:$port"
TUGRA_ENCRYPTION_KEY="$(openssl rand -base64 32)"
PROVISIONER_SECRET="$(openssl rand -hex 32)"
BACKEND_SECRET="$(openssl rand -hex 32)"
export TUGRA_ENCRYPTION_KEY PROVISIONER_SECRET BACKEND_SECRET
export TUGRA_CONFIG="$work/tugra.yaml"

# The configuration of the installation guide, with the refresh token grant.
cat > "$TUGRA_CONFIG" <<'YAML'
version: 1
system:
  clients:
    - id: provisioner
      secret: ${PROVISIONER_SECRET}
      grants: [client_credentials]
      management_api: true
tenants:
  - id: acme
    name: Acme
    permissions: [invoice:read]
    roles:
      - id: accountant
        name: Accountant
        permissions: [invoice:read]
    clients:
      - id: backend
        name: Backend
        secret: ${BACKEND_SECRET}
        grants: [direct_sign_in, refresh_token]
YAML

start() { # start <binary> <log>
  "$1" > "$2" 2>&1 &
  pid=$!
  for _ in $(seq 1 60); do
    if curl -fs "$base/readyz" > /dev/null 2>&1; then return 0; fi
    kill -0 "$pid" 2>/dev/null || { cat "$2" >&2; fail "$1 stopped at startup"; }
    sleep 0.5
  done
  cat "$2" >&2
  fail "$1 was not ready in 30 seconds"
}

management_token() {
  curl -fs -u "provisioner:$PROVISIONER_SECRET" -d grant_type=client_credentials -d audience=tugra \
    "$base/system/oauth/token" | jq -er .access_token
}

sign_in() {
  curl -fs -u "backend:$BACKEND_SECRET" -H 'Content-Type: application/json' \
    -d '{"login":"ada@acme.com","password":"correct horse battery","ip":"127.0.0.1"}' \
    "$base/t/acme/sign-in"
}

echo "== Starting the previous release and creating data"
start "$work/tugra-previous" "$work/previous.log"
old_management="$(management_token)"
user_id="$(curl -fs -H "Authorization: Bearer $old_management" -H 'Content-Type: application/json' \
  -d '{"email":"ada@acme.com","name":"Ada","password":"correct horse battery"}' \
  "$base/api/v1/tenants/acme/users" | jq -er .id)"
curl -fs -X PUT -H "Authorization: Bearer $old_management" \
  "$base/api/v1/tenants/acme/users/$user_id/roles/accountant" > /dev/null
signed_in="$(sign_in)"
old_access="$(jq -er .access_token <<< "$signed_in")"
old_refresh="$(jq -er .refresh_token <<< "$signed_in")"
old_keys="$(curl -fs "$base/t/acme/.well-known/jwks.json" | jq -S .)"
stop

echo "== Starting the current code on the same database"
start "$work/tugra-current" "$work/current.log"

echo "== Checking"
new_keys="$(curl -fs "$base/t/acme/.well-known/jwks.json" | jq -S .)"
[[ "$new_keys" == "$old_keys" ]] || fail "the signing keys changed by the upgrade"

# The token of the previous release is accepted: its signature is checked with
# the keys that the new version reads from the database.
users="$(curl -fs -H "Authorization: Bearer $old_management" "$base/api/v1/tenants/acme/users")" ||
  fail "the management token of the previous release is refused"
jq -e --arg id "$user_id" 'tostring | contains($id)' <<< "$users" > /dev/null || fail "the user is gone"

# The access token of a user signed in before the upgrade carries a key that is still published.
kid="$(cut -d. -f1 <<< "$old_access" | tr '_-' '/+' | { base64 -d 2>/dev/null || true; } | jq -er .kid)"
jq -e --arg kid "$kid" '.keys | map(.kid) | index($kid) != null' <<< "$new_keys" > /dev/null ||
  fail "the key $kid of the old access token is not in the key set"

curl -fs -u "backend:$BACKEND_SECRET" -d grant_type=refresh_token --data-urlencode "refresh_token=$old_refresh" \
  "$base/t/acme/oauth/token" | jq -e .access_token > /dev/null || fail "the refresh token of the previous release is refused"
sign_in | jq -e .access_token > /dev/null || fail "sign-in does not work"
curl -fs -H "Authorization: Bearer $(management_token)" "$base/api/v1/tenants/acme" > /dev/null || fail "the tenant from the configuration is gone"

echo "OK: $previous -> $(git rev-parse --short HEAD)"
