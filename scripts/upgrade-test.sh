#!/usr/bin/env bash
# Starts an older release on an empty database, creates data through the
# management API, stops it, and starts the code of the working tree on the same
# database. Then it checks that the data and the tokens of the older release
# still work (sign-in, refresh, the keys, discovery), and that the older release
# starts again on the upgraded database, which is how an image is rolled back.
#
# Usage: scripts/upgrade-test.sh
#
# Needs: go, git, curl, jq, openssl and an EMPTY PostgreSQL database in
# TUGRA_UPGRADE_DATABASE_URL, for example
#   postgres://postgres@localhost:5432/upgrade?sslmode=disable
#
# The release to upgrade from is chosen by TUGRA_UPGRADE_FROM, see
# docs/versioning.md#upgrading:
#   release         (default) the newest tag v* before HEAD.
#   previous-minor  the last release of the minor version before the one of the
#                   newest tag, so a minor version is skipped.
# TUGRA_PREVIOUS_REF names another tag or commit and overrides both. Without a
# release to upgrade from there is nothing to do and the script succeeds.
#
# TUGRA_PREVIOUS_BIN and TUGRA_CURRENT_BIN name two binaries and replace the
# build of the older release and of the working tree: nothing is built, and git
# and go are not needed. scripts/release-verify/upgrade.sh gives it the binaries
# of two published images.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if [[ -n "${TUGRA_PREVIOUS_BIN:-}${TUGRA_CURRENT_BIN:-}" ]]; then
  : "${TUGRA_PREVIOUS_BIN:?TUGRA_PREVIOUS_BIN and TUGRA_CURRENT_BIN go together}"
  : "${TUGRA_CURRENT_BIN:?TUGRA_PREVIOUS_BIN and TUGRA_CURRENT_BIN go together}"
fi

# previous_minor prints the newest release of the minor version before the one
# of the newest tag. A pre-release tag (v1.0.0-rc.1) is not a release.
previous_minor() {
  local latest minor before
  latest="$(git describe --tags --abbrev=0 --match 'v*' 'HEAD^' 2>/dev/null || true)"
  [[ -n "$latest" ]] || return 0
  minor="$(sed -E 's/^v([0-9]+\.[0-9]+)\..*/\1/' <<< "$latest")"
  before="$(git tag --merged 'HEAD^' --list 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' |
    sed -E 's/^v([0-9]+\.[0-9]+)\..*/\1/' | sort -uV | grep -x -B1 "$minor" | head -n 1 || true)"
  [[ -n "$before" && "$before" != "$minor" ]] || return 0
  git tag --merged 'HEAD^' --list "v$before.*" | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1
}

case "${TUGRA_PREVIOUS_BIN:+binary}${TUGRA_UPGRADE_FROM:-release}" in
  binary*) default_previous="${TUGRA_PREVIOUS_LABEL:-the previous binary}" ;;
  release) default_previous="$(git describe --tags --abbrev=0 --match 'v*' 'HEAD^' 2>/dev/null || true)" ;;
  previous-minor) default_previous="$(previous_minor)" ;;
  *) echo "TUGRA_UPGRADE_FROM is release or previous-minor" >&2; exit 2 ;;
esac
previous="${TUGRA_PREVIOUS_REF:-$default_previous}"
if [[ -z "$previous" ]]; then
  echo "No release to upgrade from (${TUGRA_UPGRADE_FROM:-release}), nothing to do."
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

if [[ -n "${TUGRA_PREVIOUS_BIN:-}" ]]; then
  echo "== Using the binaries $TUGRA_PREVIOUS_BIN ($previous) and $TUGRA_CURRENT_BIN"
  cp "$TUGRA_PREVIOUS_BIN" "$work/tugra-previous"
  cp "$TUGRA_CURRENT_BIN" "$work/tugra-current"
  current_label="${TUGRA_CURRENT_LABEL:-the current binary}"
else
  echo "== Building the previous release ($previous) and the current code"
  git worktree add --detach -q "$work/previous" "$previous"
  (cd "$work/previous" && go build -o "$work/tugra-previous" ./cmd/tugra)
  go build -o "$work/tugra-current" ./cmd/tugra
  current_label="$(git rev-parse --short HEAD)"
fi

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

echo "== Checking ($previous -> current)"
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

# The tables of sign-in with Google and Apple (migration 00039) exist and read as empty for data of a release that has no providers.
manage="$(management_token)"
curl -fs -H "Authorization: Bearer $manage" "$base/api/v1/tenants/acme/identity-providers" | jq -e '.items == []' > /dev/null ||
  fail "the identity providers of the upgraded tenant are not an empty list"
curl -fs -H "Authorization: Bearer $manage" "$base/api/v1/tenants/acme/users/$user_id/identities" | jq -e '.items == []' > /dev/null ||
  fail "the linked identities of a user of the previous release are not an empty list"

# The smoke test: what an application sees of the upgraded instance.
issuer="$base/t/acme"
discovery="$(curl -fs "$issuer/.well-known/openid-configuration")" || fail "no discovery document"
jq -e --arg issuer "$issuer" '.issuer == $issuer and (.jwks_uri | startswith($issuer))' <<< "$discovery" > /dev/null ||
  fail "the discovery document does not name the issuer"
[[ "$(curl -fs "$(jq -er .jwks_uri <<< "$discovery")" | jq -S .)" == "$new_keys" ]] || fail "the keys of the discovery document differ"
curl -fs "$base/readyz" > /dev/null || fail "not ready"

# A SAML client (migration 00120) made by the current code, which the previous
# release has to leave alone when it is started again (see the rollback below).
curl -fs -H "Authorization: Bearer $manage" -H 'Content-Type: application/json' \
  -d '{"id":"wiki","entity_id":"https://wiki.example.com/sp","acs_urls":["https://wiki.example.com/acs"],"default_acs":"https://wiki.example.com/acs"}' \
  "$base/api/v1/tenants/acme/saml-clients" | jq -e '.id == "wiki"' > /dev/null || fail "a SAML client cannot be made"
curl -fs "$issuer/saml/wiki/idp-metadata" | grep -q 'SingleSignOnService' || fail "the metadata of the SAML identity provider is not served"
stop

# Rolling back: the older release starts on the upgraded database and serves
# the data that both know.
echo "== Starting $previous again on the upgraded database"
start "$work/tugra-previous" "$work/rollback.log"
sign_in | jq -e .access_token > /dev/null || fail "sign-in does not work after the rollback"
curl -fs -H "Authorization: Bearer $(management_token)" "$base/api/v1/tenants/acme" > /dev/null || fail "the tenant is gone after the rollback"

# The previous release must not be able to change or remove a SAML client: it
# does not know the kind, and the database refuses the write (trigger from
# migration 00120). A release that knows SAML answers 404 for these routes.
# Either way the client is intact afterwards.
old_management="$(management_token)"
code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $old_management" -H 'Content-Type: application/json' \
  -d '{"grants":["client_credentials"]}' "$base/api/v1/tenants/acme/clients/wiki")"
[[ "$code" != 2* ]] || fail "the previous release changed a SAML client (HTTP $code)"
code="$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $old_management" "$base/api/v1/tenants/acme/clients/wiki")"
[[ "$code" != 2* ]] || fail "the previous release deleted a SAML client (HTTP $code)"
stop
echo "== Starting the current code once more: the SAML client must be intact"
start "$work/tugra-current" "$work/current2.log"
curl -fs -H "Authorization: Bearer $(management_token)" "$base/api/v1/tenants/acme/saml-clients/wiki" |
  jq -e '.entity_id == "https://wiki.example.com/sp" and (.acs_urls | length) == 1' > /dev/null || fail "the SAML client changed during the rollback"
stop

echo "OK: $previous -> $current_label"
