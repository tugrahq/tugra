#!/usr/bin/env bash
# Tests Tugra with a real OpenID client. Needs Docker with compose, openssl,
# python3, and for the libraries Go, Node or pip. Every secret is made for this
# run. The client is one of:
#   grafana       the Grafana guide (scripts/guides/grafana.sh)
#   gitea         Gitea, as an OpenID Connect login
#   oauth2-proxy  oauth2-proxy in front of nothing, as an auth check
#   go node python  a relying party made with go-oidc, openid-client or Authlib
#
#   scripts/clients/run.sh gitea                  # builds the image of this checkout
#   TUGRA_IMAGE=tugra:ci scripts/clients/run.sh gitea   # uses that image
# KEEP=1 leaves the containers up. After a failure the pages and the logs are in
# $CLIENTS_ARTIFACTS (default test-results/clients).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
client=${1:?usage: run.sh grafana|gitea|oauth2-proxy|go|node|python}
export CLIENTS_ARTIFACTS=${CLIENTS_ARTIFACTS:-$root/test-results/clients}
mkdir -p "$CLIENTS_ARTIFACTS"

if [[ -z "${TUGRA_IMAGE:-}" ]]; then
  TUGRA_IMAGE=tugra:clients-check
  docker build -q -t "$TUGRA_IMAGE" "$root" >/dev/null
fi
export TUGRA_IMAGE
export TUGRA_ENCRYPTION_KEY PROVISIONER_SECRET
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
PROVISIONER_SECRET=$(openssl rand -hex 32)

case $client in
  grafana)
    start=$SECONDS
    "$root/scripts/guides/grafana.sh"
    echo "grafana passed in $((SECONDS - start)) s"
    exit 0
    ;;
  gitea | oauth2-proxy)
    dir=$root/scripts/clients/$client
    project=tugra-clients-$client
    script=$dir/run.py
    ;;
  go | node | python)
    dir=$root/scripts/clients/libraries
    project=tugra-clients-libraries
    script=$dir/run.py
    ;;
  *)
    echo "unknown client: $client" >&2
    exit 2
    ;;
esac

CLIENT_SECRET=$(openssl rand -hex 32)
export CLIENT_SECRET LIB_CLIENT_SECRET=$CLIENT_SECRET GITEA_CLIENT_SECRET=$CLIENT_SECRET PROXY_CLIENT_SECRET=$CLIENT_SECRET
export GITEA_ADMIN_PASSWORD COOKIE_SECRET
GITEA_ADMIN_PASSWORD=$(openssl rand -hex 16)
COOKIE_SECRET=$(openssl rand -hex 16) # 32 bytes of text, what oauth2-proxy takes as a cookie secret

venv=
compose() { docker compose -p "$project" -f "$dir/compose.yaml" "$@"; }

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    compose logs --no-color --tail 200 >"$CLIENTS_ARTIFACTS/$client-containers.log" 2>&1 || true
    compose logs --no-color --tail 30 tugra || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  if [[ -n "$venv" ]]; then rm -rf "$venv"; fi
  exit $status
}
trap cleanup EXIT

start=$SECONDS
compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d --quiet-pull

case $client in
  go)
    (cd "$root/test/clients/go" && go build -o /dev/null .)
    ;;
  node)
    (cd "$root/test/clients/node" && npm ci --ignore-scripts --no-audit --no-fund)
    ;;
  python)
    venv=$(mktemp -d)
    python3 -m venv "$venv"
    "$venv/bin/pip" install -q --require-virtualenv -r "$root/test/clients/python/requirements.txt"
    export CLIENTS_PYTHON=$venv/bin/python
    ;;
esac

python3 "$script" "$client"
echo "$client passed in $((SECONDS - start)) s"
