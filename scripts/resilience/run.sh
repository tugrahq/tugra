#!/usr/bin/env bash
# The failure tests of docs/resilience.md (internal/resilience): the real Tugra
# binary, built from this checkout, against PostgreSQL and a mail server that
# Toxiproxy cuts, slows and black-holes, and killed with SIGKILL in the middle
# of requests. PostgreSQL and Toxiproxy (pinned) run in containers; nothing
# leaves the machine and no secret is stored.
#
#   scripts/resilience/run.sh                      # all tests, about 4 minutes
#   scripts/resilience/run.sh TestKillDuringRefresh   # tests whose name matches
#
# Needs Docker and Go (the version of go.mod). Settings (environment):
#   NAME            prefix of the containers (default tugra-resilience)
#   PG_PORT         loopback port of PostgreSQL (default 55470)
#   TOXIPROXY_PORT  loopback port of the Toxiproxy API (default 18474)
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
NAME=${NAME:-tugra-resilience}
PG_PORT=${PG_PORT:-55470}
TOXIPROXY_PORT=${TOXIPROXY_PORT:-18474}
# Pinned by digest, as Renovate would keep it.
TOXIPROXY_IMAGE=ghcr.io/shopify/toxiproxy:2.12.0@sha256:9378ed52a28bc50edc1350f936f518f31fa95f0d15917d6eb40b8e376d1a214e
log=$(mktemp)

cleanup() {
  docker rm -f "$NAME-pg" "$NAME-toxiproxy" >/dev/null 2>&1 || true
  rm -f "$log"
}
trap cleanup EXIT

docker rm -f "$NAME-pg" "$NAME-toxiproxy" >/dev/null 2>&1 || true
docker run -d --name "$NAME-pg" -e POSTGRES_HOST_AUTH_METHOD=trust \
  -p "127.0.0.1:$PG_PORT:5432" mirror.gcr.io/library/postgres:18-alpine -c max_connections=300 >/dev/null
# The host network, so that the proxies listen on the loopback address that the
# tests and Tugra use, and reach the mail server that a test starts.
docker run -d --name "$NAME-toxiproxy" --network host "$TOXIPROXY_IMAGE" \
  -host 127.0.0.1 -port "$TOXIPROXY_PORT" >/dev/null
for _ in $(seq 60); do
  docker exec "$NAME-pg" pg_isready -U postgres >/dev/null 2>&1 && curl -sf "http://127.0.0.1:$TOXIPROXY_PORT/version" >/dev/null 2>&1 && break
  sleep 1
done
sleep 2 # the entrypoint of PostgreSQL restarts the server once after its setup

export TUGRA_TEST_DATABASE_URL="postgres://postgres@127.0.0.1:$PG_PORT/postgres?sslmode=disable"
export TUGRA_TOXIPROXY_URL="http://127.0.0.1:$TOXIPROXY_PORT"
run=()
[[ $# -eq 0 ]] || run=(-run "$(IFS='|'; echo "$*")")
cd "$root"
status=0
go test -count=1 -v -timeout 25m "${run[@]}" ./internal/resilience/ 2>&1 | tee "$log" || status=$?
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "## Failure tests"
    echo
    echo '```'
    grep -E '^(--- |ok |FAIL)|^    [a-z_]+_test.go:[0-9]+: ' "$log" || true
    echo '```'
  } >>"$GITHUB_STEP_SUMMARY"
fi
exit "$status"
