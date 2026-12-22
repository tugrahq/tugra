#!/usr/bin/env bash
# Starts a fresh Tugra (the binary of this checkout and an empty database) and
# runs scripts/docs/openapi.py against it: docs/openapi.json is valid, and the
# server answers as the document says. Needs python3 with
# scripts/docs/requirements.txt (a virtual environment: PYTHON=...), and
# PostgreSQL as scripts/docs/run.py: PGHOST, PGPORT, PGUSER. TUGRA_BIN is the
# binary (default ./tugra).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
export PGHOST="${PGHOST:-127.0.0.1}" PGPORT="${PGPORT:-5432}" PGUSER="${PGUSER:-postgres}"
python=${PYTHON:-python3}
bin=${TUGRA_BIN:-$root/tugra}
db=tugra_openapi_$$
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
work=$(mktemp -d)
pid=

psql_() {
  if command -v psql >/dev/null; then psql -qv ON_ERROR_STOP=1 "$@"
  else docker run --rm --network host -e PGHOST -e PGPORT -e PGUSER mirror.gcr.io/library/postgres:18-alpine psql -qv ON_ERROR_STOP=1 "$@"; fi
}
cleanup() {
  status=$?
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi
  if [[ $status -ne 0 && -f "$work/log" ]]; then tail -20 "$work/log" >&2; fi
  psql_ -d postgres -c "drop database if exists $db with (force)" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit $status
}
trap cleanup EXIT

psql_ -d postgres -c "create database $db"
secret=$(openssl rand -hex 32)
cat > "$work/tugra.yaml" <<'YAML'
version: 1
system:
  clients:
    - id: openapi-check
      secret: ${OPENAPI_SECRET}
      grants: [client_credentials]
      management_api: true
YAML
OPENAPI_SECRET=$secret TUGRA_CONFIG="$work/tugra.yaml" \
  TUGRA_DATABASE_URL="postgres://$PGUSER@$PGHOST:$PGPORT/$db?sslmode=disable" \
  TUGRA_PUBLIC_URL="http://127.0.0.1:$port" TUGRA_LISTEN_ADDR="127.0.0.1:$port" \
  TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32) \
  "$bin" >"$work/log" 2>&1 &
pid=$!
for _ in $(seq 60); do curl -fs "http://127.0.0.1:$port/readyz" >/dev/null 2>&1 && break; kill -0 "$pid" 2>/dev/null || { echo "Tugra stopped" >&2; exit 1; }; sleep 1; done
"$python" "$root/scripts/docs/openapi.py" "http://127.0.0.1:$port" openapi-check "$secret"
