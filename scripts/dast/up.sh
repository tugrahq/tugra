#!/usr/bin/env bash
# Starts PostgreSQL and Tugra (the image of this checkout, or TUGRA_IMAGE) in
# containers for the dynamic scans, and writes $DAST_DIR/env for the scanners:
#
#   TUGRA_URL   where Tugra listens on the machine (also its public URL)
#   DAST_SECRET the secret of the system client `dast`
#   PANEL_*     a system administrator of the panel
#
# Everything is made for the run: the secrets, the database, the data. Stop it
# with scripts/dast/down.sh. Settings (environment):
#   NAME        prefix of the containers and the network (default tugra-dast)
#   PORT        loopback port of Tugra (default 18080)
#   DAST_DIR    where the state and the reports go (default $RUNNER_TEMP or /tmp, then tugra-dast)
#   TUGRA_IMAGE image to attack instead of building this checkout
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
NAME=${NAME:-tugra-dast}
PORT=${PORT:-18080}
DAST_DIR=${DAST_DIR:-${RUNNER_TEMP:-/tmp}/tugra-dast}
mkdir -p "$DAST_DIR"
URL=http://127.0.0.1:$PORT

[[ ! -e "$DAST_DIR/env" ]] || { echo "$DAST_DIR/env exists: run scripts/dast/down.sh first" >&2; exit 1; }

if [[ -z "${TUGRA_IMAGE:-}" ]]; then
  TUGRA_IMAGE=$NAME:local
  docker build -q -t "$TUGRA_IMAGE" "$root" >/dev/null
  built=$TUGRA_IMAGE
fi

secret() { openssl rand -hex 24; }
DAST_SECRET=$(secret)
WEB_SECRET=$(secret)
PANEL_LOGIN=admin
PANEL_PASSWORD=$(secret)
POSTGRES_PASSWORD=$(secret)
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)

network=$NAME-net
docker network create "$network" >/dev/null
docker run -d --name "$NAME-pg" --network "$network" \
  -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" -e POSTGRES_DB=tugra \
  mirror.gcr.io/library/postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5 >/dev/null
for _ in $(seq 60); do
  docker exec "$NAME-pg" pg_isready -U postgres -d tugra >/dev/null 2>&1 && break
  sleep 1
done
sleep 2 # the entrypoint restarts the server once after its setup

docker run -d --name "$NAME-tugra" --network "$network" -p "127.0.0.1:$PORT:8080" \
  -e TUGRA_DATABASE_URL="postgres://postgres:$POSTGRES_PASSWORD@$NAME-pg:5432/tugra?sslmode=disable" \
  -e TUGRA_PUBLIC_URL="$URL" -e TUGRA_ENCRYPTION_KEY="$TUGRA_ENCRYPTION_KEY" \
  -e DAST_SECRET="$DAST_SECRET" -e WEB_SECRET="$WEB_SECRET" \
  -e TUGRA_ADMIN_USERNAME="$PANEL_LOGIN" -e TUGRA_ADMIN_PASSWORD="$PANEL_PASSWORD" \
  -e TUGRA_CONFIG=/tugra.yaml -v "$root/scripts/dast/tugra.yaml:/tugra.yaml:ro" \
  "$TUGRA_IMAGE" >/dev/null
for _ in $(seq 120); do
  curl -sf "$URL/readyz" >/dev/null 2>&1 && break
  if [[ $(docker inspect -f '{{.State.Running}}' "$NAME-tugra") != true ]]; then
    docker logs --tail 30 "$NAME-tugra" >&2
    echo "Tugra stopped" >&2
    exit 1
  fi
  sleep 0.5
done
curl -sf "$URL/readyz" >/dev/null

# A user of the tenant, so that the pages and the API have something to show.
# The answers are read from a variable, not from a pipe, so that no download is
# piped into an interpreter (OpenSSF Scorecard: Pinned-Dependencies).
reply=$(curl -sf -u "dast:$DAST_SECRET" -d grant_type=client_credentials -d audience=tugra "$URL/system/oauth/token")
token=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])' <<<"$reply")
reply=$(curl -sf -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d "{\"username\":\"ada\",\"email\":\"ada@example.com\",\"name\":\"Ada\",\"password\":\"$(secret)\"}" \
  "$URL/api/v1/tenants/scan/users")
ADA_ID=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$reply")

umask 077
cat >"$DAST_DIR/env" <<ENV
export NAME='$NAME'
export TUGRA_URL='$URL'
export DAST_SECRET='$DAST_SECRET'
export ADA_ID='$ADA_ID'
export PANEL_LOGIN='$PANEL_LOGIN'
export PANEL_PASSWORD='$PANEL_PASSWORD'
export TUGRA_BUILT_IMAGE='${built:-}'
ENV
echo "Tugra is up at $URL (state in $DAST_DIR/env)"
