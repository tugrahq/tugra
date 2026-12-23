#!/usr/bin/env bash
# Starts replicas of Tugra behind PgBouncer in transaction pool mode (what a
# CloudNativePG pooler uses), in front of PostgreSQL 18, and checks that
# replicas that start together on an empty database and on a database with
# pending migrations all become ready, that the migrations run once, that no
# advisory lock is left behind, and that nothing logs an error. Everything runs
# in local containers; the replicas are processes of this host. Needs Docker,
# curl and openssl.
#
#   TUGRA_BIN=./tugra TUGRA_OLD_BIN=./tugra-old scripts/pgbouncer/test.sh
#
# TUGRA_BIN         binary under test (required)
# TUGRA_OLD_BIN     binary of an older release; its migrations are applied first,
#                   so that the run has real pending migrations (optional)
# PGBOUNCER_IMAGE   default ghcr.io/cloudnative-pg/pgbouncer:1.25.1
# POOL_SIZE         default_pool_size, default 2 (small: connections are shared)
# PGBOUNCER_EXTRA   more lines for the [pgbouncer] section, e.g. max_prepared_statements=0
# DATABASE_URL_EXTRA  more parameters of the connection string, e.g. &default_query_exec_mode=exec
# ROUNDS            how many times to repeat, default 5
# REPLICAS          default 3
# PG_PORT, PGB_PORT host loopback ports, default 55479 and 55480
# NAME              prefix of the container names, default tugra-pgb-check
set -euo pipefail

: "${TUGRA_BIN:?set TUGRA_BIN to the binary under test}"
PGBOUNCER_IMAGE=${PGBOUNCER_IMAGE:-ghcr.io/cloudnative-pg/pgbouncer:1.25.1}
POOL_SIZE=${POOL_SIZE:-2}
ROUNDS=${ROUNDS:-5}
REPLICAS=${REPLICAS:-3}
PG_PORT=${PG_PORT:-55479}
PGB_PORT=${PGB_PORT:-55480}
NAME=${NAME:-tugra-pgb-check}
APP_BASE=${APP_BASE:-18080}
POSTGRES_IMAGE=${POSTGRES_IMAGE:-mirror.gcr.io/library/postgres:18-alpine}

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
chmod 755 "$work"
pids=()
fail=0
cleanup() {
  status=$?
  stop_replicas
  docker rm -f "$NAME-pg" "$NAME-pgb" >/dev/null 2>&1 || true
  docker network rm "$NAME-net" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit $status
}
trap cleanup EXIT
stop_replicas() {
  if ((${#pids[@]})); then
    kill "${pids[@]}" 2>/dev/null || true
    sleep 1
    kill -9 "${pids[@]}" 2>/dev/null || true
  fi
  pids=()
}
note() { echo "pgbouncer: $*"; }
bad() { echo "pgbouncer: FAIL: $*" >&2; fail=1; }
sql() { docker exec "$NAME-pg" psql -U postgres -d "${2:-tugra}" -v ON_ERROR_STOP=1 -At -c "$1"; }

# --- infrastructure -----------------------------------------------------------
dbpass=$(openssl rand -hex 12)
pgbpass=$(openssl rand -hex 12)
docker rm -f "$NAME-pg" "$NAME-pgb" >/dev/null 2>&1 || true
docker network rm "$NAME-net" >/dev/null 2>&1 || true
docker network create "$NAME-net" >/dev/null
docker run -d --rm --name "$NAME-pg" --network "$NAME-net" -p "127.0.0.1:$PG_PORT:5432" \
  -e POSTGRES_PASSWORD="$(openssl rand -hex 12)" -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 "$POSTGRES_IMAGE" >/dev/null
for _ in $(seq 60); do docker exec "$NAME-pg" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1; done
sleep 2
sql "create role tugra login password '$dbpass'" postgres >/dev/null
sql "create role pgbouncer login password '$pgbpass'" postgres >/dev/null

# The same lookup function that CloudNativePG installs for auth_query.
reset_db() {
  sql "drop database if exists tugra with (force)" postgres >/dev/null
  sql "create database tugra owner tugra" postgres >/dev/null
  sql "create function public.user_search(uname text) returns table(usename name, passwd text) language sql security definer set search_path=pg_catalog as 'select usename, passwd from pg_shadow where usename=\$1'" >/dev/null
  sql "revoke all on function public.user_search(text) from public" >/dev/null
  sql "grant execute on function public.user_search(text) to pgbouncer" >/dev/null
}
reset_db

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
chmod 644 "$work/key.pem" "$work/cert.pem"
printf '"pgbouncer" "%s"\n' "$pgbpass" >"$work/userlist.txt"
cat >"$work/pgbouncer.ini" <<INI
[databases]
* = host=$NAME-pg port=5432
[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6432
auth_type = scram-sha-256
auth_file = /etc/pgbouncer/userlist.txt
auth_user = pgbouncer
auth_query = SELECT usename, passwd FROM public.user_search(\$1)
pool_mode = transaction
default_pool_size = $POOL_SIZE
max_client_conn = 300
client_tls_sslmode = require
client_tls_key_file = /etc/pgbouncer/key.pem
client_tls_cert_file = /etc/pgbouncer/cert.pem
server_tls_sslmode = prefer
ignore_startup_parameters = extra_float_digits
admin_users = pgbouncer
${PGBOUNCER_EXTRA:-}
INI
chmod 644 "$work/pgbouncer.ini" "$work/userlist.txt"
docker run -d --rm --name "$NAME-pgb" --network "$NAME-net" -v "$work:/etc/pgbouncer:ro" \
  -p "127.0.0.1:$PGB_PORT:6432" --entrypoint pgbouncer "$PGBOUNCER_IMAGE" /etc/pgbouncer/pgbouncer.ini >/dev/null
sleep 2
note "$(docker logs "$NAME-pgb" 2>&1 | grep -o 'PgBouncer [0-9.]*' | head -1), pool_mode=transaction, default_pool_size=$POOL_SIZE, PostgreSQL $(sql 'show server_version')"

(cd "$root" && go build -o "$work/bench" ./scripts/bench)

# --- replicas -----------------------------------------------------------------
enckey=$(openssl rand -base64 32)
adminpw=$(openssl rand -hex 16)
export TUGRA_DATABASE_URL="postgres://tugra:$dbpass@127.0.0.1:$PGB_PORT/tugra?sslmode=require${DATABASE_URL_EXTRA:-}"
export TUGRA_PUBLIC_URL="http://127.0.0.1:$((APP_BASE + 1))" TUGRA_ENCRYPTION_KEY="$enckey"
export TUGRA_CONFIG="$root/scripts/bench/tugra.yaml"
BENCH_PASSWORD=$(openssl rand -hex 12)
PROVISIONER_SECRET=$(openssl rand -hex 24)
BACKEND_SECRET=$(openssl rand -hex 24)
WEB_SECRET=$(openssl rand -hex 24)
export BENCH_PASSWORD PROVISIONER_SECRET BACKEND_SECRET WEB_SECRET
export BENCH_URL="http://127.0.0.1:$((APP_BASE + 1))"
export TUGRA_ADMIN_EMAIL=admin@example.com TUGRA_ADMIN_USERNAME=admin TUGRA_ADMIN_PASSWORD="$adminpw"

# start_all <binary> <tag>: all replicas at the same moment; waits for /readyz.
start_all() {
  local bin=$1 tag=$2 i ok=0
  mkdir -p "$work/logs"
  for i in $(seq "$REPLICAS"); do
    TUGRA_LISTEN_ADDR="127.0.0.1:$((APP_BASE + i))" "$bin" >"$work/logs/$tag-$i.log" 2>&1 &
    pids+=($!)
  done
  for _ in $(seq 120); do
    ok=0
    for i in $(seq "$REPLICAS"); do
      curl -sf -o /dev/null "http://127.0.0.1:$((APP_BASE + i))/readyz" && ok=$((ok + 1))
    done
    ((ok == REPLICAS)) && break
    sleep 0.5
  done
  if ((ok != REPLICAS)); then
    if [[ $tag == old* ]]; then
      note "$tag (informational): only $ok of $REPLICAS replicas ready"
    else
      bad "$tag: only $ok of $REPLICAS replicas ready"
      head -c 1500 "$work"/logs/"$tag"-*.log >&2 || true
    fi
  fi
}

check_state() {
  local tag=$1 locks dup errs
  locks=$(sql "select count(*) from pg_locks where locktype='advisory' and objsubid=1 and classid=0 and pid in (select pid from pg_stat_activity where datname='tugra')" | tail -1)
  # Applied twice would also show as a duplicate version.
  dup=$(sql "select count(*) from (select version_id from goose_db_version where is_applied and version_id > ${oldmax:-0} group by 1 having count(*)>1) d")
  errs=$(cat "$work"/logs/"$tag"-*.log | grep -v "no built admin panel" | grep -c -i -E '"level":"(ERROR|WARN)"|prepared statement|SQLSTATE' || true)
  note "$tag: advisory locks held=$locks duplicate migrations=$dup error/warn log lines=$errs"
  ((dup == 0)) || bad "$tag: a migration was applied twice"
  ((errs == 0)) || { bad "$tag: errors in the logs"; grep -h -v "no built admin panel" "$work"/logs/"$tag"-*.log | grep -i -E '"level":"(ERROR|WARN)"|prepared statement|SQLSTATE' | head -5 >&2; }
}

# After the replicas are stopped no advisory lock may be left on any server
# connection (a leaked session lock would hang the next migration).
check_no_lock() {
  local n
  n=$(sql "select count(*) from pg_locks where locktype='advisory' and database=(select oid from pg_database where datname='tugra')" | tail -1)
  note "$1: advisory locks after stop=$n"
  ((n == 0)) || bad "$1: $n advisory lock(s) leaked on a pooled server connection"
}

# Sign-in, token, code exchange, refresh and UserInfo through PgBouncer, from
# 16 workers (the load tool of scripts/bench): they fail on any bad answer.
load() {
  if "$work/bench" run -users 20 -c 16 -duration "${LOAD_DURATION:-5s}" \
    -only signin,client_credentials,code,refresh,userinfo >"$work/load.md" 2>"$work/load.err"; then
    note "load: $(grep -c '^| [a-z_]* |' "$work/load.md") scenarios, no failed request"
  else
    bad "load: $(head -c 600 "$work/load.err")"
  fi
}

for round in $(seq "$ROUNDS"); do
  reset_db
  oldmax=0
  if [[ -n "${TUGRA_OLD_BIN:-}" ]]; then
    # Informational: releases before the fix take a session lock, which a
    # pooler in transaction mode can break (see docs/installation.md). Its
    # problems are shown, not counted, and a leaked lock is cleared by a restart
    # of PgBouncer, so that the binary under test starts from a clean state.
    keep=$fail
    start_all "$TUGRA_OLD_BIN" "old$round" || true
    stop_replicas
    left=$(sql "select count(*) from pg_locks where locktype='advisory' and database=(select oid from pg_database where datname='tugra')" | tail -1)
    note "old$round (informational): advisory locks left by the older release=$left"
    fail=$keep
    # Migrations of the older release are not judged: only the ones that the
    # binary under test applies.
    oldmax=$(sql "select coalesce(max(version_id),0) from goose_db_version where is_applied" | tail -1)
    docker restart "$NAME-pgb" >/dev/null
    sleep 2
  fi
  start_all "$TUGRA_BIN" "new$round"
  "$work/bench" setup -users 20 >/dev/null
  check_state "new$round"
  load
  stop_replicas
  check_no_lock "new$round"
  ((fail == 0)) || break
done
note "pool statistics of the last round"
docker exec "$NAME-pgb" sh -c 'true' >/dev/null 2>&1 || true
((fail == 0)) && note "OK: $ROUNDS rounds" || { echo "pgbouncer: FAILED" >&2; exit 1; }
