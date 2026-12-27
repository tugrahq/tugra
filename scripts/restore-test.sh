#!/usr/bin/env bash
# Checks docs/guides/backup-and-restore.md. It starts Tugra on a database, makes
# data of every kind (tenants, users, clients, a TOTP factor, sessions, an SMTP
# password, a queued email, signing keys, audit events), takes a dump with
# pg_dump, restores it into an empty database and starts Tugra on it. It also
# imports the dump, as an archive and as SQL, over a database that Tugra already
# used. Then it
# checks that sign-in, the second factor, the refresh token, the old access
# token and the audit log work, that a restore with a wrong encryption key
# stops at startup with a clear message, and that the key loss steps of the
# guide give a working instance.
#
# Usage: scripts/restore-test.sh
#
# Needs: go, docker (pg_dump and pg_restore of PostgreSQL 18 run in a container
# on the host network), curl, jq, openssl, python3, and a PostgreSQL server in
# TUGRA_RESTORE_DATABASE_URL, for example
#   postgres://postgres@localhost:5432/postgres?sslmode=disable
# The script makes its own databases there and drops them at the end.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
: "${TUGRA_RESTORE_DATABASE_URL:?set TUGRA_RESTORE_DATABASE_URL to a PostgreSQL server}"

port="${TUGRA_RESTORE_PORT:-18081}"
base="http://127.0.0.1:$port"
image="${TUGRA_PG_IMAGE:-mirror.gcr.io/library/postgres:18-alpine}"
work="$(mktemp -d)"
pid=""
suffix="$(openssl rand -hex 4)"
databases=(restore_source_$suffix restore_target_$suffix restore_wrongkey_$suffix restore_lost_$suffix)

# The URL of a database on the server of TUGRA_RESTORE_DATABASE_URL.
database_url() { sed -E "s#/[^/?]+(\?|\$)#/$1\1#" <<< "$TUGRA_RESTORE_DATABASE_URL"; }
pg() { docker run --rm -i --network host "$image" "$@"; }
sql() { pg psql -v ON_ERROR_STOP=1 -q -At "$1" -f -; }

stop() {
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid"
    wait "$pid" 2>/dev/null || true
  fi
  pid=""
}
cleanup() {
  stop
  for name in "${databases[@]}"; do
    echo "DROP DATABASE IF EXISTS $name WITH (FORCE);" | sql "$TUGRA_RESTORE_DATABASE_URL" > /dev/null 2>&1 || true
  done
  rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "FAIL: line $LINENO" >&2; tail -n 20 "$work"/*.log >&2 || true' ERR

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== Building"
go build -o "$work/tugra" ./cmd/tugra
for name in "${databases[@]}"; do
  echo "CREATE DATABASE $name;" | sql "$TUGRA_RESTORE_DATABASE_URL" > /dev/null
done

export TUGRA_PUBLIC_URL="$base"
export TUGRA_LISTEN_ADDR="127.0.0.1:$port"
export TUGRA_ADMIN_USERNAME=admin
TUGRA_ADMIN_PASSWORD="$(openssl rand -hex 16)"
KEY="$(openssl rand -base64 32)"
OTHER_KEY="$(openssl rand -base64 32)"
PROVISIONER_SECRET="$(openssl rand -hex 32)"
BACKEND_SECRET="$(openssl rand -hex 32)"
SMTP_PASSWORD="$(openssl rand -hex 16)"
USER_PASSWORD="$(openssl rand -hex 16)"
export TUGRA_ADMIN_PASSWORD PROVISIONER_SECRET BACKEND_SECRET SMTP_PASSWORD
export TUGRA_CONFIG="$work/tugra.yaml"

# The SMTP server does not exist: a message stays in the queue, encrypted.
cat > "$TUGRA_CONFIG" <<'YAML'
version: 1
system:
  clients:
    - id: provisioner
      secret: ${PROVISIONER_SECRET}
      grants: [client_credentials, direct_sign_in]
      management_api: true
  smtp:
    host: 127.0.0.1
    port: 1
    username: mailer
    password: ${SMTP_PASSWORD}
    from: no-reply@example.com
tenants:
  - id: acme
    name: Acme
    settings:
      mfa: optional
    clients:
      - id: backend
        name: Backend
        secret: ${BACKEND_SECRET}
        grants: [direct_sign_in, refresh_token]
YAML

# start <database> <log> [<key> [<decrypt keys>]]: starts Tugra and waits until it is ready.
start() {
  TUGRA_DATABASE_URL="$(database_url "$1")" TUGRA_ENCRYPTION_KEY="${3:-$KEY}" TUGRA_ENCRYPTION_DECRYPT_KEYS="${4:-}" \
    "$work/tugra" > "$2" 2>&1 &
  pid=$!
  for _ in $(seq 1 60); do
    if curl -fs "$base/readyz" > /dev/null 2>&1; then return 0; fi
    kill -0 "$pid" 2>/dev/null || { cat "$2" >&2; fail "Tugra stopped at startup"; }
    sleep 0.5
  done
  cat "$2" >&2
  fail "Tugra was not ready in 30 seconds"
}

# refuses <database> <log> <key>: Tugra has to stop at startup, not listen.
refuses() {
  TUGRA_DATABASE_URL="$(database_url "$1")" TUGRA_ENCRYPTION_KEY="$3" TUGRA_ENCRYPTION_DECRYPT_KEYS="" \
    timeout 30 "$work/tugra" > "$2" 2>&1 && fail "Tugra started with a key that fits nothing"
  [[ $? -ne 124 ]] || fail "Tugra kept running"
  curl -fs "$base/readyz" > /dev/null 2>&1 && fail "Tugra answers with a key that fits nothing"
  return 0
}

management_token() {
  curl -fs -u "provisioner:$PROVISIONER_SECRET" -d grant_type=client_credentials -d audience=tugra \
    "$base/system/oauth/token" | jq -er .access_token
}
api() { # api <token> <method> <path> [<json>]
  curl -fs -X "$2" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' ${4:+-d "$4"} "$base$3"
}
backend() { # backend <path> <json>
  curl -s -u "backend:$BACKEND_SECRET" -H 'Content-Type: application/json' -d "$2" "$base$1"
}
login() { jq -nc --arg l "$1" --arg p "$USER_PASSWORD" '{login: $l, password: $p, ip: "127.0.0.1"}'; }
# code <base32 secret> <step offset>: the TOTP code (RFC 6238) of a step around now.
code() {
  python3 -I -c '
import base64, hashlib, hmac, struct, sys, time
secret = base64.b32decode(sys.argv[1] + "=" * (-len(sys.argv[1]) % 8))
step = int(time.time()) // 30 + int(sys.argv[2])
mac = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
offset = mac[-1] & 15
print("%06d" % ((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000))' "$1" "$2"
}
# guide_sql <marker>: the SQL block of the guide that follows the marker. The
# test runs the statements that the reader is told to run.
guide_sql() {
  local out
  out="$(awk -v marker="<!-- restore-test: $1 -->" 'index($0, marker) {found = 1} found && /^ *```sql/ {inside = 1; next} inside && /^ *```/ {exit} inside {print}' \
    docs/guides/backup-and-restore.md)"
  [[ -n "$out" ]] || fail "the guide has no SQL block after the marker $1"
  printf '%s\n' "$out"
}
# The rows of a database that a failed restore or a wrong key must not change.
state() { sql "$(database_url "$1")" <<< "SELECT (SELECT count(*) FROM audit_events) || ',' || (SELECT count(*) FROM users) || ',' || (SELECT count(*) FROM tenants);"; }
kid() { cut -d. -f1 <<< "$1" | tr '_-' '/+' | { base64 -d 2> /dev/null || true; } | jq -er .kid; }

echo "== Making data"
start "${databases[0]}" "$work/source.log"
token="$(management_token)"
api "$token" POST /api/v1/tenants '{"id":"globex","name":"Globex"}' > /dev/null
ada="$(api "$token" POST /api/v1/tenants/acme/users "$(jq -nc --arg p "$USER_PASSWORD" '{email: "ada@acme.com", name: "Ada", password: $p}')" | jq -er .id)"
api "$token" POST /api/v1/tenants/acme/users "$(jq -nc --arg p "$USER_PASSWORD" '{email: "bob@acme.com", name: "Bob", password: $p}')" > /dev/null
# Both tenants get their signing key when their keys are first asked for.
before_keys="$(curl -fs "$base/t/acme/.well-known/jwks.json" | jq -S .)"
curl -fs "$base/t/globex/.well-known/jwks.json" > /dev/null

# Ada sets up a second factor.
signed="$(backend /t/acme/sign-in "$(login ada@acme.com)")"
jq -e '.status == "authenticated"' <<< "$signed" > /dev/null || fail "ada cannot sign in: $signed"
session="$(cut -d. -f2 <<< "$(jq -er .access_token <<< "$signed")" | tr '_-' '/+' | { base64 -d 2> /dev/null || true; } | jq -er .sid)"
secret="$(backend /t/acme/mfa/enroll "$(login ada@acme.com | jq -c --arg s "$session" '. + {session_id: $s}')" | jq -er .secret)"
# The code of the step before: the factor then does not use up the step of the next sign-in.
confirmed="$(curl -s -o /dev/null -w '%{http_code}' -u "backend:$BACKEND_SECRET" -H 'Content-Type: application/json' \
  -d "$(login ada@acme.com | jq -c --arg s "$session" --arg c "$(code "$secret" -1)" '. + {session_id: $s, code: $c}')" "$base/t/acme/mfa/confirm")"
[[ "$confirmed" == 204 ]] || fail "the second factor of ada was not confirmed: $confirmed"
sql "$(database_url "${databases[0]}")" <<< "SELECT 1 FROM totp_factors WHERE confirmed_at IS NOT NULL;" | grep -q 1 || fail "no confirmed factor"

# A sign-in with the code, which gives a refresh token and an access token.
challenge="$(backend /t/acme/sign-in "$(login ada@acme.com)" | jq -er .challenge)"
signed="$(backend /t/acme/sign-in/mfa "$(jq -nc --arg c "$challenge" --arg k "$(code "$secret" 0)" '{challenge: $c, code: $k}')")"
old_access="$(jq -er .access_token <<< "$signed")"
old_refresh="$(jq -er .refresh_token <<< "$signed")"
backend /t/acme/sign-in "$(login bob@acme.com)" | jq -e .access_token > /dev/null || fail "bob cannot sign in"

# A message that waits in the queue.
backend /t/acme/password-reset '{"email":"bob@acme.com","ip":"127.0.0.1"}' > /dev/null
for _ in $(seq 1 20); do
  [[ "$(sql "$(database_url "${databases[0]}")" <<< "SELECT count(*) FROM email_queue;")" -ge 1 ]] && break
  sleep 0.5
done
[[ "$(sql "$(database_url "${databases[0]}")" <<< "SELECT count(*) FROM email_queue;")" -ge 1 ]] || fail "no message in the queue"

api "$token" GET "/api/v1/tenants/acme/audit-events?action=user.sign_in" | jq -e '.items | length > 0' > /dev/null ||
  fail "the audit log of the source has no sign-in"
old_management="$token"

echo "== Dump and restore"
# The dump is taken while Tugra runs. It is one consistent snapshot.
pg pg_dump -Fc "$(database_url "${databases[0]}")" > "$work/tugra.dump"
stop
for target in "${databases[1]}" "${databases[2]}" "${databases[3]}"; do
  pg pg_restore -d "$(database_url "$target")" --no-owner --exit-on-error < "$work/tugra.dump"
done

echo "== The restored instance, with the key of the dump"
# A message that waited is tried again at once, so that the check can see it.
echo "UPDATE email_queue SET next_attempt_at = now();" | sql "$(database_url "${databases[1]}")" > /dev/null
start "${databases[1]}" "$work/target.log"

[[ "$(curl -fs "$base/t/acme/.well-known/jwks.json" | jq -S .)" == "$before_keys" ]] || fail "the signing keys changed by the restore"
api "$old_management" GET /api/v1/tenants/acme/users | jq -e --arg id "$ada" 'tostring | contains($id)' > /dev/null ||
  fail "the management token of the source is refused, or the user is gone"
backend /t/acme/sign-in "$(login bob@acme.com)" | jq -e '.status == "authenticated"' > /dev/null || fail "sign-in does not work"

# The second factor survives: the same secret still makes the right code.
challenge="$(backend /t/acme/sign-in "$(login ada@acme.com)" | jq -er .challenge)" || fail "ada is not asked for the second factor"
wrong="$(backend /t/acme/sign-in/mfa "$(jq -nc --arg c "$challenge" '{challenge: $c, code: "000000"}')")"
jq -e '.error == "invalid_code"' <<< "$wrong" > /dev/null || fail "a wrong code was accepted: $wrong"
signed="$(backend /t/acme/sign-in/mfa "$(jq -nc --arg c "$challenge" --arg k "$(code "$secret" 1)" '{challenge: $c, code: $k}')")"
new_access="$(jq -er .access_token <<< "$signed")" || fail "the code of the restored factor is refused: $signed"
[[ "$(kid "$new_access")" == "$(kid "$old_access")" ]] || fail "a new access token is signed with another key than before"

# The refresh token and the access token of before the dump.
curl -fs -u "backend:$BACKEND_SECRET" -d grant_type=refresh_token --data-urlencode "refresh_token=$old_refresh" \
  "$base/t/acme/oauth/token" | jq -e .access_token > /dev/null || fail "the refresh token of the source is refused"
curl -fs "$base/t/acme/.well-known/jwks.json" | jq -e --arg kid "$(kid "$old_access")" '.keys | map(.kid) | index($kid) != null' > /dev/null ||
  fail "the key of the old access token is not published"

# The audit log has the events of before the dump and gets new ones.
events() { api "$(management_token)" GET "/api/v1/tenants/acme/audit-events?action=user.sign_in&limit=500" | jq '.items | length'; }
[[ "$(events)" -gt 2 ]] || fail "the audit log lost the events of the source"
api "$(management_token)" GET "/api/v1/tenants/system/audit-events?limit=1" | jq -e '.items | length == 1' > /dev/null || fail "the audit log of the system realm is empty"

# The system administrator signs in, and the stored SMTP password is read for the queued message.
curl -fs -u "provisioner:$PROVISIONER_SECRET" -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg p "$TUGRA_ADMIN_PASSWORD" '{login: "admin", password: $p, ip: "127.0.0.1"}')" "$base/system/sign-in" |
  jq -e '.status == "authenticated"' > /dev/null || fail "the administrator cannot sign in"
for _ in $(seq 1 40); do
  curl -fs "$base/metrics" | grep -Eq '^tugra_emails_total\{outcome="retried"\} [1-9]' && break
  sleep 0.5
done
curl -fs "$base/metrics" | grep -Eq '^tugra_emails_total\{outcome="retried"\} [1-9]' ||
  fail "the queued message was not read and tried again"
curl -fs "$base/metrics" | grep -q '^tugra_encryption_values_pending 0$' || fail "values are not under the current key"
stop

echo "== Import over a database that Tugra used"
used="$(database_url "${databases[1]}")"
pg pg_dump "$(database_url "${databases[0]}")" > "$work/tugra.sql"
before="$(state "${databases[1]}")"
# The database has tables: the restore fails and, in one transaction, changes nothing.
pg pg_restore -d "$used" --no-owner --no-privileges --single-transaction < "$work/tugra.dump" 2> "$work/import.log" &&
  fail "a restore over a used database did not fail"
[[ "$(state "${databases[1]}")" == "$before" ]] || fail "a failed restore changed the database"
guide_sql "empty-database" > "$work/empty.sql"
sql "$used" < "$work/empty.sql" > /dev/null
pg pg_restore -d "$used" --no-owner --no-privileges --single-transaction < "$work/tugra.dump"
start "${databases[1]}" "$work/import-archive.log"
backend /t/acme/sign-in "$(login bob@acme.com)" | jq -e '.status == "authenticated"' > /dev/null || fail "sign-in does not work after the import"
stop
sql "$used" < "$work/empty.sql" > /dev/null
pg psql -v ON_ERROR_STOP=1 -q --single-transaction "$used" -f - < "$work/tugra.sql" > /dev/null
start "${databases[1]}" "$work/import-sql.log"
backend /t/acme/sign-in "$(login bob@acme.com)" | jq -e '.status == "authenticated"' > /dev/null || fail "sign-in does not work after the SQL import"
stop

echo "== A restore with a wrong encryption key"
refuses "${databases[2]}" "$work/wrongkey.log" "$OTHER_KEY"
for want in "signing keys: 3" "TOTP secrets: 1" "SMTP passwords: 1" "queued emails: " "TUGRA_ENCRYPTION_DECRYPT_KEYS" "backup-and-restore.md"; do
  grep -q "$want" "$work/wrongkey.log" || { cat "$work/wrongkey.log" >&2; fail "the message lacks \"$want\""; }
done
grep -q "listening" "$work/wrongkey.log" && fail "Tugra listened with a wrong key"
grep -q -e "$KEY" -e "$OTHER_KEY" -e "$SMTP_PASSWORD" "$work/wrongkey.log" && fail "a secret is in the log"
# Nothing was written: the database is as it was restored.
[[ "$(state "${databases[2]}")" == "$(state "${databases[3]}")" ]] || fail "a start with a wrong key wrote to the database"

echo "== The key is lost: the steps of the guide"
refuses "${databases[3]}" "$work/lost.log" "$OTHER_KEY"
guide_sql "key-loss" > "$work/key-loss.sql"
sql "$(database_url "${databases[3]}")" < "$work/key-loss.sql" > /dev/null
start "${databases[3]}" "$work/lost-start.log" "$OTHER_KEY"
after_keys="$(curl -fs "$base/t/acme/.well-known/jwks.json" | jq -S .)"
[[ "$after_keys" != "$before_keys" ]] || fail "the signing key was not replaced"
# Without a factor, ada signs in with the password. The SMTP password comes from the file again.
backend /t/acme/sign-in "$(login ada@acme.com)" | jq -e '.status == "authenticated"' > /dev/null ||
  fail "ada cannot sign in after the factors were deleted"
curl -fs -u "backend:$BACKEND_SECRET" -d grant_type=refresh_token --data-urlencode "refresh_token=$old_refresh" \
  "$base/t/acme/oauth/token" | jq -e .access_token > /dev/null || fail "the refresh token does not work after the key was replaced"
curl -fs "$base/metrics" | grep -q '^tugra_encryption_values_pending 0$' || fail "values are not under the new key"
[[ "$(sql "$(database_url "${databases[3]}")" <<< "SELECT count(*) FROM smtp_settings WHERE password <> ''::bytea;")" == 1 ]] ||
  fail "the SMTP password was not set again from the file"

# The statements that end every session of the guide.
second="$(backend /t/acme/sign-in "$(login bob@acme.com)" | jq -er .refresh_token)"
guide_sql "end-sessions" | sql "$(database_url "${databases[3]}")" > /dev/null
refused="$(curl -s -u "backend:$BACKEND_SECRET" -d grant_type=refresh_token --data-urlencode "refresh_token=$second" "$base/t/acme/oauth/token")"
jq -e '.error == "invalid_grant"' <<< "$refused" > /dev/null || fail "a refresh token works after the sessions were ended: $refused"

echo "OK"
