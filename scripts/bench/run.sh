#!/usr/bin/env bash
# Benchmark of docs/sizing.md: Tugra (built from this checkout, or TUGRA_IMAGE)
# and PostgreSQL in containers with fixed CPU and memory limits, loaded by
# scripts/bench (Go). Prints a Markdown report: machine, image size, start time,
# memory idle and under load, requests per second and latency per endpoint,
# database connections, and the effect of the password hash cost.
#
#   scripts/bench/run.sh                  # about 7 minutes
#   DURATION=5s SKIP_COST=1 scripts/bench/run.sh   # a quick run
#
# Needs Docker, Go (the version of go.mod), openssl, curl and python3. Every
# secret is made for the run; everything started here is removed at the end.
# Settings (environment):
#   NAME          prefix of the containers and the network (default tugra-bench)
#   PORT          loopback port of Tugra (default 18090)
#   TUGRA_IMAGE   image to measure instead of building this checkout
#   TUGRA_CPUS    cores of Tugra, a cpuset such as 2,3 (default: 2 cores, see below)
#   PG_CPUS       cores of PostgreSQL (default: 2 cores)
#   LOAD_CPUS     cores of the load generator (default: the rest)
#   TUGRA_MEMORY  memory limit of Tugra (default 512m)
#   TUGRA_DOCKER_ARGS  more arguments of docker run for Tugra, e.g. "-e GOMEMLIMIT=200MiB"
#   CONCURRENCY   workers of the runs (default 1,16)
#   DURATION      measured time of each run (default 10s)
#   SCENARIOS     comma-separated names to run, e.g. signin,userinfo (default: all)
#   SKIP_COST=1   skip the runs with other hash costs
#   PG_ARGS       more settings of PostgreSQL, e.g. "-c synchronous_commit=off"
#   POOL          pool_max_conns of Tugra (default: the default of the driver)
#   PG_STATS=0    do not report the CPU time, the statements and the waits of
#                 each run (stats.sh; needs cgroup v2)
#   MEMCHECK=1    only the check of the memory limit: a burst of sign-ins (WORKERS,
#                 default 32) against Tugra with TUGRA_MEMORY, which fails when a
#                 request fails or the container is killed (OOM). Prints the peak.
#                 Example: the 16 CPUs of a big node and the chart's 256 MiB limit:
#                 MEMCHECK=1 TUGRA_MEMORY=256m TUGRA_CPUS=2-17 PG_CPUS=0,1 LOAD_CPUS=18,19 scripts/bench/run.sh
#   TREND=1       only the trend of the nightly run (docs/resilience.md): sign-in, token,
#                 code exchange, refresh, UserInfo and management reads with TREND_WORKERS workers (default
#                 4), DURATION each (default 15s). Writes the numbers to $OUT_JSON, and when
#                 $PREVIOUS names the file of an earlier run, fails if a scenario failed or
#                 got much slower (bench compare, MAX_SLOWER, default 3 times).
#   SOAK=1        only the soak run: a constant small load of every scenario for
#                 SOAK_MINUTES (default 30), and a check that memory, goroutines, file
#                 descriptors and database connections stay flat (bench soak). Writes
#                 the readings to $OUT_CSV if set.
# With 8 or more cores, Tugra and PostgreSQL are pinned to two cores each (so Go
# sees 2 CPUs, as on a 2 vCPU machine) and the load runs on the others. With
# fewer cores they get a CPU limit of 2 and share the machine with the load.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
NAME=${NAME:-tugra-bench}
PORT=${PORT:-18090}
TUGRA_MEMORY=${TUGRA_MEMORY:-512m}
CONCURRENCY=${CONCURRENCY:-1,16}
DURATION=${DURATION:-10s}
cores=$(nproc)
if (( cores >= 8 )); then
  TUGRA_CPUS=${TUGRA_CPUS:-2,3}
  PG_CPUS=${PG_CPUS:-4,5}
  LOAD_CPUS=${LOAD_CPUS:-6-$((cores - 1))}
  tugra_cpu=(--cpuset-cpus "$TUGRA_CPUS")
  pg_cpu=(--cpuset-cpus "$PG_CPUS")
  pin=(taskset -c "$LOAD_CPUS")
  placement="Tugra on cores $TUGRA_CPUS, PostgreSQL on cores $PG_CPUS, load generator on cores $LOAD_CPUS"
else
  tugra_cpu=(--cpus 2)
  pg_cpu=(--cpus 2)
  pin=()
  placement="Tugra and PostgreSQL limited to 2 CPUs each, load generator on the same machine"
fi

export BENCH_URL="http://127.0.0.1:$PORT"
BENCH_PASSWORD=$(openssl rand -hex 12)
POSTGRES_PASSWORD=$(openssl rand -hex 16)
PROVISIONER_SECRET=$(openssl rand -hex 24)
BACKEND_SECRET=$(openssl rand -hex 24)
WEB_SECRET=$(openssl rand -hex 24)
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
export BENCH_PASSWORD PROVISIONER_SECRET BACKEND_SECRET WEB_SECRET

work=$(mktemp -d)
network=$NAME-net
pg=$NAME-pg
app=$NAME-tugra
built=
sampler=
cleanup() {
  status=$?
  [[ -z "$sampler" ]] || kill "$sampler" 2>/dev/null || true
  if [[ $status -ne 0 ]]; then
    docker inspect -f "Tugra: running={{.State.Running}} exit={{.State.ExitCode}} oom_killed={{.State.OOMKilled}}" "$app" 2>&1 || true
    docker logs --tail 30 "$app" 2>&1 || true
  fi
  docker rm -f "$app" "$pg" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  [[ -n "$built" ]] && docker rmi "$built" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit $status
}
trap cleanup EXIT

if [[ -z "${TUGRA_IMAGE:-}" ]]; then
  built=$NAME:local
  TUGRA_IMAGE=$built
  docker build -q -t "$TUGRA_IMAGE" "$root" >/dev/null
fi
(cd "$root" && go build -o "$work/bench" ./scripts/bench)
bench() { "${pin[@]}" "$work/bench" "$@"; }

docker network create "$network" >/dev/null
docker run -d --name "$pg" --network "$network" "${pg_cpu[@]}" --memory 1g \
  -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" -e POSTGRES_DB=tugra \
  mirror.gcr.io/library/postgres:18-alpine -c shared_preload_libraries=pg_stat_statements ${PG_ARGS:-} >/dev/null
for _ in $(seq 60); do
  docker exec "$pg" pg_isready -U postgres -d tugra >/dev/null 2>&1 && break
  sleep 1
done
sleep 2 # the entrypoint restarts the server once after its setup

psql() { docker exec -i "$pg" psql -U postgres -d tugra -q -At "$@"; }
psql -c "create extension if not exists pg_stat_statements" >/dev/null

# start_tugra runs the container and prints the seconds until /readyz answers.
start_tugra() {
  local t0 t1
  docker rm -f "$app" >/dev/null 2>&1 || true
  t0=$(date +%s.%N)
  docker run -d --name "$app" --network "$network" "${tugra_cpu[@]}" --memory "$TUGRA_MEMORY" \
    -p "127.0.0.1:$PORT:8080" ${TUGRA_DOCKER_ARGS:-} \
    -e TUGRA_DATABASE_URL="postgres://postgres:$POSTGRES_PASSWORD@$pg:5432/tugra?sslmode=disable${POOL:+&pool_max_conns=$POOL}" \
    -e TUGRA_PUBLIC_URL="$BENCH_URL" -e TUGRA_ENCRYPTION_KEY -e PROVISIONER_SECRET -e BACKEND_SECRET -e WEB_SECRET \
    -e TUGRA_CONFIG=/tugra.yaml -v "$root/scripts/bench/tugra.yaml:/tugra.yaml:ro" \
    "$TUGRA_IMAGE" >/dev/null
  until curl -sf "$BENCH_URL/readyz" >/dev/null 2>&1; do
    sleep 0.05
    if [[ $(docker inspect -f '{{.State.Running}}' "$app") != true ]]; then echo "Tugra stopped" >&2; return 1; fi
  done
  t1=$(date +%s.%N)
  awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }'
}
pid() { docker inspect -f '{{.State.Pid}}' "$app"; }
# mem prints "RSS peak" in MiB of the Tugra process.
mem() { awk '/VmRSS/ { r = $2 } /VmHWM/ { h = $2 } END { printf "%.0f %.0f\n", r / 1024, h / 1024 }' "/proc/$(pid)/status"; }
export TUGRA_ENCRYPTION_KEY

users=256
cold=$(start_tugra)
bench setup -users "$users" >/dev/null
warm=$(start_tugra) # the same database, already migrated
if [[ -n "${MEMCHECK:-}" ]]; then
  visible=$(awk -v c="$(taskset -pc "$(pid)" | sed 's/.*: //')" 'BEGIN { n = split(c, a, ","); t = 0; for (i = 1; i <= n; i++) { m = split(a[i], r, "-"); t += (m == 2) ? r[2] - r[1] + 1 : 1 } print t }')
  if bench run -users "$users" -c "${WORKERS:-32}" -duration "$DURATION" -only signin >"$work/memcheck.md"; then ok=pass; else ok=FAIL; fi
  read -r _ peak_rss < <(mem)
  oom=$(docker inspect -f '{{.State.OOMKilled}}' "$app")
  echo "memcheck: $ok; visible CPUs $visible, limit $TUGRA_MEMORY, ${WORKERS:-32} workers, peak RSS $peak_rss MiB, OOM killed: $oom"
  cat "$work/memcheck.md"
  [[ "$ok" == pass && "$oom" == false ]]
  exit
fi
if [[ -n "${TREND:-}" ]]; then
  echo "== trend run" >&2
  json=${OUT_JSON:-$work/load.json}
  bench run -users "$users" -c "${TREND_WORKERS:-4}" -duration "${DURATION:-15s}" \
    -only "${SCENARIOS:-signin,client_credentials,code,refresh,userinfo,management}" -json "$json" >"$work/trend.md"
  previous=()
  [[ -z "${PREVIOUS:-}" || ! -f "${PREVIOUS:-}" ]] || previous=(-previous "$PREVIOUS")
  if bench compare "${previous[@]}" -current "$json" -max-slower "${MAX_SLOWER:-3}" >"$work/compare.md"; then ok=0; else ok=$?; fi
  {
    echo "## Load trend"
    echo
    echo "A fixed small load (${TREND_WORKERS:-4} workers, $(nproc) cores shared with PostgreSQL and the load generator). The runners are noisy: only a change of more than ${MAX_SLOWER:-3} times, or a failed request, fails the run."
    [[ ${#previous[@]} -gt 0 ]] || echo "There is no previous run to compare with: only the errors count."
    echo
    cat "$work/compare.md"
    echo
    echo "Peak memory of Tugra: $(mem | cut -d' ' -f2) MiB"
  } | tee "$work/trend-report.md"
  [[ -z "${GITHUB_STEP_SUMMARY:-}" ]] || cat "$work/trend-report.md" >>"$GITHUB_STEP_SUMMARY"
  [[ "$ok" -eq 0 ]]
  exit
fi
if [[ -n "${SOAK:-}" ]]; then
  echo "== soak run of ${SOAK_MINUTES:-30} minutes" >&2
  if bench soak -users "$users" -duration "${SOAK_MINUTES:-30}m" -interval "${SOAK_INTERVAL:-15s}" ${OUT_CSV:+-csv "$work/soak.csv"} >"$work/soak.md"; then ok=0; else ok=$?; fi
  {
    echo "## Soak"
    echo
    cat "$work/soak.md"
  } | tee "$work/soak-report.md"
  [[ -z "${GITHUB_STEP_SUMMARY:-}" ]] || cat "$work/soak-report.md" >>"$GITHUB_STEP_SUMMARY"
  [[ -z "${OUT_CSV:-}" ]] || cp "$work/soak.csv" "$OUT_CSV"
  [[ "$ok" -eq 0 ]]
  exit
fi
sleep 10
read -r idle_rss _ < <(mem)
image_mb=$(docker image inspect -f '{{.Size}}' "$TUGRA_IMAGE" | awk '{ printf "%.1f", $1 / 1048576 }')

# Connections of PostgreSQL, sampled while the load runs.
conns=$work/conns
( while true; do psql -c "select count(*) from pg_stat_activity where datname = 'tugra' and application_name not in ('psql', 'bench-waits')" >>"$conns" 2>/dev/null || true; sleep 0.5; done ) &
sampler=$!

hook=()
if [[ "${PG_STATS:-1}" == 1 && -f /sys/fs/cgroup/cgroup.controllers ]]; then
  export BENCH_WORK=$work BENCH_PG=$pg BENCH_APP=$app
  hook=(-hook "$root/scripts/bench/stats.sh")
fi

echo "== running the scenarios" >&2
bench run -users "$users" -c "$CONCURRENCY" -duration "$DURATION" -only "${SCENARIOS:-}" "${hook[@]}" >"$work/table.md"
kill "$sampler" 2>/dev/null || true
read -r load_rss peak_rss < <(mem)
max_conns=$(sort -n "$conns" | tail -1)
bench verify >"$work/verify.txt"
bench hash -procs 2 >"$work/hash.md"

cost_table=
if [[ -z "${SKIP_COST:-}" ]]; then
  echo "== running the hash cost levels" >&2
  cost_table=$work/cost.md
  echo "| Memory | Passes | Sign-in p50 ms (1 worker) | Sign-in per second (16 workers) | Sign-in p99 ms (16 workers) | Tugra RSS peak MiB |" >"$cost_table"
  echo "|---:|---:|---:|---:|---:|---:|" >>"$cost_table"
  for level in "19456 2" "19456 3" "47104 1" "65536 3" "131072 3"; do
    read -r m t <<<"$level"
    hash=$(bench mkhash -m "$m" -t "$t")
    echo "UPDATE users SET password_hash = '$hash' WHERE tenant_id = 'acme';" | psql >/dev/null
    start_tugra >/dev/null
    one=$(bench run -users "$users" -c 1 -duration "$DURATION" -only signin | tail -1)
    many=$(bench run -users "$users" -c 16 -duration "$DURATION" -only signin | tail -1)
    read -r _ peak <<<"$(mem)"
    p50=$(awk -F'|' '{ gsub(/ /, "", $5); print $5 }' <<<"$one")
    rps=$(awk -F'|' '{ gsub(/ /, "", $4); print $4 }' <<<"$many")
    p99=$(awk -F'|' '{ gsub(/ /, "", $7); print $7 }' <<<"$many")
    echo "| $((m / 1024)) MiB | $t | $p50 | $rps | $p99 | $peak |" >>"$cost_table"
  done
fi

{
  echo "## Tugra benchmark"
  echo
  echo "- Date: $(date -u +%Y-%m-%d), commit $(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo unknown), image \`$TUGRA_IMAGE\`"
  echo "- Machine: $(nproc) cores ($(lscpu | awk -F: '/Model name/ { gsub(/^ +/, "", $2); print $2; exit }')), $(free -g | awk '/Mem:/ { print $2 }') GiB memory, $(uname -sr)"
  echo "- Placement: $placement"
  echo "- Limits: Tugra $TUGRA_MEMORY, PostgreSQL 1g; PostgreSQL $(docker exec "$pg" postgres -V | awk '{ print $3 }'), $users users, password hash 19 MiB and 2 passes (the default)"
  echo
  echo "### Footprint"
  echo
  echo "| | |"
  echo "|---|---:|"
  echo "| Image size (uncompressed) | $image_mb MB |"
  echo "| Start time, empty database (migrations) | $cold s |"
  echo "| Start time, migrated database | $warm s |"
  echo "| Memory (RSS) idle | $idle_rss MiB |"
  echo "| Memory (RSS) after the load | $load_rss MiB |"
  echo "| Memory (RSS) peak | $peak_rss MiB |"
  echo "| PostgreSQL connections of one Tugra, most seen | $max_conns |"
  echo
  echo "### Endpoints"
  echo
  cat "$work/table.md"
  echo
  if [[ -f "$work/stats.md" ]]; then
    echo "### CPU and database use of each run"
    echo
    cat "$work/stats.md"
  fi
  echo "Application side verification: $(cat "$work/verify.txt")"
  echo
  echo "### Hash cost, without Tugra"
  echo
  cat "$work/hash.md"
  if [[ -n "$cost_table" ]]; then
    echo
    echo "### Hash cost, sign-in through Tugra"
    echo
    cat "$cost_table"
  fi
} >"$work/report.md"
cat "$work/report.md"
[[ -z "${GITHUB_STEP_SUMMARY:-}" ]] || cat "$work/report.md" >>"$GITHUB_STEP_SUMMARY"
[[ -z "${OUT:-}" ]] || cp "$work/report.md" "$OUT"
