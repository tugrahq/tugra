#!/usr/bin/env bash
# The hook of `bench run -hook` that run.sh uses: when the measured time of a run
# starts it resets pg_stat_statements and reads the CPU time of both containers,
# and when it ends it appends the CPU use, the statements and the waits of the
# run to $BENCH_WORK/stats.md. Needs cgroup v2.
#
# Environment: BENCH_WORK (directory), BENCH_PG and BENCH_APP (containers).
set -euo pipefail

event=$1 scenario=$2 workers=$3 requests=$4
psql() { docker exec -i "$BENCH_PG" psql -U postgres -d tugra -q -At -F '|' "$@"; }
cpu() {
  local group
  group=$(cut -d: -f3 "/proc/$(docker inspect -f '{{.State.Pid}}' "$1")/cgroup")
  awk '/^usage_usec/ { print $2 }' "/sys/fs/cgroup$group/cpu.stat"
}
now() { date +%s%6N; }

# The statements of Tugra in this run, each with the kind that the decision about
# Redis asks for (docs/decisions.md). The first three are what Redis could take.
statements="with s as (
  select calls, total_exec_time as ms,
    coalesce(substring(query from '-- name: (\w+)'), left(regexp_replace(query, '\s+', ' ', 'g'), 40)) as name,
    case when query ilike '%rate_limit%' then 'rate limit counters'
      when query ilike '%sessions%' or query ilike '%refresh_token%' then 'sessions and refresh tokens'
      when query ilike '%authorization_codes%' or query ilike '%one_time_tokens%' or query ilike '%login_requests%' then 'codes, one-time tokens, sign-in requests'
      when query ~* '^\s*(commit|begin|rollback)' then 'begin and commit'
      when query ilike '%audit%' then 'audit log'
      else 'other' end as kind
  from pg_stat_statements
  where dbid = (select oid from pg_database where datname = 'tugra') and query not ilike '%pg_stat%')"

if [[ $event == start ]]; then
  psql -c "select pg_stat_statements_reset()" >/dev/null
  echo "$(now) $(cpu "$BENCH_APP") $(cpu "$BENCH_PG")" >"$BENCH_WORK/start"
  # What the busy backends wait for, sampled by one session until the end.
  echo "select coalesce(wait_event_type || ':' || wait_event, 'on_cpu') from pg_stat_activity
    where datname = 'tugra' and state = 'active' and application_name not in ('psql', 'bench-waits') \\watch 0.2" |
    docker exec -i -e PGAPPNAME=bench-waits "$BENCH_PG" psql -U postgres -d tugra -q -At >"$BENCH_WORK/waits" 2>/dev/null &
  disown
  exit
fi

read -r t0 app0 pg0 <"$BENCH_WORK/start"
t1=$(now) app1=$(cpu "$BENCH_APP") pg1=$(cpu "$BENCH_PG")
rm "$BENCH_WORK/start"
psql -c "select pg_terminate_backend(pid) from pg_stat_activity where application_name = 'bench-waits'" >/dev/null
(( requests > 0 )) || exit 0
{
  echo "#### $scenario, $workers workers"
  echo
  awk -v t=$((t1 - t0)) -v a=$((app1 - app0)) -v p=$((pg1 - pg0)) -v r="$requests" \
    'BEGIN { printf "CPU cores used: Tugra %.2f, PostgreSQL %.2f. CPU ms per request: Tugra %.2f, PostgreSQL %.2f.\n", a / t, p / t, a / 1000 / r, p / 1000 / r }'
  psql <<SQL
$statements
select 'Statements per request: ' || round(sum(calls) / $requests, 1) || ', execution ms per request: ' || round((sum(ms) / $requests)::numeric, 2) || '.' from s;
SQL
  echo
  echo "| Kind of statement | Calls per request | Share of execution time |"
  echo "|---|---:|---:|"
  psql <<SQL
$statements
select '| ' || kind || ' | ' || round(sum(calls) / $requests, 2) || ' | ' || round((100 * sum(ms) / sum(sum(ms)) over ())::numeric) || '% |'
from s group by kind order by sum(ms) desc;
SQL
  echo
  echo "Top statements: $(psql <<SQL
$statements
select string_agg(name || ' ' || pct || '%', ', ') from (
  select name, round((100 * sum(ms) / sum(sum(ms)) over ())::numeric) as pct
  from s group by name order by sum(ms) desc limit 5) q;
SQL
)"
  echo "Waits of the busy backends (samples): $(sort "$BENCH_WORK/waits" | uniq -c | sort -rn | head -5 | awk '{ printf "%s%s %d", sep, $2, $1; sep = ", " }')"
  echo
} >>"$BENCH_WORK/stats.md"
