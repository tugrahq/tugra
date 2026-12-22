#!/usr/bin/env bash
# Checks examples/observability: the dashboard is valid JSON and uses only metrics
# that docs/installation.md lists, the rules pass promtool (syntax and unit tests),
# and the copies in the Helm chart are the same files. Needs jq and Docker (for
# promtool). Run from anywhere: scripts/observability/test.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
dir=$root/examples/observability
# renovate: datasource=docker depName=prom/prometheus
promtool_image=prom/prometheus:v3.17.0
failed=0
fail() { echo "FAIL: $*" >&2; failed=1; }

echo "== the dashboard is valid and complete"
jq -e '.uid and .title and (.panels | length > 0) and (.__inputs | length > 0) and (.__requires | length > 0)' "$dir/tugra-dashboard.json" >/dev/null \
  || fail "the dashboard lacks uid, title, panels, __inputs or __requires"
# Panel ids are stable and unique: Grafana.com and links use them.
[[ $(jq '[.panels[].id] | length' "$dir/tugra-dashboard.json") == $(jq '[.panels[].id] | unique | length' "$dir/tugra-dashboard.json") ]] \
  || fail "panel ids are not unique"
# No data source is written into a panel: all use the variable.
jq -e '[.. | objects | select(has("datasource")) | .datasource | select(type == "object") | .uid] | all(. == "${datasource}")' "$dir/tugra-dashboard.json" >/dev/null \
  || fail "a panel names a data source other than \${datasource}"

echo "== every metric exists in docs/installation.md"
# A histogram is documented by its base name.
used=$( (jq -r '.. | .expr? // empty' "$dir/tugra-dashboard.json"; grep -E '^\s+(expr:|[^#]*tugra_)' "$dir/prometheus-rules.yaml") \
  | grep -oE 'tugra_[a-z_]+' | sed -E 's/_(bucket|sum|count)$//' | sort -u)
for metric in $used; do
  grep -q "\`$metric[{\`]" "$root/docs/installation.md" || fail "$metric is not in the metrics table of docs/installation.md"
done

echo "== the rules"
docker run --rm -v "$dir:/r:ro" -w /r --entrypoint promtool "$promtool_image" check rules prometheus-rules.yaml || fail "promtool check rules"
docker run --rm -v "$dir:/r:ro" -w /r --entrypoint promtool "$promtool_image" test rules prometheus-rules.test.yaml || fail "promtool test rules"

echo "== the copies in the chart"
cmp "$dir/prometheus-rules.yaml" "$root/charts/tugra/files/prometheus-rules.yaml" || fail "charts/tugra/files/prometheus-rules.yaml differs: copy the file from examples/observability"
cmp "$dir/tugra-dashboard.json" "$root/charts/tugra/files/grafana-dashboard.json" || fail "charts/tugra/files/grafana-dashboard.json differs: copy the file from examples/observability"

exit $failed
