#!/usr/bin/env bash
# Checks the configuration file of a values file of the chart: renders
# config.inline and runs `tugra config check` on it with the image, which has no
# shell. Needs helm and docker.
#
# Usage: scripts/helm/config-check.sh <image> [values file]
#   scripts/helm/config-check.sh tugra:ci
#   scripts/helm/config-check.sh ghcr.io/tugrahq/tugra:0.12.0 my-values.yaml
#
# Every ${NAME} of the file gets a placeholder, because the check needs a
# variable to be set and not its value. ${file:path} references are not mounted:
# a file that uses them fails here, and you check it with docker run instead.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart="$root/charts/tugra"
image="${1:?usage: config-check.sh <image> [values file]}"
values="${2:-$chart/ci/full.yaml}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 755 "$work" # the image runs as a user that is not the one of this script

key="$(sed -n 's/^  key: *//p' "$chart/values.yaml" | head -n 1)"
helm template t "$chart" -f "$values" \
  --set publicUrl=https://id.example.com --set database.existingSecret=db --set encryption.existingSecret=enc \
  --show-only templates/configmap.yaml > "$work/configmap.yaml"
# The file is the block under "data:", indented by four spaces.
awk -v key="  $key: |" '$0 == key {on = 1; next} on && /^    / {sub(/^    /, ""); print; next} on {exit}' "$work/configmap.yaml" > "$work/tugra.yaml"
if [[ ! -s "$work/tugra.yaml" ]]; then
  echo "FAIL: $values has no config.inline" >&2
  exit 1
fi
chmod 644 "$work/tugra.yaml"

env_args=()
for name in $(grep -o '\${[A-Za-z_][A-Za-z0-9_]*}' "$work/tugra.yaml" | tr -d '${}' | sort -u); do
  env_args+=(-e "$name=placeholder-placeholder-placeholder-0000")
done

docker run --rm "${env_args[@]}" -v "$work:/config:ro" "$image" config check /config/tugra.yaml
