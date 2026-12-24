#!/usr/bin/env bash
# Checks scripts/release-branch/check.sh on sample files.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

good_config='{"pull-request-title-pattern":"chore(release): release ${version}","packages":{".":{"release-type":"go","versioning":"always-bump-patch","include-component-in-tag":false}}}'

failed=0
check() { # check <want 0|1> <name> <ref> <config> <manifest>
  local want=$1 name=$2 ref=$3 got=0
  printf '%s' "$4" > "$tmp/release-please-config.json"
  printf '%s' "$5" > "$tmp/.release-please-manifest.json"
  "$here/check.sh" "$ref" "$tmp" > /dev/null 2>&1 || got=1
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: $name: want status $want, got $got"
    failed=1
  fi
}

check 0 'a patch-only branch' release/1.1 "$good_config" '{".":"1.1.2"}'
check 0 'a two digit minor' release/1.12 "$good_config" '{".":"1.12.0"}'
check 1 'main is not a release branch' main "$good_config" '{".":"1.1.2"}'
check 1 'another branch' feature/x "$good_config" '{".":"1.1.2"}'
check 1 'a patch branch name' release/1.1.1 "$good_config" '{".":"1.1.2"}'
check 1 'no versioning' release/1.1 "${good_config/always-bump-patch/default}" '{".":"1.1.2"}'
check 1 'the manifest of another line' release/1.1 "$good_config" '{".":"1.2.0"}'
check 1 'a prefix of the line (1.1 and 1.10)' release/1.1 "$good_config" '{".":"1.10.0"}'
check 1 'the dot is not a wildcard' release/1.1 "$good_config" '{".":"1x1.0"}'
check 1 'release-as' release/1.1 "${good_config/\"release-type\"/\"release-as\":\"1.2.0\",\"release-type\"}" '{".":"1.1.2"}'
check 1 'a title with the branch' release/1.1 "${good_config/chore(release): release/chore(release/1.1): release}" '{".":"1.1.2"}'
check 1 'a second package' release/1.1 '{"pull-request-title-pattern":"chore(release): release ${version}","packages":{".":{"versioning":"always-bump-patch"},"x":{}}}' '{".":"1.1.2"}'

rm -f "$tmp/.release-please-manifest.json"
"$here/check.sh" release/1.1 "$tmp" > /dev/null 2>&1 && { echo "FAIL: no manifest"; failed=1; }

exit "$failed"
