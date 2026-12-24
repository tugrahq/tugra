#!/usr/bin/env bash
# Checks that the files of a release branch can only make patch releases of
# their own minor line. The release workflow runs it before release-please on
# every ref that is not main, so a branch that is set up wrong, or a run by hand
# on another branch, ends here and signs nothing.
#
#   scripts/release-branch/check.sh release/1.1 [directory]
#
# The directory (default: the repository) holds release-please-config.json and
# .release-please-manifest.json of the branch. Needs jq.
set -euo pipefail

ref=${1:?the branch, such as release/1.1}
dir=${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}
config=$dir/release-please-config.json
manifest=$dir/.release-please-manifest.json

fail() { echo "::error::$*" >&2; exit 1; }

[[ "$ref" =~ ^release/([0-9]+)\.([0-9]+)$ ]] ||
  fail "'$ref' is not main or a release branch like release/1.1: this workflow does not release from it"
line="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"

[[ -f "$config" && -f "$manifest" ]] || fail "$ref has no release-please-config.json or .release-please-manifest.json"

# Only the root package, and only patches: a feat commit must not make 1.2.0 here.
[[ "$(jq -r '.packages | keys | join(",")' "$config")" == "." ]] ||
  fail "the config of $ref must have the package '.' and no other"
[[ "$(jq -r '.packages["."].versioning // ""' "$config")" == always-bump-patch ]] ||
  fail "the config of $ref must set \"versioning\": \"always-bump-patch\" for the package '.', so that only patch releases are made. Use scripts/release-branch/create.sh."
[[ "$(jq -r '.packages["."]["release-as"] // .["release-as"] // ""' "$config")" == "" ]] ||
  fail "the config of $ref must not set release-as"
# The pull request title has to pass the pr-title check, which allows no slash
# in the scope, so the default title of a branch (chore(release/1.1): ...) is not used.
[[ "$(jq -r '.["pull-request-title-pattern"] // ""' "$config")" == 'chore(release): release ${version}' ]] ||
  fail "the config of $ref must set \"pull-request-title-pattern\": \"chore(release): release \${version}\""

version=$(jq -r '.["."] // ""' "$manifest")
[[ "$version" =~ ^${line//./\\.}\.[0-9]+$ ]] ||
  fail "the manifest of $ref says '$version', but a release branch of $line has a version $line.N"

echo "$ref is set up for patch releases of $line (now $version)."
