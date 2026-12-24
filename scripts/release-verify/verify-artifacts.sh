#!/usr/bin/env bash
# Verifies the signatures, the SBOMs and the provenance of a published release
# with the commands of "Verify what you pull" in docs/installation.md. The
# commands are read from that file and run as they are written, so a command
# that is wrong in the documentation, or removed from it, fails here.
#
#   IMAGE_DIGEST=sha256:... scripts/release-verify/verify-artifacts.sh v0.12.1
#
# Needs cosign 3.1 or newer, gh (GH_TOKEN), docker, helm, jq. Runs every check,
# prints one line FAIL for each that failed, and exits 1 if there was one.
# Releases that were published before signing existed fail every signature
# check: that is the intended result.
set -uo pipefail

tag=${1:?the release tag, such as v0.12.1}
version=${tag#v}
digest=${IMAGE_DIGEST:?the digest that resolve.sh printed}
repo=${GH_REPO:-${GITHUB_REPOSITORY:-tugrahq/tugra}}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
docs=$root/docs/installation.md
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=()

check() { # check <name> <command...>
  local name=$1
  shift
  echo "== $name"
  if "$@"; then
    echo "ok: $name"
  else
    echo "FAIL: $name" >&2
    failures+=("$name")
  fi
}

# The documented commands. A statement is a command with its continuation
# lines joined; comment lines are dropped.
section=$(sed -n '/^## Verify what you pull/,/^## Audit retention/p' "$docs")
statements=$(awk '
  /^```bash/ { code = 1; next }
  /^```/ { code = 0; cur = ""; next }
  code && /^#/ { next }
  code {
    line = $0
    cont = (line ~ /\\$/)
    sub(/[ ]*\\$/, "", line)
    sub(/^[ ]+/, "", line)
    cur = (cur == "" ? line : cur " " line)
    if (!cont) { print cur; cur = "" }
  }' <<<"$section")

documented() { # documented <start of the statement>: prints the statement
  local s
  s=$(awk -v p="$1" 'index($0, p) == 1 { print; exit }' <<<"$statements")
  if [[ -z "$s" ]]; then
    echo "docs/installation.md has no command that starts with: $1" >&2
    return 1
  fi
  printf '%s\n' "$s"
}

# The identity and the issuer are the values of the documentation too.
for var in IDENTITY_REGEXP ISSUER; do
  line=$(grep -m1 "^export $var=" <<<"$section" | sed -E 's/[ ]+#.*//') || true
  [[ -n "$line" ]] || { echo "FAIL: docs/installation.md does not export $var" >&2; exit 1; }
  eval "$line"
done
export VERSION=$version IDENTITY_REGEXP ISSUER

# run_documented <start> [sed expression]: runs the command of the documentation.
run_documented() {
  local s
  s=$(documented "$1") || return 1
  if [[ -n "${2:-}" ]]; then s=$(sed -E "$2" <<<"$s"); fi
  echo "\$ $s" >&2
  eval "$s"
}

image_signature() {
  local seen
  seen=$(run_documented 'cosign verify "ghcr.io/tugrahq/tugra:') || return 1
  # The last line is the digest that the documentation tells to pull.
  seen=$(tail -n 1 <<<"$seen")
  if [[ "$seen" != "$digest" ]]; then
    echo "the signature is on $seen, the tag $version points to $digest" >&2
    return 1
  fi
}
check "image signature, with the command of the documentation" image_signature

check "chart signature, with the command of the documentation" run_documented 'cosign verify "ghcr.io/tugrahq/charts/tugra:'

provenance() { run_documented 'gh attestation verify "oci://ghcr.io/tugrahq/tugra:'; }
check "provenance, with the command of the documentation" provenance

sboms() {
  local platform ok=0
  mkdir -p "$work/release"
  gh release download "$tag" --repo "$repo" --dir "$work/release" --pattern "tugra-$version*" || return 1
  for platform in linux-amd64 linux-arm64; do
    for f in "tugra-$version-$platform.spdx.json" "tugra-$version-$platform.spdx.json.sigstore.json"; do
      [[ -s "$work/release/$f" ]] || { echo "the release has no file $f" >&2; ok=1; }
    done
    [[ -s "$work/release/tugra-$version-$platform.spdx.json" ]] || continue
    # The command of the documentation is for amd64; arm64 is the same command.
    (cd "$work/release" && run_documented 'cosign verify-blob "tugra-${VERSION}-linux-amd64' "s/linux-amd64/$platform/g") || ok=1
    jq -e '.spdxVersion != null and (.packages | length > 0)' "$work/release/tugra-$version-$platform.spdx.json" > /dev/null ||
      { echo "tugra-$version-$platform.spdx.json is not an SPDX document with packages" >&2; ok=1; }
  done
  [[ -s "$work/release/tugra-$version.provenance.intoto.jsonl" ]] ||
    { echo "the release has no file tugra-$version.provenance.intoto.jsonl" >&2; ok=1; }
  return $ok
}
check "SBOM files of the release, with the command of the documentation" sboms

buildkit_sbom() {
  local out
  out=$(run_documented 'docker buildx imagetools inspect "ghcr.io/tugrahq/tugra@sha256:' "s#sha256:\\.\\.\\.#$digest#") || return 1
  # Both platforms have an SBOM in the image.
  jq -e 'to_entries | map(select((.key | startswith("linux/")) and (.value.SPDX.packages | length > 0))) | length >= 2' <<<"$out" > /dev/null ||
    { echo "the image holds no SBOM for two platforms" >&2; return 1; }
}
check "SBOM inside the image, with the command of the documentation" buildkit_sbom

reports_version() {
  local out
  out=$(docker run --rm "ghcr.io/tugrahq/tugra@$digest" version) || return 1
  echo "$out"
  [[ "$(head -n 1 <<<"$out")" == *"$version"* ]] || { echo "the first line is not the version $version" >&2; return 1; }
}
check "the image reports its version" reports_version

if ((${#failures[@]})); then
  echo
  echo "FAILED: ${#failures[@]} of the checks of $tag:" >&2
  printf '  - %s\n' "${failures[@]}" >&2
  exit 1
fi
echo "all checks passed for $tag"
