#!/usr/bin/env bash
# The first step of .github/workflows/release-verify.yml: names what the other
# jobs verify, and waits until the release has been pushed.
#
#   scripts/release-verify/resolve.sh v0.12.1
#
# Prints these lines, and appends them to $GITHUB_OUTPUT when it is set:
#   tag, version      v0.12.1 and 0.12.1
#   previous          the newest release before this one, or empty
#   image_digest      sha256:... of ghcr.io/tugrahq/tugra:<version>, as the
#                     registry answers without a login
#
# The release event arrives when release-please creates the release, and the
# image, the chart and the SBOM files are pushed by jobs that follow, so a
# release that is less than an hour old is waited for (up to 45 minutes). An
# older release is looked at once. Fails when the image cannot be pulled
# without a login: nothing else can be verified then. The chart and the files
# of the release are checked by the jobs that use them.
#
# Needs gh (GH_TOKEN, GH_REPO), curl, jq and docker.
set -euo pipefail

tag=${1:?the release tag, such as v0.12.1}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "::error::'$tag' is not a release tag like v1.2.3"; exit 1; }
version=${tag#v}
repo=${GH_REPO:-${GITHUB_REPOSITORY:-tugrahq/tugra}}
owner=${repo%%/*}
image=ghcr.io/$owner/tugra
chart_package=$owner/charts/tugra
wait_minutes=${RELEASE_VERIFY_WAIT_MINUTES:-45}

published=$(gh release view "$tag" --repo "$repo" --json publishedAt,isDraft --jq 'if .isDraft then "draft" else .publishedAt end') ||
  { echo "::error::there is no release $tag in $repo"; exit 1; }
[[ "$published" != draft ]] || { echo "::error::the release $tag is a draft"; exit 1; }
age=$(( $(date +%s) - $(date -d "$published" +%s) ))

# anonymous_manifest <package> <tag>: the HTTP status of the manifest for a
# client that is not logged in, which is how a user pulls.
anonymous_manifest() {
  local token
  token=$(curl -fsS --proto =https "https://ghcr.io/token?scope=repository:$1:pull" | jq -r .token) || return 1
  curl -s -o /dev/null -w '%{http_code}' --proto =https -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    "https://ghcr.io/v2/$1/manifests/$2"
}

provenance_file="tugra-$version.provenance.intoto.jsonl"
published_all() {
  [[ "$(anonymous_manifest "$owner/tugra" "$version")" == 200 ]] &&
    [[ "$(anonymous_manifest "$chart_package" "$version")" == 200 ]] &&
    gh release view "$tag" --repo "$repo" --json assets --jq '.assets[].name' | grep -qx "$provenance_file"
}

if (( age < 3600 )); then
  echo "The release is $((age / 60)) minutes old: waiting for the image, the chart and the files of the release (up to $wait_minutes minutes)."
  deadline=$(( $(date +%s) + wait_minutes * 60 ))
  until published_all; do
    (( $(date +%s) < deadline )) && { sleep 30; continue; }
    echo "Gave up waiting after $wait_minutes minutes."
    break
  done
fi

code=$(anonymous_manifest "$owner/tugra" "$version" || true)
if [[ "$code" != 200 ]]; then
  echo "::error::$image:$version cannot be pulled without a login (HTTP $code). Either the release workflow did not push it, or the package is private: the owner makes the package public once, in the package settings on GitHub."
  exit 1
fi
if [[ "$(anonymous_manifest "$chart_package" "$version" || true)" != 200 ]]; then
  echo "::warning::oci://ghcr.io/$chart_package:$version cannot be pulled without a login: it is private or was not pushed. The install job fails with the details."
fi

digest=$(docker buildx imagetools inspect "$image:$version" --format '{{.Manifest.Digest}}')
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::no digest for $image:$version: '$digest'"; exit 1; }

# The newest release before this one. Pre-releases and drafts are not a release to upgrade from.
previous=$(gh release list --repo "$repo" --exclude-drafts --exclude-pre-releases --limit 200 --json tagName --jq '.[].tagName' |
  grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | { grep -vx "$tag" || true; } |
  { printf '%s\n' "$tag"; cat; } | sort -V | grep -x -B1 "$tag" | head -n 1 || true)
[[ "$previous" != "$tag" ]] || previous=

out() { echo "$1=$2"; [[ -z "${GITHUB_OUTPUT:-}" ]] || echo "$1=$2" >> "$GITHUB_OUTPUT"; }
out tag "$tag"
out version "$version"
out previous "$previous"
out image_digest "$digest"
