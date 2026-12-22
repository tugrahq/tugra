#!/usr/bin/env bash
# Runs the Docker Compose example of a release (docs/guides/docker-compose.md)
# with the published image: the example is the one of the tag, and the image is
# pulled from ghcr.io by the digest that was verified, not built. The test is
# scripts/compose/test.sh (Caddy with a local certificate, a sign-in, what the
# proxy must not publish, a restart).
#
#   IMAGE_DIGEST=sha256:... scripts/release-verify/compose.sh v0.12.1
#
# Needs Docker with compose 2.24 or newer, git, curl, jq, openssl.
set -euo pipefail

tag=${1:?the release tag, such as v0.12.1}
version=${tag#v}
digest=${IMAGE_DIGEST:?the digest that resolve.sh printed}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
owner=${GH_REPO:-${GITHUB_REPOSITORY:-tugrahq/tugra}}
owner=${owner%%/*}
image=ghcr.io/$owner/tugra
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git -C "$root" rev-parse --verify -q "refs/tags/$tag^{tree}" >/dev/null || { echo "FAIL: the tag $tag is not in this checkout (fetch the tags)" >&2; exit 1; }
git -C "$root" archive "$tag" examples/compose | tar -x -C "$work"

# The example that the release ships names the image of the release.
grep -q "image: \${TUGRA_IMAGE:-$image:$version}" "$work/examples/compose/compose.yaml" ||
  { echo "FAIL: examples/compose/compose.yaml of $tag does not default to $image:$version" >&2; exit 1; }

docker pull -q "$image@$digest" >/dev/null
TUGRA_COMPOSE_DIR=$work/examples/compose TUGRA_IMAGE=$image@$digest "$root/scripts/compose/test.sh"
