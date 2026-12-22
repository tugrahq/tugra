#!/usr/bin/env bash
# The upgrade check (scripts/upgrade-test.sh) between two published images: the
# previous release is started on an empty database and gets data, the release
# that is verified starts on the same database, and the previous one starts
# again on it (the rollback). The binaries are taken out of the images, so the
# bytes that users run are the bytes that are tested.
#
#   IMAGE_DIGEST=sha256:... TUGRA_UPGRADE_DATABASE_URL=postgres://... \
#     scripts/release-verify/upgrade.sh v0.12.1 v0.12.0
#
# The second argument is the release to upgrade from. Without one (the first
# release) there is nothing to do and the script succeeds. The database has to
# be an empty one. Needs Docker, curl, jq, openssl; linux/amd64.
set -euo pipefail

tag=${1:?the release tag, such as v0.12.1}
previous=${2:-}
digest=${IMAGE_DIGEST:?the digest that resolve.sh printed}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
owner=${GH_REPO:-${GITHUB_REPOSITORY:-tugrahq/tugra}}
owner=${owner%%/*}
image=ghcr.io/$owner/tugra

if [[ -z "$previous" ]]; then
  echo "No release before $tag, so there is nothing to upgrade from."
  exit 0
fi

work=$(mktemp -d)
cid=
trap '[[ -z "$cid" ]] || docker rm -f "$cid" >/dev/null 2>&1; rm -rf "$work"' EXIT

# binary_of <image reference> <file>: the file /tugra of an image.
binary_of() {
  cid=$(docker create --platform linux/amd64 "$1")
  docker cp "$cid:/tugra" "$2"
  docker rm -f "$cid" >/dev/null
  cid=
  chmod +x "$2"
}
binary_of "$image:${previous#v}" "$work/previous"
binary_of "$image@$digest" "$work/current"

TUGRA_PREVIOUS_BIN=$work/previous TUGRA_CURRENT_BIN=$work/current \
  TUGRA_PREVIOUS_REF=$previous TUGRA_CURRENT_LABEL="$tag" \
  "$root/scripts/upgrade-test.sh"
