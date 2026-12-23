#!/usr/bin/env bash
# Runs the browser tests of the panel in the pinned Playwright image, so that
# the browsers, their libraries and the fonts are the same on a laptop and in
# CI. The pictures of the visual tests depend on all three.
#
#   scripts/e2e/playwright.sh browsers [firefox,webkit]   panel.spec.ts in those browsers
#   scripts/e2e/playwright.sh visual                      visual.spec.ts against the baselines
#   scripts/e2e/playwright.sh update-visual               write new baselines (review them, then commit)
#   scripts/e2e/playwright.sh journey                     the browser step of the README quick start
#                                                         (called by scripts/docs/run.py quickstart)
#
# It needs Docker, a built panel and binaries (`npm run build` in web, then
# `go build -tags fakeidp -o tugra ./cmd/tugra` and
# `go build -o fakeidp ./internal/idp/idptest/cmd/fakeidp`; `npm ci --ignore-scripts`
# before that; the tag lets the social sign-in tests point Google and Apple at the fake), and
# TUGRA_E2E_DATABASE_URL: an EMPTY PostgreSQL database that the container
# reaches on the host network, such as postgres://postgres@127.0.0.1:5432/e2e.
# Make a new one for each run: the tests create the first administrator.
# The journey needs no database, and TUGRA_JOURNEY_PORT, TUGRA_JOURNEY_WORK (a
# directory with tugra-compose/.env, where it writes journey.env).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# The tag is the version of @playwright/test in web/package.json: the image
# holds the browsers of exactly that version. Renovate raises both together
# (see renovate.json); the check below fails when they differ.
image=mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199

want=$(sed -n 's/.*"@playwright\/test": "\([^"]*\)".*/\1/p' "$root/web/package.json")
case $image in
  *":v$want-"*) ;;
  *) echo "the image $image does not match @playwright/test $want in web/package.json" >&2; exit 1 ;;
esac
if [[ "${1:-}" == check-image ]]; then exit 0; fi

mode=${1:?browsers, visual, update-visual or journey}
shift || true
if [[ $mode != journey ]]; then
  : "${TUGRA_E2E_DATABASE_URL:?set it to an empty PostgreSQL database}"
fi

env=(-e TUGRA_E2E_DATABASE_URL -e TUGRA_E2E_PORT -e CI -e HOME=/tmp)
args=()
mounts=()
case $mode in
  browsers) env+=(-e "TUGRA_E2E_BROWSERS=${1:-firefox,webkit}") ;;
  visual) env+=(-e TUGRA_E2E_VISUAL=1) ;;
  update-visual) env+=(-e TUGRA_E2E_VISUAL=1); args+=(--update-snapshots) ;;
  journey)
    : "${TUGRA_JOURNEY_PORT:?} ${TUGRA_JOURNEY_WORK:?}"
    env+=(-e TUGRA_JOURNEY_PORT -e "TUGRA_JOURNEY_DIR=$TUGRA_JOURNEY_WORK/tugra-compose"
      -e "TUGRA_JOURNEY_OUT=$TUGRA_JOURNEY_WORK/journey.env" -e TUGRA_JOURNEY_README=/work/README.md)
    mounts+=(-v "$TUGRA_JOURNEY_WORK:$TUGRA_JOURNEY_WORK")
    args+=(-c playwright.journey.config.ts)
    ;;
  *) echo "unknown mode $mode" >&2; exit 1 ;;
esac

[[ $mode == journey || -x "$root/tugra" ]] || { echo "build the binary first: go build -tags fakeidp -o tugra ./cmd/tugra" >&2; exit 1; }
[[ $mode == journey || -x "$root/fakeidp" ]] || { echo "build the fake provider first: go build -o fakeidp ./internal/idp/idptest/cmd/fakeidp" >&2; exit 1; }
[[ -d "$root/web/node_modules/@playwright/test" ]] || { echo "run npm ci --ignore-scripts in web first" >&2; exit 1; }

# The host network: the database and the server of the test are on loopback.
# --ipc=host and --init are what the Playwright documentation asks for Chromium.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
set +e
docker run --rm --init --ipc=host --network host \
  -u "$(id -u):$(id -g)" \
  -v "$root:/work" "${mounts[@]}" -w /work/web \
  -e TUGRA_E2E_BIN=/work/tugra -e TUGRA_E2E_FAKEIDP_BIN=/work/fakeidp \
  "${env[@]}" \
  "$image" npx playwright test "${args[@]}" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
set -e
if [[ $status -ne 0 ]]; then
  # One line for each failed test, in the form that scripts/nightly-report.sh reads.
  sed -nE 's/^ +[0-9]+\) \[([^]]+)\] › ([^ ]+) › (.*[^─ ]) *─*$/FAIL \1 \2 › \3/p' "$log" | sort -u
fi
exit "$status"
