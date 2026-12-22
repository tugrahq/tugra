#!/usr/bin/env bash
# Schemathesis against the management API of a running Tugra (scripts/dast/up.sh),
# with requests generated from docs/openapi.json. A 5xx, a response that does not
# match the schema, a wrong status code or content type fails the run. Accepted
# cases are in scripts/dast/schemathesis.toml, each with a reason.
#
#   scripts/dast/schemathesis.sh [more arguments of `schemathesis run`]
#
# MAX_EXAMPLES (default 300) is the number of cases per operation, WORKERS the
# number of parallel requests (default 4). The report is in $DAST_DIR/schemathesis.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
DAST_DIR=${DAST_DIR:-${RUNNER_TEMP:-/tmp}/tugra-dast}
# shellcheck disable=SC1091
source "$DAST_DIR/env"
image=schemathesis/schemathesis:4.36.5@sha256:99257264f68626e01d55a07478fc8a58f4f6a4a09d1899c1ddc5a98fb3239ba4

report=$DAST_DIR/schemathesis
rm -rf "$report"
mkdir -p "$report"
chmod 777 "$report" # the container runs as another user

exec docker run --rm --network host \
  -e SCAN_TOKEN_URL="$TUGRA_URL/system/oauth/token" -e DAST_SECRET -e ADA_ID \
  -e PYTHONPATH=/scripts -e SCHEMATHESIS_HOOKS=schemathesis_hooks \
  -v "$root/docs/openapi.json:/openapi.json:ro" \
  -v "$root/scripts/dast:/scripts:ro" \
  -v "$report:/report" \
  -w /report \
  "$image" --config-file /scripts/schemathesis.toml run /openapi.json \
  --url "$TUGRA_URL/api/v1" --checks all --exclude-checks positive_data_acceptance,negative_data_rejection,ensure_resource_availability \
  --max-examples "${MAX_EXAMPLES:-300}" --workers "${WORKERS:-4}" --request-retries 3 \
  --report junit,ndjson --report-dir /report "$@"
