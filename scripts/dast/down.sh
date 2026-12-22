#!/usr/bin/env bash
# Stops what scripts/dast/up.sh started, and removes its state.
set -uo pipefail
NAME=${NAME:-tugra-dast}
DAST_DIR=${DAST_DIR:-${RUNNER_TEMP:-/tmp}/tugra-dast}
if [[ -e "$DAST_DIR/env" ]]; then
  # shellcheck disable=SC1091
  source "$DAST_DIR/env"
fi
docker rm -f "$NAME-tugra" "$NAME-pg" >/dev/null 2>&1
docker network rm "$NAME-net" >/dev/null 2>&1
[[ -z "${TUGRA_BUILT_IMAGE:-}" ]] || docker rmi "$TUGRA_BUILT_IMAGE" >/dev/null 2>&1
rm -f "$DAST_DIR/env"
exit 0
