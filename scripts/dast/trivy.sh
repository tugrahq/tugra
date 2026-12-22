#!/usr/bin/env bash
# Trivy over the image of this checkout, or over the files of the repository.
#
#   scripts/dast/trivy.sh image   the image TUGRA_IMAGE (default tugra:ci, built by `docker build -t tugra:ci .`)
#   scripts/dast/trivy.sh fs      go.mod, the lock file of the panel, the Dockerfile, the chart and the examples
#
# Fails on a HIGH or CRITICAL vulnerability that has a fix, and on a secret or a
# misconfiguration of that severity. What was reviewed is in .trivyignore.yaml,
# each entry with a reason and a date by which it is looked at again. The report
# of the run is in $DAST_DIR/trivy-<mode>.txt.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
DAST_DIR=${DAST_DIR:-${RUNNER_TEMP:-/tmp}/tugra-dast}
mkdir -p "$DAST_DIR"
mode=${1:?image or fs}
# v0.77.0
trivy=ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
# The database comes from the first registry that answers: the one of GitHub
# rate-limits the runners at times.
db=public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2
common=(--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --ignorefile /src/.trivyignore.yaml
  --db-repository "$db" --timeout 20m --no-progress --scanners vuln,secret,misconfig)
run() {
  docker run --rm -v "$root:/src:ro" -v "$DAST_DIR:/work" -v tugra-trivy-cache:/root/.cache/trivy "$trivy" "$@"
}

case $mode in
image)
  image=${TUGRA_IMAGE:-tugra:ci}
  docker save "$image" -o "$DAST_DIR/image.tar"
  trap 'rm -f "$DAST_DIR/image.tar"' EXIT
  run image --input /work/image.tar "${common[@]}" 2>&1 | tee "$DAST_DIR/trivy-image.txt"
  ;;
fs)
  run fs "${common[@]}" /src 2>&1 | tee "$DAST_DIR/trivy-fs.txt"
  ;;
*)
  echo "usage: $0 image|fs" >&2
  exit 2
  ;;
esac
