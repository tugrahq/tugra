#!/usr/bin/env bash
# Checks docs/guides/grafana.md: starts examples/grafana (Tugra built from this
# checkout, and Grafana), signs users in with a scripted browser and checks
# their Grafana role and the sign-out. Every secret is made for this run.
#
# Needs Docker with compose, openssl, python3 and the free ports 8080 and 3000.
# KEEP=1 leaves the containers up. TUGRA_IMAGE checks a released image.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
TUGRA_ENCRYPTION_KEY=$(openssl rand -base64 32)
PROVISIONER_SECRET=$(openssl rand -hex 32)
GRAFANA_CLIENT_SECRET=$(openssl rand -hex 32)
GRAFANA_ADMIN_PASSWORD=$(openssl rand -hex 16)
export TUGRA_ENCRYPTION_KEY PROVISIONER_SECRET GRAFANA_CLIENT_SECRET GRAFANA_ADMIN_PASSWORD

# A project of its own, so the run does not touch containers of the guide.
compose() { docker compose -p tugra-grafana-check -f "$root/examples/grafana/compose.yaml" "$@"; }

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    compose logs --tail 40 tugra grafana || true
  fi
  if [[ -z "${KEEP:-}" ]]; then
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

build=--build
if [[ -n "${TUGRA_IMAGE:-}" ]]; then build=--no-build; fi
compose up -d "$build" --quiet-pull
python3 "$root/scripts/guides/grafana.py"
