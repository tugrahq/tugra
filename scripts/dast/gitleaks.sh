#!/usr/bin/env bash
# Looks for secrets in the history of the repository with gitleaks.
#
#   scripts/dast/gitleaks.sh                 every commit
#   scripts/dast/gitleaks.sh <base>..<head>  the commits of a range (a pull request)
#
# The rules are the default ones plus .gitleaks.toml, which lists what was
# reviewed and is no secret, each with a reason and a date. A finding is never
# printed in full. Needs Docker and a clone with the history (fetch-depth: 0).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# v8.30.1
image=ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
args=(git /repo --redact --no-banner --config /repo/.gitleaks.toml --exit-code 1)
[[ $# -eq 0 ]] || args+=(--log-opts "$1")
# The checkout of a worktree has its history elsewhere: mount it as well.
common=$(cd "$root" && cd "$(git rev-parse --git-common-dir)" && pwd)
exec docker run --rm -v "$root:/repo:ro" -v "$common:$common:ro" "$image" "${args[@]}"
