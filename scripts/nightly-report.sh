#!/usr/bin/env bash
# Reports the result of a nightly run as one issue labelled nightly-failure.
# Called by the `report` job of .github/workflows/nightly.yml.
#
#   nightly-report.sh failure   open the issue, or comment on the open one
#   nightly-report.sh success   close the open issue, with a comment
#
# Needs gh, with GH_TOKEN (issues: write, actions: read), GH_REPO, RUN_ID and
# RUN_URL in the environment. Only one issue is open at a time: the title is
# fixed and the label is searched, so a second failure adds a comment.
set -euo pipefail

label=nightly-failure
title="Nightly run failed"
state=${1:?failure or success}

gh label create "$label" --color d73a4a --description "A nightly job failed" 2>/dev/null || true

open=$(gh issue list --state open --label "$label" --json number --jq '.[0].number // empty')

case "$state" in
success)
  if [[ -n "$open" ]]; then
    gh issue close "$open" --comment "The nightly run is green again: $RUN_URL"
    echo "Closed #$open"
  fi
  ;;
failure)
  jobs=$(gh run view "$RUN_ID" --json jobs --jq '
    .jobs[] | select(.conclusion == "failure") |
    "- `" + .name + "`: failed at " + ([.steps[] | select(.conclusion == "failure") | .name] | join(", "))')
  # The names of the tests: the lines of the tools of the repository that name
  # one (Go: "--- FAIL: TestName", conformance: "FAIL <test> ...", the list
  # "Not as expected: ..."). Log lines start with a timestamp.
  # The log of the whole run is not there before the run ends, but the log of a
  # finished job is, so each failed job is read on its own.
  tests=$(for id in $(gh run view "$RUN_ID" --json jobs --jq '.jobs[] | select(.conclusion == "failure") | .databaseId'); do
    curl -sSL --proto =https --proto-redir =https -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/$GH_REPO/actions/jobs/$id/logs" || true
  done | sed -E 's/\x1b\[[0-9;]*m//g; s/^\xef\xbb\xbf//; s/^[0-9T:.Z-]+ //' |
    grep -E '^(--- FAIL: |FAIL +[A-Za-z0-9_.-]+ |Not as expected: )' | sort -u | head -30 || true)
  body="Run: $RUN_URL

Failed jobs:
$jobs"
  if [[ -n "$tests" ]]; then
    body="$body

Failed tests:
\`\`\`
$tests
\`\`\`"
  fi
  if [[ -n "$open" ]]; then
    gh issue comment "$open" --body "$body"
    echo "Commented on #$open"
  else
    gh issue create --title "$title" --label "$label" --body "$body"
  fi
  ;;
*)
  echo "unknown state: $state" >&2
  exit 2
  ;;
esac
