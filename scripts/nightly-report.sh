#!/usr/bin/env bash
# Reports the result of a run as one issue with a label. Called by the `report`
# job of .github/workflows/nightly.yml, and of release-verify.yml (which sets
# REPORT_LABEL and REPORT_TITLE, see there).
#
#   nightly-report.sh failure   open the issue, or comment on the open one
#   nightly-report.sh success   close the open issue, with a comment
#
# Needs gh, with GH_TOKEN (issues: write, actions: read), GH_REPO, RUN_ID and
# RUN_URL in the environment. Only one issue is open at a time: the title is
# fixed and the label is searched, so a second failure adds a comment.
#
# Optional, to report on one release instead of the nightly run:
#   REPORT_LABEL        the label, default nightly-failure
#   REPORT_LABEL_DESC   its description
#   REPORT_TITLE        the title, default "Nightly run failed". An open issue
#                       is the one with this label and exactly this title.
#   REPORT_RELEASE_TAG  a release tag: a failure starts the notes of the release
#                       with "Not verified: see issue N" (needs contents: write),
#                       a success takes that line away again.
set -euo pipefail

label=${REPORT_LABEL:-nightly-failure}
title=${REPORT_TITLE:-Nightly run failed}
tag=${REPORT_RELEASE_TAG:-}
state=${1:?failure or success}

gh label create "$label" --color d73a4a --description "${REPORT_LABEL_DESC:-A nightly job failed}" 2>/dev/null || true

open=$(gh issue list --state open --label "$label" --json number,title |
  jq -r --arg t "$title" 'map(select(.title == $t))[0].number // empty')

# The note on a release. It is the first line, so it is seen before the notes.
note_prefix="Not verified: see issue "
mark_release() { # mark_release <issue number>
  [[ -n "$tag" ]] || return 0
  local body
  body=$(gh release view "$tag" --json body --jq .body)
  if [[ "$body" == "$note_prefix"* ]]; then
    body=${body#*$'\n'}
    body=${body#$'\n'}
  fi
  printf '%s%s\n\n%s\n' "$note_prefix" "$1" "$body" | gh release edit "$tag" --notes-file -
}
unmark_release() {
  [[ -n "$tag" ]] || return 0
  local body
  body=$(gh release view "$tag" --json body --jq .body)
  if [[ "$body" == "$note_prefix"* ]]; then
    body=${body#*$'\n'}
    body=${body#$'\n'}
    printf '%s\n' "$body" | gh release edit "$tag" --notes-file -
  fi
}

case "$state" in
success)
  if [[ -n "$open" ]]; then
    gh issue close "$open" --comment "${REPORT_CLOSE_COMMENT:-The nightly run is green again}: $RUN_URL"
    echo "Closed #$open"
  fi
  unmark_release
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
    number=$open
  else
    number=$(gh issue create --title "$title" --label "$label" --body "$body" | sed -E 's#.*/##')
    echo "Opened #$number"
  fi
  mark_release "$number"
  ;;
*)
  echo "unknown state: $state" >&2
  exit 2
  ;;
esac
