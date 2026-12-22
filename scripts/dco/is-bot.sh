#!/usr/bin/env bash
# Exit status 0 if the commit author is one of the bots whose commits have no
# sign-off: scripts/dco/is-bot.sh "<author name>" "<author email>".
# Both the name and the GitHub noreply address of the bot must match exactly. A
# name or address that merely contains "[bot]" does not count: anyone can set it.
set -euo pipefail

name=${1-}
email=${2-}

case "$name|$email" in
  'dependabot[bot]|49699333+dependabot[bot]@users.noreply.github.com' | \
    'renovate[bot]|29139614+renovate[bot]@users.noreply.github.com' | \
    'github-actions[bot]|41898282+github-actions[bot]@users.noreply.github.com')
    exit 0
    ;;
esac
exit 1
