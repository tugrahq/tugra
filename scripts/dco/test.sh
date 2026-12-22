#!/usr/bin/env bash
# Checks scripts/dco/is-bot.sh on sample authors.
set -euo pipefail
cd "$(dirname "$0")"

failed=0
check() { # want name email
  local want=$1 got=1
  ./is-bot.sh "$2" "$3" && got=0
  if [ "$got" != "$want" ]; then
    echo "FAIL: '$2' <$3>: want status $want, got $got"
    failed=1
  fi
}

# Known bots with their noreply addresses.
check 0 'dependabot[bot]' '49699333+dependabot[bot]@users.noreply.github.com'
check 0 'renovate[bot]' '29139614+renovate[bot]@users.noreply.github.com'
check 0 'github-actions[bot]' '41898282+github-actions[bot]@users.noreply.github.com'
# A person.
check 1 'Ada Lovelace' 'ada@example.com'
# A name or address that only contains the marker.
check 1 'x[bot]' 'x@example.com'
check 1 'renovate[bot]' 'evil@example.com'
check 1 'Ada' 'ada[bot]@example.com'
check 1 'evil[bot]' '29139614+renovate[bot]@users.noreply.github.com'
check 1 'renovate[bot] ' '29139614+renovate[bot]@users.noreply.github.com'
check 1 'prefix renovate[bot]' '29139614+renovate[bot]@users.noreply.github.com'
check 1 'renovate[bot]' '1+renovate[bot]@users.noreply.github.com.evil.example'
check 1 '' ''
# The separator must not let a name carry the email.
check 1 'renovate[bot]|29139614+renovate[bot]@users.noreply.github.com' ''
exit $failed
