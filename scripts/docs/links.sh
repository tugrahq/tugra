#!/usr/bin/env bash
# Checks the links of the documentation with lychee (pinned, and verified by its
# sha256 before it runs). Needs curl and network access.
#   scripts/docs/links.sh                 README, docs, charts, examples
#   scripts/docs/links.sh --offline       only the files (relative links and #anchors)
# Extra arguments go to lychee. Set GITHUB_TOKEN to avoid the rate limit of github.com.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
version=0.24.2
sha256=1f4e0ef7f6554a6ed33dd7ac144fb2e1bbed98598e7af973042fc5cd43951c9a # lychee-x86_64-unknown-linux-gnu.tar.gz
dir=${XDG_CACHE_HOME:-$HOME/.cache}/tugra-lychee/$version

if [[ ! -x $dir/lychee ]]; then
  [[ $(uname -sm) == "Linux x86_64" ]] || { echo "this script fetches lychee for Linux x86_64; install lychee $version and put it in $dir" >&2; exit 1; }
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl --proto =https --tlsv1.2 -fsSL -o "$tmp/lychee.tar.gz" "https://github.com/lycheeverse/lychee/releases/download/lychee-v$version/lychee-x86_64-unknown-linux-gnu.tar.gz"
  echo "$sha256  $tmp/lychee.tar.gz" | sha256sum -c - >/dev/null || { echo "the checksum of lychee does not match" >&2; exit 1; }
  mkdir -p "$dir"
  tar -xzf "$tmp/lychee.tar.gz" -C "$tmp"
  install -m 0755 "$(find "$tmp" -name lychee -type f | head -1)" "$dir/lychee"
fi

cd "$root"
exec "$dir/lychee" --config scripts/docs/lychee.toml --no-progress "$@" README.md CONTRIBUTING.md SECURITY.md docs charts/tugra/README.md examples
