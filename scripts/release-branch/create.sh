#!/usr/bin/env bash
# Prepares the branch release/X.Y for the security fixes of a minor line, at the
# moment the next minor version has been released (docs/versioning.md#support).
#
#   scripts/release-branch/create.sh 1.1
#
# It makes a local branch from the last release tag v1.1.N of the line, makes
# sure that the branch has the release tooling of main (a branch of a line that
# is older than this tooling gets it as a cherry-pick of the commit that added
# scripts/release-branch/check.sh), and sets the release-please files so that the
# branch makes patch releases only. It pushes nothing: it prints the command.
# The branch has to be protected before the push, see CONTRIBUTING.md.
#
# Run it in a clean checkout with the tags (`git fetch --tags`) and `main` up to
# date. TOOLING_REF overrides the commit that is cherry-picked, for a test.
# Needs git and jq.
set -euo pipefail

line=${1:?the minor line, such as 1.1}
[[ "$line" =~ ^([0-9]+)\.([0-9]+)$ ]] || { echo "'$line' is not a minor line like 1.1" >&2; exit 2; }
major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]}
branch=release/$line
main=${MAIN_REF:-origin/main}

cd "$(git rev-parse --show-toplevel)"
[[ -z "$(git status --porcelain)" ]] || { echo "The working tree is not clean." >&2; exit 1; }
git rev-parse --verify -q "refs/heads/$branch" > /dev/null && { echo "The local branch $branch exists already." >&2; exit 1; }
git rev-parse --verify -q "refs/remotes/origin/$branch" > /dev/null && { echo "origin has $branch already." >&2; exit 1; }

# The line must be over: a newer minor has been released, so that main does not
# make versions of this line any more and the two cannot give the same tag.
newer=$(git tag --list 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' |
  awk -F'[v.]' -v M="$major" -v m="$minor" '$2 > M || ($2 == M && $3 > m)' | head -n 1)
[[ -n "$newer" ]] || { echo "There is no release newer than $line yet. Make the branch after the next minor version is released, or main and the branch would both make $line.N." >&2; exit 1; }

last=$(git tag --list "v$line.*" | grep -E "^v$major\\.$minor\\.[0-9]+\$" | sort -V | tail -n 1)
[[ -n "$last" ]] || { echo "There is no release v$line.N." >&2; exit 1; }

echo "== Branch $branch from $last (a newer release exists: $newer)"
git switch -q -c "$branch" "$last"

if [[ ! -f scripts/release-branch/check.sh ]]; then
  tooling=${TOOLING_REF:-$(git log -1 --format=%H --diff-filter=A "$main" -- scripts/release-branch/check.sh)}
  [[ -n "$tooling" ]] || { echo "Cannot find the commit that added scripts/release-branch/check.sh on $main." >&2; exit 1; }
  echo "== $last has no release branch tooling: cherry-picking ${tooling:0:12}"
  git cherry-pick -x -s "$tooling" > /dev/null || {
    echo "The cherry-pick has conflicts. Resolve them, commit, and run scripts/release-branch/check.sh $branch." >&2
    exit 1
  }
fi

# Patch releases only, a title that the pr-title check accepts.
jq '.["pull-request-title-pattern"] = "chore(release): release ${version}"
    | .packages["."].versioning = "always-bump-patch"
    | del(.packages["."]["release-as"], .["release-as"])' release-please-config.json > "$(git rev-parse --git-dir)/rp.json"
mv "$(git rev-parse --git-dir)/rp.json" release-please-config.json
scripts/release-branch/check.sh "$branch"
git add release-please-config.json
git commit -q -s -m "ci: make only patch releases on $branch"

cat <<MSG

Ready: $(git log --oneline "$last..HEAD" | wc -l) commit(s) on top of $last.
Check the branch protection of release/** (CONTRIBUTING.md#release-branches), then:

  git push origin $branch
MSG
