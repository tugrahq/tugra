# Contributing

Thank you for your interest. Tugra is in early development, so the most useful contribution right now is feedback: open an issue about a missing case, an unclear rule, or a need the design does not cover.

## Changes

- Open an issue before large changes, so the approach can be agreed first.
- Write code, comments, commit messages and documentation in English.

## Development

You need Go 1.22 or newer; the version set in `go.mod` is downloaded automatically.

Tests that need PostgreSQL are skipped unless `TUGRA_TEST_DATABASE_URL` points to a server where they may create databases. A throwaway one:

```bash
docker run -d --rm --name tugra-test-pg -p 127.0.0.1:55432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust mirror.gcr.io/library/postgres:18-alpine
```

```bash
TUGRA_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:55432/postgres?sslmode=disable' go test -race ./...
```

```bash
go build ./cmd/tugra
```

Fuzz tests (`Fuzz*` functions) run as plain tests with their seeds in `go test`. To fuzz one target for a while, name the package and the target; Go runs one target at a time:

```bash
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 30s ./internal/declarative
```

If the fuzzer finds an input, it saves it under `testdata/fuzz` next to the test. Fix the bug and commit that file as a regression test.

SQL lives in `internal/db/queries` and the Go code in `internal/db/dbgen` is generated from it; do not edit it. After changing a query or a migration, regenerate and commit the result:

```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" -w /src sqlc/sqlc:1.31.1 generate
```

## Checks and dependency updates

A pull request merges only when `lint`, `test`, `image`, `govulncheck`, `sonar` and `pr-title` pass. The `sonar` job fails when the SonarCloud quality gate does. It is skipped for pull requests from forks, which have no access to the token.

[Renovate](https://docs.renovatebot.com/) keeps Go, modules, images and actions current. Every update, including major ones, merges on its own once the checks pass, three days after its release. Security fixes do not wait, and are committed as `fix(deps)` so that they produce a patch release.

The `fuzz` job fuzzes each target for 20 seconds. CodeQL scans the Go code in its own workflow and reports to the Security tab.

The checks also run every week, and a failure opens an issue.

Container images are pulled through `mirror.gcr.io`, because Docker Hub rejects pulls from CI runners at times.

Maintainers turn on auto-merge for their own pull requests (`gh pr merge --auto --squash`); only release pull requests are merged by hand.

## Commits, pull requests and releases

- Work on a short-lived branch (`feat/...`, `fix/...`) and open a pull request into `main`. Direct pushes to `main` are blocked.
- The pull request title follows [Conventional Commits](https://www.conventionalcommits.org/), for example `feat(tokens): rotate refresh tokens`. Allowed types: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- Pull requests are squash merged, so the title becomes the commit on `main`.
- Versions follow [Semantic Versioning](https://semver.org/). `fix` raises the patch number, `feat` the minor number, and a breaking change (`!`) the major number. Before `1.0`, a breaking change raises the minor number.
- A hotfix is an ordinary `fix` pull request. A `release/x.y` branch is created only when `main` holds changes that must not ship yet.
- Releases will be automated once there is code to release: merging the release pull request creates the tag, the notes and the artifacts.

## Sign-off

There is no contributor license agreement. You keep the copyright to your work.

We use the [Developer Certificate of Origin](https://developercertificate.org/): by signing off a commit, you state that you have the right to submit it under the project's license.

```bash
git commit -s
```

The `dco` job of CI fails a pull request if a commit lacks a `Signed-off-by:` line with the email of its author. Commits of bots (authors ending in `[bot]`, such as Renovate) are exempt. To fix a commit, run `git commit --amend -s`, or `git rebase --signoff main` for several.

Contributions are accepted under the license of the file they change: AGPL-3.0-or-later, or Apache-2.0 for `examples/`.

## PostgreSQL version

The CI service images and the [installation guide](docs/installation.md) name PostgreSQL 18. Renovate is told not to raise the major version of the `postgres` image. Raise it by hand in one pull request: the images in `.github/workflows/ci.yml`, the guide, and the test database commands here.
