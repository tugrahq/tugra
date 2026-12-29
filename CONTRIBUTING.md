# Contributing

Thank you for your interest. A very useful contribution is feedback: open an issue about a missing case, an unclear rule, or a need the design does not cover.

## Changes

- Open an issue before large changes, so the approach can be agreed first.
- Write code, comments, commit messages and documentation in English.

## What a change needs

- **Tests.** A new feature comes with automated tests of it, and a bug fix with a test that fails without the fix.
- **Formatting and lint.** Go code is formatted with `gofmt` and passes `golangci-lint run` (the version is in `.github/workflows/ci.yml`, the settings in `.golangci.yml`). Web code passes `npm run typecheck`.
- **Documentation.** A change of behaviour updates the documentation in the same pull request.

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

The admin panel is a React app in `web/`. A plain `go build` and `go test` work without Node and give a binary whose `/admin/` says that the panel was not built. To build the panel into the binary you need Node 24 or newer:

```bash
cd web
npm ci --ignore-scripts   # install scripts of packages never run
npm run typecheck         # strict TypeScript, also the lint of the web code
npm test                  # Vitest
npm run build             # writes internal/panel/dist, which git ignores
cd .. && go build ./cmd/tugra
```

`npm run dev` starts Vite on http://localhost:5173/admin/ and forwards `/api` to a Tugra on port 8080. Do not commit anything below `internal/panel/dist` except `.gitkeep`. Add a package only when the panel cannot do without it, commit `package-lock.json` with it, and name the package in the pull request. `npm audit --audit-level=high` has to stay clean.

The browser tests (`web/e2e/`, Playwright with axe) run the admin flows and the built-in pages against the real binary and an EMPTY PostgreSQL database, in light and dark, and check every screen for serious accessibility violations. Build the panel and the binary first, with the tag `fakeidp` (`go build -tags fakeidp -o tugra ./cmd/tugra`), and the fake Google and Apple that the sign-in tests use (`go build -o fakeidp ./internal/idp/idptest/cmd/fakeidp`), then:

```bash
./node_modules/.bin/playwright install chromium-headless-shell   # once, and after a Playwright update
TUGRA_E2E_DATABASE_URL=postgres://postgres@localhost:5432/e2e?sslmode=disable TUGRA_E2E_BIN=$PWD/../tugra TUGRA_E2E_FAKEIDP_BIN=$PWD/../fakeidp npm run e2e
```

A second run needs a new empty database. Pictures of the screens are in `web/test-results/`; the CI job `panel-e2e` keeps them as an artifact. The test of the code that comes by email starts a small SMTP server of its own (`web/e2e/mailsink.ts`) and gives Tugra a throwaway certificate to trust, made with `/usr/bin/openssl`.

Fuzz tests (`Fuzz*` functions) run as plain tests with their seeds in `go test`. To fuzz one target for a while, name the package and the target; Go runs one target at a time:

```bash
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 30s ./internal/declarative
```

If the fuzzer finds an input, it saves it under `testdata/fuzz` next to the test. Fix the bug and commit that file as a regression test.

SQL lives in `internal/db/queries` and the Go code in `internal/db/dbgen` is generated from it; do not edit it. After changing a query or a migration, regenerate and commit the result:

```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" -w /src sqlc/sqlc:1.32.0 generate
```

## Checks and dependency updates

A pull request merges only when the required checks pass: `pr-title`, `lint`, `test`, `panel`, `panel-e2e`, `fuzz`, `image`, `chart`, `compose`, `upgrade`, `govulncheck`, `sonar`, `dco` and `codeql`. The `sonar` job fails when the SonarCloud quality gate does. It is skipped for pull requests from forks, which have no access to the token.

[Renovate](https://docs.renovatebot.com/) keeps Go, modules, npm packages, images and actions current. The Node major (`Dockerfile`, `panel` job) and the PostgreSQL major are raised by hand. Every update, including major ones, merges on its own once the checks pass, three days after its release. Security fixes do not wait, and are committed as `fix(deps)` so that they produce a patch release.

The `panel` job type-checks, tests and builds the web code, runs `npm audit` and checks that the build leaves nothing to commit and ends up in the binary. The `panel-e2e` job runs the browser tests. The `fuzz` job fuzzes each target for 20 seconds. CodeQL scans the Go code in its own workflow and reports to the Security tab.

The checks of `ci.yml` also run every week, and a failure opens an issue.

### Three layers of checks

| Layer | Workflow | When | What | Required |
| --- | --- | --- | --- | --- |
| Pull request | `ci.yml` | every pull request and push to `main` | fast and deterministic checks: lint, tests, build, fuzz seeds, upgrade, restore, chart, compose, browser tests | yes (the list above) |
| Nightly | `nightly.yml` | every night on `main`, and by hand | large or slow checks: the OpenID conformance suite, the failure tests, the load trend, the soak test, the browser tests in Firefox and WebKit, the visual baselines, the runnable documentation and the fresh-install journey | no |
| Release | `release-please.yml` | when a release pull request is merged, on `main` and on `release/X.Y` | the multi-architecture image, with provenance and SBOM attestations | no |
| Verify release | `release-verify.yml` | when a release is published, and by hand | the published image and chart, as a user pulls them | no |

A check that is slow, or that can flake, does not belong in the first layer: a flaky required check blocks every merge. It runs nightly instead. A failed nightly job opens one issue labelled `nightly-failure`, with the job, the link to the run and the names of the failed tests; later failures add a comment, and the next green run closes it. Start the workflow by hand with `gh workflow run nightly.yml --ref <branch>` (add `-f report=true` to see the issue for a run that is not on `main`). To add a nightly job, follow the comment at the top of `.github/workflows/nightly.yml`.

`release-verify.yml` checks every published release after the fact: it pulls the image and the chart from ghcr.io without a login, verifies the signatures, the SBOMs and the provenance with the commands of "Verify what you pull" in `docs/installation.md` (it reads them from that file, so a wrong or removed command fails), installs the chart on k3d with a PostgreSQL and signs in through the panel and through a plain OpenID Connect client, runs the Docker Compose example with the published image, and upgrades from the release before. It waits for the jobs of `release-please.yml` to push the release first. A failure opens an issue labelled `release-failure` for the tag (the mechanism of `scripts/nightly-report.sh`) and starts the notes of the release with "Not verified: see issue N"; a green run adds nothing and closes the issue of an earlier failed run. Run it by hand with `gh workflow run release-verify.yml -f tag=v0.12.1` (`--ref <branch>` for a branch, `-f report=true` to see the issue and the note). The releases before signing existed fail the signature checks, which is the intended result. The packages `ghcr.io/tugrahq/tugra` and `ghcr.io/tugrahq/charts/tugra` have to be public, and the job says so if they are not. The scripts are in `scripts/release-verify/`; each runs on its own against a tag (see its header).

The `test` job includes `TestTwoReplicas` (`cmd/tugra`), which races two instances on one database. The `conformance` job of `nightly.yml` runs the OpenID conformance suite every night and when the workflow is started by hand (`gh workflow run nightly.yml --ref <branch>`), so it is not a required check. Run it locally with Docker, openssl and Python 3:

```sh
scripts/conformance/run.sh          # Config OP, Basic OP and the two logout plans, about 20 minutes
scripts/conformance/run.sh oidcc-refresh-token   # one test
```

Run it after a change to the authorization, token, UserInfo or sign-in code. A test that does not pass has to be listed with its reason in `scripts/conformance/expected.json`. `KEEP=1` leaves the containers up, with the logs of the suite at `https://127.0.0.1:18443`; remove them with `docker compose -p tugra-conformance down -v`. The tests that end in `REVIEW` upload screenshots, which a maintainer looks at there before a release. The log package of each plan (the zip that the suite exports) is saved in `conformance-logs/` (`LOG_DIR` changes it), and the nightly job keeps it as an artifact. [docs/certification.md](docs/certification.md) says what to do with it.

The `clients` job of `nightly.yml` signs in with real OpenID clients, one entry of the matrix each: Grafana (the configuration of [docs/guides/grafana.md](docs/guides/grafana.md)), Gitea, oauth2-proxy, and small relying parties built with go-oidc and `x/oauth2`, `openid-client` and Authlib (`test/clients/go`, `node` and `python`, with pinned versions). Everything runs in local containers and a scripted browser; a failure keeps the pages and the container logs as an artifact. Run one entry locally with Docker, openssl and Python 3 (and Go, Node or pip for a library):

```sh
scripts/clients/run.sh gitea          # grafana, gitea, oauth2-proxy, go, node or python
```

Run it after a change to discovery, the claims, the token endpoint, UserInfo, revocation or the end session endpoint. The Argo CD guide has no entry: it needs a Kubernetes cluster with the Argo CD images, which is too heavy for this matrix. It has a job of its own in `nightly.yml`, `argocd-guide`, which runs `scripts/guides/argocd.sh` (a k3d cluster, Argo CD from its official manifest at a pinned version, the sign-in in the web interface and with `argocd login --sso`, the rights of each group, the sign-out; about 5 minutes). The guide test of the Argo CD install (`scripts/guides/argocd-install.sh`) covers the installation of Tugra with Argo CD. The guides that have a client are tested as follows.

| Client | Where it is tested |
| --- | --- |
| Grafana, [guide](docs/guides/grafana.md) | `clients` job, with `scripts/guides/grafana.sh` and the files of `examples/grafana` |
| Gitea, [guide](docs/guides/gitea.md) | `clients` job, with the files of `scripts/clients/gitea`; `TestClientGuidesMatchTheTestedFiles` fails when the guide and the files differ |
| oauth2-proxy, [guide](docs/guides/oauth2-proxy.md) | the same, with the files of `scripts/clients/oauth2-proxy` |
| Argo CD, [guide](docs/guides/argocd.md) | `argocd-guide` job of `nightly.yml`, with `scripts/guides/argocd.sh` and the files of `examples/argocd` |

The `bench` job runs the benchmark of [docs/sizing.md](docs/sizing.md) the same way (weekly and by hand, not a required check) and prints the numbers in the job summary. It has no threshold yet. Run it locally with Docker, Go and openssl, for example after a change to the hash, the token endpoint or the pool of database connections:

```sh
scripts/bench/run.sh                              # about 6 minutes
DURATION=5s SKIP_COST=1 scripts/bench/run.sh      # a quick run
```

The `resilience` job runs the failure tests of [docs/resilience.md](docs/resilience.md) every night: the real binary against PostgreSQL and a mail server that [Toxiproxy](https://github.com/Shopify/toxiproxy) cuts, slows and black-holes, `SIGKILL` in the middle of a sign-in, a refresh and a code exchange, a rolling restart of two instances, and a flood of sign-ins. Run them locally with Docker and Go (about 2 minutes) after a change to sessions, tokens, the mail queue, the database pool or the server:

```sh
scripts/resilience/run.sh                         # all of them
scripts/resilience/run.sh TestKillDuringRefresh   # those whose name matches
```

A new failure case goes into `internal/resilience`, with a statement in the document and a mutation that makes the test fail. The `load-trend` job runs the benchmark at a small fixed load (`TREND=1 scripts/bench/run.sh`) and fails when a scenario is more than 3 times slower than the last green run. The `soak` job (Sundays, or `gh workflow run nightly.yml -f soak=true`) holds a constant load for 30 minutes and fails when memory, goroutines or file descriptors grow (`SOAK=1 SOAK_MINUTES=5 scripts/bench/run.sh`).

The nightly workflow also holds four small proofs (#227). Each runs locally with the commands below, and each one fails when its subject is broken:

- **Other browsers.** `panel-e2e-browsers` runs the tests of `panel-e2e` in Firefox and WebKit. Like the visual tests, they run in the Playwright image that `scripts/e2e/playwright.sh` pins (its tag is the version of `@playwright/test`, and the script refuses a mismatch), so that a laptop and CI have the same browsers and fonts. Build the panel and the binary as above, make an empty database, then `TUGRA_E2E_DATABASE_URL=... scripts/e2e/playwright.sh browsers firefox,webkit`. A difference between browsers is fixed in the panel, or listed in an issue and skipped in the test with its number.
- **Runnable documentation.** A shell block that has the comment `<!-- runnable: <session> -->` right before it is run by `scripts/docs/run.py <session>` against a fresh instance: the installation guide (`installation`), the Docker Compose guide (`compose`), the YAML of the README with `tugra config check` (`config`) and the quick start (`quickstart`). The blocks of a session run in order in one shell, as a reader types them. `expect=`, `retry=` and `background` are described at the top of the script; `scripts/docs/run.py --list` shows what runs. When you change a command in these guides, run the session. `scripts/docs/openapi.sh` checks that `docs/openapi.json` is valid and that the server answers as it says; `scripts/docs/links.sh` checks links and anchors (`--offline` for the files only) with a pinned lychee. They need PostgreSQL (`PGHOST`, `PGPORT`, `PGUSER`) and, for the OpenAPI check, `pip install -r scripts/docs/requirements.txt` in a virtual environment (`PYTHON=.venv/bin/python3`).
- **Fresh install.** `scripts/docs/run.py quickstart` follows the quick start of the README: Docker Compose, then the panel in a browser (`web/e2e/journey.spec.ts`), then the sign-in of a user with a client. The test reads the README and fails when a name in bold (a button, a menu entry) is not one that it clicked, or the other way round, so a change of the README and of the test go together. If this breaks, a new person cannot start.
- **Visual regression.** `web/e2e/visual.spec.ts` takes a picture of each screen of the panel and of the built-in pages, in light and dark, and compares it with `web/e2e/baselines/` (about one pixel in a thousand may differ). Times, ids and keys are replaced by fixed text before the picture. Run it with `scripts/e2e/playwright.sh visual`. **A pull request that changes the CSS or a screen changes the baselines**: run `scripts/e2e/playwright.sh update-visual` with the same environment, look at every changed picture (`git status web/e2e/baselines`, then open them), and commit them with the change. Say in the pull request what changed and why. Never update the baselines from another image or another machine: the fonts differ, and the nightly run fails for every screen.

The security jobs of `nightly.yml` attack a running Tugra and scan the image and the repository. Their scripts are in `scripts/dast` and run the same on a laptop with Docker (the tools run as pinned containers):

```sh
scripts/dast/up.sh                  # PostgreSQL and Tugra of this checkout, with their own secrets
scripts/dast/schemathesis.sh        # requests generated from docs/openapi.json against the management API, with objects of its own (schemathesis_stateful.py)
scripts/dast/zap.sh                 # OWASP ZAP: the public endpoints, the sign-in page, the panel and the API
scripts/dast/down.sh
docker build -t tugra:ci . && scripts/dast/trivy.sh image   # and `fs` for the files
scripts/dast/gitleaks.sh            # secrets in the history (an argument <base>..<head> limits it)
```

`up.sh` prints where Tugra listens (`NAME` and `PORT` change the names and the port when two runs share a machine). A finding that was reviewed and is accepted goes into the ignore file of its tool, with a reason and a date, and nowhere else: `scripts/dast/schemathesis.toml`, `.zap/rules.tsv`, `.trivyignore.yaml` (each entry expires, and then fails again) and `.gitleaks.toml`. A real vulnerability is not reported in a public issue first: see [SECURITY.md](SECURITY.md). The `gitleaks` and `dependency-review` jobs of `ci.yml` run on pull requests and are not required checks yet. The `scorecard.yml` workflow publishes the [OpenSSF Scorecard](https://scorecard.dev) of the repository every week.

Container images are pulled through `mirror.gcr.io`, because Docker Hub rejects pulls from CI runners at times.

Maintainers turn on auto-merge for their own pull requests (`gh pr merge --auto --squash`); only release pull requests are merged by hand.

## Commits, pull requests and releases

- Work on a short-lived branch (`feat/...`, `fix/...`) and open a pull request into `main`. Direct pushes to `main` are blocked.
- The pull request title follows [Conventional Commits](https://www.conventionalcommits.org/), for example `feat(tokens): rotate refresh tokens`. Allowed types: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- Pull requests are squash merged, so the title becomes the commit on `main`.
- Versions follow [Semantic Versioning](https://semver.org/). `fix` raises the patch number, `feat` the minor number, and a breaking change (`!`) the major number. The major number is 1 from `1.0.0` (before it, a breaking change raised the minor number). `1.0.0` itself was a decision of the maintainers, set with `release-as` in `release-please-config.json`, which is removed after it.
- Because the title becomes the commit, it must be unique and say what changed. Two pull requests must not both be called "feat: record audit events"; name the thing, for example `feat(audit): record sign-in events`. The titles become the lines of the release notes.
- A hotfix is an ordinary `fix` pull request. A `release/X.Y` branch exists only for the security fixes of the previous minor line, see [Release branches](#release-branches).

### Releases

[release-please](https://github.com/googleapis/release-please) reads the Conventional Commits on `main` and keeps one release pull request open, titled `chore(main): release X.Y.Z`. It holds the new version in `.release-please-manifest.json` and the notes in `CHANGELOG.md`.

- **A maintainer merges the release pull request**, by hand, when it is time to release. This is the only pull request that is not merged by auto-merge. The merge creates the tag `vX.Y.Z` and the GitHub release with the notes. The workflow `Release` then builds the image for `linux/amd64` and `linux/arm64` and pushes it to `ghcr.io/tugrahq/tugra` as `X.Y.Z`, `X.Y` and `latest`, with provenance and SBOM attestations. The binary gets its version from the tag (`tugra --version`).
- **A release that fixes a vulnerability** with a CVE or a published advisory names it: the maintainer adds the line to `CHANGELOG.md` and to the notes of the GitHub release.
- **The checks run on the release pull request**, including the title check. Pull requests that the default `GITHUB_TOKEN` opens do not start other workflows, so the workflow uses the repository secret `RELEASE_PLEASE_TOKEN` (a fine-grained personal access token with Contents and Pull requests write, or a token of a GitHub App). Without the secret, the workflow logs a warning and the checks do not run until the secret is set. The `dco` check is skipped for this pull request.
- **The configuration file can be checked offline.** `tugra config check <file>` uses the code of the startup check, so keep every rule of the file in `internal/declarative` and not in `apply.go` when it needs no database. The `chart` job runs it on the file of `charts/tugra/ci/full.yaml` with the image.
- **Release branches** make the patch releases of the previous minor line, see [Release branches](#release-branches).
- **Versioning is written down** in [docs/versioning.md](docs/versioning.md): what is covered by the version number, how a name is deprecated, and which versions can be upgraded from. A change that touches a covered surface follows it from 1.0 on.
- **1.x does not break what is covered.** A change that breaks the API, the token claims, the configuration file or another covered surface of [docs/versioning.md](docs/versioning.md) can only be merged for the next major version. Such a commit is marked `!` or has a `BREAKING CHANGE:` footer. Before `1.0` this could happen in any minor version.
- **Upgrades are tested.** The `upgrade` job starts a release on an empty database, creates data through the management API, stops it, and starts the code of the pull request on the same database. It runs twice, from the latest release and from the last release of the minor version before it. It checks that the signing keys, the users, the old access and refresh tokens and the configuration still work, runs a smoke test of the discovery document and the keys, and starts the old release again on the upgraded database, as a rollback does. Run it locally with `TUGRA_UPGRADE_DATABASE_URL=postgres://... scripts/upgrade-test.sh` (the database must be empty; `TUGRA_UPGRADE_FROM=previous-minor` upgrades from the minor version before; `TUGRA_PREVIOUS_REF` picks another tag or commit). Because of it, a migration must keep working with the previous release's data, and a change must not make the tokens of the previous release invalid. Without a tag the job passes with "No previous release". Once the first tag exists, `upgrade` becomes a required check.
- **Restores are tested.** The `restore` job makes data of every kind, takes a dump with `pg_dump`, restores it into empty databases, starts Tugra on them and checks sign-in, the second factor, refresh tokens and the audit log. It also checks that a wrong encryption key stops the start, and that the steps of [the backup guide](docs/guides/backup-and-restore.md) for a lost key work. Run it locally with `TUGRA_RESTORE_DATABASE_URL=postgres://... scripts/restore-test.sh` (Docker runs `pg_dump`). A new value that is encrypted with the encryption key needs three things: a `Reencrypt`, a `Pending` and an `Unreadable` method in its store, listed in `main.go`, and a value of its kind in the restore test. `TestEveryBinaryColumnIsAccountedFor` fails for a new column of bytes until you say which kind it is.

### Release branches

The previous minor line gets security fixes ([docs/versioning.md](docs/versioning.md#support)). They are made on a branch `release/X.Y` and released as patches of that line by the same workflow, `release-please.yml`, which runs on `main` and on `release/[0-9]+.[0-9]+`. On a branch it makes patch releases only, signs the image and the chart with the identity `release-please.yml@refs/heads/release/X.Y`, pushes the tags `X.Y.Z` and `X.Y`, does not move the tag `latest`, and marks its GitHub release as not the latest one. `release-verify.yml` checks such a release like any other, with the commands of the documentation, which accept both identities. Before it runs release-please, the workflow runs `scripts/release-branch/check.sh`, which stops it on any other ref, and on a branch whose config does not say `"versioning": "always-bump-patch"`, whose release pull request title would fail the `pr-title` check, or whose manifest is not of its own line. A run by hand on another branch stops there too.

**Before the first branch, once (owner):** protect the branches. Whoever can push `release/*` can sign with its identity, so make a ruleset for `release/**` in the repository settings: only maintainers create the branch, no deletion and no force push, a pull request with the checks of `main` (`lint`, `test`, `image`, `govulncheck`, `sonar`, `pr-title`, `upgrade`, `dco`) before a merge, and the secret `RELEASE_PLEASE_TOKEN` as for `main`. Renovate only works on `main`: a vulnerable dependency of an older line is updated by hand in the same way as any other backport.

**Make the branch** when the next minor version has been released, so that `main` makes no more versions of the line (the script refuses before that). For the line 1.1, after `1.2.0`:

```sh
git fetch --tags origin
scripts/release-branch/create.sh 1.1   # a local release/1.1 from the last tag v1.1.N
git push origin release/1.1            # the script prints this command
```

The script starts at the last release tag of the line. If that release is older than the release branch tooling, it cherry-picks the commit that added `scripts/release-branch/check.sh` (the workflow, the verification scripts and the documentation of the identity must be of the branch, because `release-verify.yml` and the documented commands are read from the tag), then sets the config for patches only and commits it. Resolve conflicts of the cherry-pick by hand if there are any, and run `scripts/release-branch/test.sh` and `scripts/release-branch/check.sh release/1.1`.

**Backport a fix:**

1. Make the fix on `main` as a `fix` pull request, with the test that fails without it. It is released there as usual.
2. Cherry-pick the squash commit onto a branch from `release/X.Y` (`git cherry-pick -x -s <sha>`), and open a pull request into `release/X.Y` with the title of the fix. Do not backport a migration: its number would clash with the migrations of `main` when a user goes on to the next minor line. A fix that needs one is released on `main` only, and the advisory tells the user of the previous line to upgrade. The checks of `ci.yml` run on the pull request; its `upgrade` job starts the last release of the line and upgrades it to the code of the branch (and from the last release of the minor line before). Run it on your machine as before with `TUGRA_UPGRADE_DATABASE_URL=... scripts/upgrade-test.sh`.
3. The pull request is merged like any other (auto-merge). release-please opens the pull request `chore(release): release X.Y.Z` into `release/X.Y`. **A maintainer merges it by hand**, which makes the tag, the image and the chart. `release-verify.yml` then verifies the release and opens an issue if it fails.
4. Publish the advisory for the patch, as for `main`. The `CHANGELOG.md` of a branch lists its own releases and is not merged back into `main`.

A feature never goes onto a branch: a `feat` or a breaking change that lands there still makes a patch version, so do not backport one.

## Sign-off

There is no contributor license agreement. You keep the copyright to your work.

We use the [Developer Certificate of Origin](https://developercertificate.org/): by signing off a commit, you state that you have the right to submit it under the project's license.

```bash
git commit -s
```

The `dco` job of CI fails a pull request if a commit lacks a `Signed-off-by:` line with the email of its author. Commits of bots (authors ending in `[bot]`, such as Renovate) are exempt. To fix a commit, run `git commit --amend -s`, or `git rebase --signoff main` for several.

Contributions are accepted under the [Apache License 2.0](LICENSE), the license of the project.

## PostgreSQL version

The CI service images and the [installation guide](docs/installation.md) name PostgreSQL 18. Renovate is told not to raise the major version of the `postgres` image. Raise it by hand in one pull request: the images in `.github/workflows/ci.yml`, the guide, and the test database commands here.
