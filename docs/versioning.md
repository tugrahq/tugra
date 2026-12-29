# Versioning, compatibility and upgrades

Tugra follows [Semantic Versioning](https://semver.org). Version `1.0.0` is a promise: what this page lists as covered does not break in `1.x`. A break needs `2.0.0`.

Releases before `1.0.0` (the `0.x` series) could break anything in a minor version, and the release notes said what. That is over: everything below applies from `1.0.0` on, and the checks that enforce it run on every change. A commit that breaks a covered surface is marked `!` or has a `BREAKING CHANGE:` footer, and it can only be merged for the next major version. The reasons for the choices are in [What v1.0 promises](decisions.md#what-v10-promises).

## What is covered

A change that breaks one of these needs a new major version. A change that adds to one does not.

| Surface | Where it is written down | What counts as a break |
|---|---|---|
| The management API | [management-api.md](management-api.md), [openapi.json](openapi.json) | Removing or renaming a path, a method, a field, a query parameter or an error code. Another type for a field, another status code for the same case, a permission that is needed in addition, a stricter limit. |
| The direct sign-in API | [tokens.md](tokens.md#direct-api) | The same. A new `status` value that asks for a next step is not a break: a client that does not know a status treats it as a failure. |
| OAuth 2.0 and OpenID Connect behavior | [tokens.md](tokens.md) | Endpoints, grants, parameters, the claims of the tokens and what they mean, the discovery document, and the checks that Tugra makes. The OpenID conformance results do not get worse. |
| The configuration file | [declarative-config.md](declarative-config.md) | A key or a value that is accepted stops being accepted, or means something else. `version: 1` stays the version of the format in `1.x`. |
| Environment variables | [architecture.md](architecture.md#bootstrap-settings) | A variable `TUGRA_*` stops being read or changes its meaning. |
| The command line (`tugra mfa reset`, `tugra config check`, `tugra version`, `--version`) | [installation.md](installation.md#reset-the-second-factor-of-a-system-administrator), [declarative-config.md](declarative-config.md#check-the-file-before-you-deploy-it) | A command, an argument, an exit code or the documented output changes. |
| Metrics | [installation.md](installation.md#metrics) | A metric or a label is removed or renamed, or its unit changes. |
| Audit events | [audit.md](audit.md) | An action name is removed or renamed, or an event stops being recorded. |
| The Helm chart | [charts/tugra/README.md](../charts/tugra/README.md), `values.schema.json` | A value is removed, renamed or changes its meaning. The chart version is the Tugra version. |
| Image | `ghcr.io/tugrahq/tugra` | The tags `X.Y.Z`, `X.Y` and `latest`, the binary at `/tugra`, port 8080, and the user 65532. |

What is added in a minor version, without a break:

- A new path, a new optional field or parameter, a new claim, a new audit action or `details` key, a new metric, a new optional key of the file, a new value of the chart. A client has to ignore what it does not know: unknown fields in a JSON answer, unknown claims in a token, unknown `details` of an event.
- A new `status` or error code for a case that did not exist before.

A security fix may change behavior in a patch or minor version when there is no other way. The release notes and the advisory say so. These changes of the last `0.x` releases can be noticed by an operator or a client, and they stay as they are in `1.0.0`:

- **Audit events of anonymous failures are capped** per address and per realm, see [Failures of anonymous callers](audit.md#failures-of-anonymous-callers). A flood no longer writes a row for each request, and a `rate_limited` failure is written once when a lockout starts. Alerts that count `panel.sign_in` or `user.sign_in` failures in the audit log see fewer events during an attack; `tugra_audit_events_total` still counts them all.
- **`429` `too_many_attempts` also means that Tugra was busy.** A password check that finds no free hash slot for 1.5 seconds (5 seconds for a known account) is answered with `429` and `Retry-After: 2`, and does not count against the account. Clients have to retry as they do for any `429`.
- **The direct API limits wrong client secrets** (`/sign-in`, `/sign-out`, `/change-password`, `/password-reset`, `/invitations/accept`, the second-factor paths) like the token endpoint does: 30 wrong secrets from one address in 5 minutes, or 100 for one client, lock for 5 or 1 minutes. A client that sends the right secret is not affected. A client secret needs at least 32 characters; this was checked before and is unchanged, so no existing configuration is refused.
- **The lockout of a sign-in account counts per address first.** An address is locked after 5 wrong passwords for an account as before, and the account is locked for all other addresses only after 50 wrong passwords from many addresses in 15 minutes, see [decisions](decisions.md#account-lockout-by-address). An address that signed in to the account in the last 30 days is not stopped by the second lock.
- **The authorization endpoint limits the sign-in requests** of one address (120 in 5 minutes) and of one tenant, see [tokens.md](tokens.md#rate-limiting).

## What is not covered

- The Go packages. Everything is under `internal/`, and Tugra is not a library.
- The endpoints under `/api/v1/panel/` and the screens of the admin panel. They belong to the panel of the same version: the panel and the binary are built and shipped together, and nothing else is supported to call them. Use the [management API](management-api.md) with a token for scripts. The management API itself is covered, also when the panel calls it with its session cookie.
- Anything that a page, a document or a response header marks as experimental. Nothing is marked so at `1.0.0`.
- The markup, the style and the wording of the built-in pages and of the admin panel, and the texts of emails. Brand them with [branding](tokens.md#branding) and the settings of the tenant, not with a script that reads the HTML.
- Log lines and their fields. The first log line with the version and the level of a line may change. Do not parse logs to make decisions.
- The human text of an error. The code in `{"error": "..."}` is covered.
- The database schema. Tugra owns it and changes it with every minor version. Do not read or write the tables, with the exception of the statements in [Backup, restore and a lost encryption key](guides/backup-and-restore.md). That guide is tested against every release, so the statements in it are right for the release of the guide.
- The files in [examples](../examples) and the example of a reverse proxy: they show how, they do not promise it.
- Behavior that the documentation does not describe.

## Deprecation

A name that is going away keeps working, and is announced:

1. **The changelog.** The release that deprecates it lists it under its own heading in `CHANGELOG.md` and in the release notes, with what to use instead and the version that removes it.
2. **A warning where an operator or a client sees it.** A deprecated setting of the file or an environment variable makes Tugra log a warning at startup, naming the setting and the replacement. A deprecated API field, parameter or path is answered with the response headers `Deprecation` and `Sunset` ([RFC 9745](https://www.rfc-editor.org/rfc/rfc9745), [RFC 8594](https://www.rfc-editor.org/rfc/rfc8594)), and a `Link` header with `rel="successor-version"` where there is a replacement. Deprecated metrics and audit actions are in the changelog and in [audit.md](audit.md) or the metrics table.
3. **Time.** A deprecated name keeps working for at least two minor releases and at least six months, and it is removed only in a major release.

No name is deprecated today.

## Upgrading

- **Take a [backup](guides/backup-and-restore.md) first**, then read the release notes. Pin the image to a version.
- **One minor version at a time, or two.** Upgrading from the latest release, and from the last release of the minor version before it, is tested on every change (see below). Any patch release of a minor version can go to any later one. If you are further behind, go through the releases in between, one minor version after the other, so that every one gets to run its migrations and read the notes. From `0.x` to `1.0`, upgrade to the last `0.x` release first.
- **Migrations run at startup**, under a database lock, before Tugra listens. Replicas take turns, so a rolling update works: while the update runs, replicas of the old and the new release use the same database. A new replica is ready after it has migrated.
- **Migrations only add inside a major version** ("expand only"). They add tables, columns with defaults, indexes and wider checks. They do not drop, rename, narrow or retype anything that the release before can still read or write. Something that has to be removed is first left unused for a release, and removed in the next major version. Tugra never runs a down migration.
- **Behavior that needs every replica on the new release** is switched on by a setting and not by the upgrade, and the notes and the documentation say so. An example is the policy `mfa` in [Turn on MFA](installation.md#turn-on-mfa): an old replica does not know it.

### SAML certificates with short RSA keys

From the release after 1.6.0, Tugra neither trusts nor uses a SAML certificate with an RSA key under 2048 bits, the minimum that it already has for OpenID Connect keys. Earlier releases accepted them. The server starts as before, and nothing stored is changed, but:

- Sign-in with a SAML provider whose certificates are all too short fails. Ask the identity provider for a new certificate and save the metadata again. Metadata from an address is fetched again by itself once it is 12 hours old.
- An application that has to sign its requests, with such certificates only, is refused (`certificate_weak` in the audit log). Register a new certificate. An update of an application that still sends a short one is `400`.
- Metadata (pasted, fetched or in the configuration file) with no other signing certificate is refused. A configuration file that repeats what is already stored does not stop the start.

**What to check.** After the upgrade, look for `a SAML certificate has an RSA key under 2048 bits` in the log of the start: there is one line for each provider and application, with the tenant and the id. Before the upgrade, `openssl x509 -noout -text` shows the size of the key (`Public-Key: (2048 bit)`) of each certificate of your providers and applications. The signing keys that Tugra makes itself have 2048 bits and need nothing.

### Rolling back

Roll back by starting the image of the release before. Inside a major version this works at any time, because the new schema is compatible with the old release (the test below starts the old release again on the upgraded database and signs in). What you must know:

- It is one release back. The tests cover going back one release. Going back further is not promised: restore the dump that you took before the upgrade into an empty database instead, and accept that you lose what happened after it, see [After a restore](guides/backup-and-restore.md#after-a-restore).
- The test covers the data that it makes, not every feature. If you turned on a feature of the new release after the upgrade, such as a policy that the old release does not know, turn it off before you roll back, and do not give the old release a configuration file written for the new one. Try the rollback on a copy of the database first.
- No migration inside a major version makes a rollback of one release unsafe. If one ever did, it would be a bug and the release notes would say so under the heading "Rollback". A major version may have migrations that cannot be rolled back, and then the release notes of its first release say so.

### The upgrade test

The CI job `upgrade` makes two runs of [scripts/upgrade-test.sh](../scripts/upgrade-test.sh), each on an empty database of its own:

1. From the latest release (`TUGRA_UPGRADE_FROM=release`).
2. From the last release of the minor version before the one of the latest release (`TUGRA_UPGRADE_FROM=previous-minor`), which skips a minor version.

Each run starts that release with a configuration file (a tenant, a role and clients), creates a user through the management API, signs in and keeps the tokens, then stops it and starts the code of the change on the same database. A run checks that the signing keys are unchanged, that the user and the tenant are there, that the old management token, access token and refresh token still work, and that sign-in works. It also runs a smoke test: the discovery document names the issuer, and its `jwks_uri` serves the same keys. At last it starts the old release again on the upgraded database and checks that it signs in. The full OpenID conformance suite is too large for every change, so it runs [every night](../CONTRIBUTING.md#checks-and-dependency-updates) on `main` and not as part of this job.

A migration that breaks the upgrade, or the old release on the new schema, fails the job and the pull request cannot merge. Run it locally with `TUGRA_UPGRADE_DATABASE_URL=postgres://... scripts/upgrade-test.sh`. Without a release to upgrade from the script succeeds, so that the first release is possible.

## Upgrading from 0.14 to 1.0.0

`1.0.0` is the line of `0.14` declared stable. It removes and renames nothing on purpose, and the upgrade test runs from `0.14.x` to `1.0.0`. What to do:

1. Be on the last `0.14.x` release. From an older `0.x` release, upgrade one minor version after the other first, and read the notes of each. Upgrading from an older release to `1.0.0` is not tested.
2. Take a [backup](guides/backup-and-restore.md), and keep `TUGRA_ENCRYPTION_KEY`.
3. Pin the image to `1.0.0` (or `1.0`), or the chart with `--version 1.0.0`. The migrations of the new release run at startup and only add.
4. The notes of `1.0.0` list every change since `0.14.0`. Read them for a change that you can notice. At the time of writing none is a break.
5. Roll back, if you must, by starting the image of `0.14.x` on the same database. This is the one release back that the tests cover.

Things that a `0.x` installation has to do once, if it has not: put PgBouncer 1.21 or newer behind Tugra if you use a pooler in transaction mode (see [Behind PgBouncer](installation.md#behind-pgbouncer)), and set [`TUGRA_AUDIT_RETENTION_DAYS`](installation.md#audit-retention) for an instance on the internet. Move scripts that call `/api/v1/panel/` to the management API, because that is [not covered](#what-is-not-covered).

## PostgreSQL versions

Tugra supports the PostgreSQL major versions that CI tests. That is **PostgreSQL 18**, today the only one. Minor versions of PostgreSQL need no attention.

- A new major version is added in a minor release of Tugra, after CI runs against it.
- A major version is dropped in a minor release of Tugra not before PostgreSQL ends its support, and not before the previous minor release has announced it, as a [deprecation](#deprecation). It is never dropped in a patch release.
- A new PostgreSQL major version needs a dump and a restore of the database, or `pg_upgrade`. Do it with Tugra stopped, and see [Backup, restore and a lost encryption key](guides/backup-and-restore.md).

## Support

Two minor lines of the latest major version receive security fixes: the latest one, and the one before it. A fix is a new patch release, announced in the release notes and in a security advisory. A minor version is supported until two newer minor versions are out: with `1.3.0` released, `1.3` and `1.2` get fixes and `1.1` does not. Releases of the `0.x` series get no fixes after `1.0.0`: upgrade to `1.0.0`. See [SECURITY.md](../SECURITY.md).

- **The latest line** gets its fix on `main`, as the next patch release.
- **The previous line** gets its fix on the branch `release/X.Y` (`release/1.2` in the example), as the next patch of that minor: the fix is made on `main` first, then cherry-picked onto the branch, and the branch has its own release pull request, tag, image, chart and release notes. The branch is made after the next minor version is released, from the last release of the line, so the line is `release/1.1` once `1.2.0` is out; it does not exist before that. A branch makes patch releases only, never new features.
- **How you get it:** pull the patch (`1.2.4`, or the tag `1.2`) and verify it as always. A release of a branch is signed with the identity of its branch, `release-please.yml@refs/heads/release/1.2`, and the commands of [Verify what you pull](installation.md#verify-what-you-pull) accept it. The tag `latest` and the "Latest" mark of the GitHub release stay with the latest line. Upgrading from a patch of the previous line to the latest line is the tested path of [Upgrading](#upgrading), so you can also take the fix by going to the latest minor.
- **How it is tested:** a change for the branch is a pull request into `release/X.Y` and runs the checks of `ci.yml`, including the upgrade test, which starts the last release of the line and the last release of the minor line before it, and then runs the code of the branch on the same database. The nightly checks run on `main` only. The maintainers' steps are in [CONTRIBUTING.md](../CONTRIBUTING.md#release-branches).

## Which version runs

`tugra version` prints the version, the commit and the version of Go (`tugra --version` prints the first line), and the version is the first line of the log. The Helm chart has the same version as Tugra, and its `appVersion` is the image tag.
